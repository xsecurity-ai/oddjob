"""An upper bound on what one ghost result may cost to receive (#470).

`POST /api/ghosts/tasks/{id}/result` had no size limit of its own. The
whole body was read into memory, unsealed (a second copy), parsed into
a `ResultIn` (a third), stored on the task and handed to the importer --
so one result an operator had let grow (a crawl with its body budget
raised, a masscan of a /8) cost several times its size at once, on the
same single process every other client is waiting on. nginx's
`client_max_body_size` is the only thing that bounded it, and that is a
deployment choice the app cannot count on.

So the body is read here, before anything else touches it, and counted
as it streams in. Up to the limit it is buffered and handed on exactly
as it arrived. Past the limit nothing more is kept: the rest is read
only to be hashed, and the route is handed a small FAILED result in its
place, saying why. The task is then failed through the ordinary path,
with the reason recorded on it -- not dropped, and not requeued, because
running the same task again would produce the same result.

Why read the rest at all instead of answering 413 at the limit: a
signed agent's signature covers the SHA-256 of the body it sent
(`agentcrypto.canonical`). Hashing the remainder costs a few hundred
bytes of state, and lets the agent be authenticated exactly as it would
have been -- which is what makes it safe to write the failure onto the
task. A 413 would leave the task "running" for ever, and the ghost would
retry the upload, since it treats only a short list of statuses as
final. A body that runs past `DRAIN_FACTOR` times the limit is refused
with 413 outright, unauthenticated: nothing legitimate is that far over,
and draining without bound is its own denial of service.

The limit is on the result as the route would see it. A sealed body is
base64 of the ciphertext, 4/3 the size of what it carries, so the bytes
on the wire are allowed that much more. There is no compression on this
channel (the ghost does not send `Content-Encoding`), so there is no
decompressed size to bound separately.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

from . import agentcrypto

#: The path this guards. One route: every other agent route carries a
#: few kilobytes, and the import paths for operators have their own
#: streaming upload with its own limits.
_RESULT_PATH = re.compile(r"^/api/ghosts/tasks/\d+/result$")

#: Default 256 MiB. Generous on purpose: katana's default body budget is
#: 32 MB and a large nmap XML is tens of MB, so this is several times the
#: largest result a default task produces. It exists to stop the outlier,
#: not to shape ordinary work.
DEFAULT_MAX_RESULT_BYTES = 256 * 1024 * 1024

#: How far past the limit a body is drained (to verify its signature)
#: before it is cut off unauthenticated. See the module docstring.
DRAIN_FACTOR = 4

#: `request.state` key the route's authentication reads. Holds the size,
#: the limit and the SHA-256 of the body as it arrived on the wire.
STATE_KEY = "result_oversize"

#: What the failure says. `routers.agents._PERMANENT` matches this
#: phrase, so the task is failed rather than handed to another ghost.
MARK = "result too large"


def max_result_bytes() -> int:
    """`ODDJOB_MAX_RESULT_BYTES`, or the default. Read per request so a
    test (or an operator chasing a problem) can change it without a
    restart; a value that is not a positive integer means the default."""
    try:
        v = int(os.environ.get("ODDJOB_MAX_RESULT_BYTES", "") or 0)
    except ValueError:
        v = 0
    return v if v > 0 else DEFAULT_MAX_RESULT_BYTES


def _message(got: int, limit: int, sealed: bool) -> str:
    on_wire = " (sealed, on the wire)" if sealed else ""
    return (f"{MARK}: the ghost sent {got:,} bytes{on_wire}, over the "
            f"{limit:,}-byte limit set by ODDJOB_MAX_RESULT_BYTES. Nothing "
            f"from it was stored or imported. Narrow the task -- fewer "
            f"hosts, a lower crawl depth or body budget -- and run it again")


class ResultCap:
    """Pure ASGI rather than `BaseHTTPMiddleware`: the point is to see the
    body a chunk at a time, and that class reads it whole."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope.get("type") != "http" or scope.get("method") != "POST"
                or not _RESULT_PATH.match(scope.get("path", ""))):
            await self.app(scope, receive, send)
            return

        limit = max_result_bytes()
        hdrs = scope.get("headers") or []
        sealed = any(k.lower() == agentcrypto.SEALED_HEADER.lower().encode() and v.strip()
                     for k, v in hdrs)
        # base64 is 4/3, plus the nonce and tag and a little slack.
        wire_limit = limit * 4 // 3 + 1024 if sealed else limit
        declared = next((v for k, v in hdrs if k.lower() == b"content-length"), None)
        try:
            declared_n = int(declared) if declared is not None else None
        except ValueError:
            declared_n = None
        if declared_n is not None and declared_n <= wire_limit:
            # The server enforces Content-Length, so a body that declared
            # itself within the limit cannot exceed it. Untouched: the
            # ordinary result pays nothing for this guard.
            await self.app(scope, receive, send)
            return

        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        over = False
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            piece = msg.get("body", b"")
            total += len(piece)
            hasher.update(piece)
            if not over:
                if total > wire_limit:
                    over = True
                    chunks = []        # let it go now, not at the end
                else:
                    chunks.append(piece)
            if over and total > wire_limit * DRAIN_FACTOR:
                await _refuse(send, total, limit)
                return
            if not msg.get("more_body", False):
                break

        if not over:
            body = b"".join(chunks)
            chunks = []
        else:
            scope.setdefault("state", {})[STATE_KEY] = {
                "bytes": total, "limit": limit, "digest": hasher.hexdigest()}
            body = json.dumps({"status": "failed",
                               "error": _message(total, limit, sealed)}).encode()
        scope["headers"] = [(k, v) for k, v in hdrs if k.lower() != b"content-length"]
        scope["headers"].append((b"content-length", str(len(body)).encode()))

        sent = False

        async def replay():
            nonlocal sent
            if sent:
                # Anything after the body is the client going away.
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


async def _refuse(send, got: int, limit: int) -> None:
    payload = json.dumps({"detail": f"{MARK}: more than {DRAIN_FACTOR}x the "
                                    f"{limit:,}-byte limit ({got:,}+ bytes); "
                                    f"refused without reading the rest"}).encode()
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(payload)).encode()),
                            (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": payload})
