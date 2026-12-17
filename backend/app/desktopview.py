"""The desktop viewer socket: raw RFB in, raw RFB out, and nothing else.

A recording shows the operator a real desktop now -- the Ghost's Chromium
under Xvfb speaking RFB -- rather than a JPEG screencast plus buttons. The
control socket (`app/livedrive.py`) keeps its JSON vocabulary for the
operator's commands; this second socket carries ONLY binary desktop bytes,
because noVNC speaks RFB and nothing else, and wrapping a byte stream in
JSON envelopes would be a second protocol to get wrong.

    control socket  ──JSON──▶  /api/credentials/live     (start, save, stop)
    viewer socket   ──binary─▶ /api/credentials/desktop   (RFB both ways)

# Who may attach

Exactly the operator the control socket admits: same user cookie, same
one-time owner token (sent as the FIRST JSON frame, never in the URL),
same project `user` role, same job, same Ghost. There is no parameter for
a Ghost, a host or a port -- the destination is the job's own BROWSER
stream on the tunnel that job is already using -- so a viewer cannot be
pointed at an arbitrary endpoint even by a request that names one.

One viewer per job. A second attempt is refused rather than sharing: two
noVNC clients on one RFB stream would each answer the server's handshake,
which is a corrupt desktop for both.

# The order that matters

`{"t":"ready"}` goes to the viewer, THEN `{"a":"rfb_open"}` to the Ghost.
The Ghost buffers whatever it sends until a viewer exists, and this module
buffers whatever the viewer sends until the Ghost is streaming, so neither
side can lose the first bytes of the handshake -- which is the one loss
that makes noVNC fail with a protocol error and no explanation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from urllib.parse import parse_qs, unquote

from sqlalchemy import select
from starlette.websockets import WebSocket, WebSocketDisconnect

from .db import SessionLocal
from .livebrowser import live
from .models import Agent, BrowserJob, Project, TestAccount, User
from .security import COOKIE, ROLE_ORDER, decode_token, effective_role

log = logging.getLogger("oddjob.desktopview")

PATH = "/api/credentials/desktop"

#: How long the first `auth` frame may take. The same click that opens the
#: control socket opens this one; a minute of silence is not that click.
AUTH_TIMEOUT = 10.0

#: How long the viewer's bytes are held before the Ghost's stream exists.
#: Past this the viewer is told the browser has not opened, rather than
#: being handed a socket that looks connected and never paints.
OPEN_GRACE = 45.0


def _frame(t: str, **kw) -> str:
    return json.dumps({"t": t, **kw}, separators=(",", ":"))


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class DesktopView:
    """ASGI middleware that routes exactly one WebSocket path."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "websocket" or scope.get("path") != PATH:
            await self.app(scope, receive, send)
            return
        await _serve(WebSocket(scope, receive, send), scope)


async def _serve(ws: WebSocket, scope) -> None:
    await ws.accept()
    qs = {
        k: v[0] for k, v in parse_qs((scope.get("query_string") or b"").decode("latin-1")).items()
    }
    project_code = unquote(qs.get("project", "")).strip().upper()
    # `viewer` names the KIND of viewer, which today is only `desktop`. It
    # is checked rather than ignored so a future kind cannot be selected by
    # a client that this module has no behaviour for.
    if qs.get("viewer", "desktop") != "desktop":
        await _close(ws, "unknown viewer", 1008)
        return
    try:
        opening = await asyncio.wait_for(ws.receive_json(), timeout=AUTH_TIMEOUT)
        token = str(opening.get("token") or "") if opening.get("t") == "auth" else ""
    except (TimeoutError, ValueError, WebSocketDisconnect, AttributeError):
        await _close(ws, "viewer authentication required", 1008)
        return
    try:
        job_id = int(qs.get("job", ""))
    except (TypeError, ValueError):
        job_id = 0

    async with SessionLocal() as session:
        user = await _user(ws, session)
        if user is None:
            await _close(ws, "not signed in", 1008)
            return
        pr = (
            await session.execute(select(Project).where(Project.code == project_code))
        ).scalar_one_or_none()
        if pr is None:
            await _close(ws, f"no project {project_code!r}", 1008)
            return
        role = await effective_role(session, user, pr.id)
        if role is None or ROLE_ORDER[role] < ROLE_ORDER["user"]:
            await _close(
                ws,
                f"watching a recording needs `user` on {pr.code}; you have {role or 'no access'}",
                1008,
            )
            return
        job = await session.get(BrowserJob, job_id)
        if job is None or job.project_id != pr.id or job.closed_at is not None:
            await _close(ws, "no such recording job", 1008)
            return
        if job.requested_by != user.id:
            await _close(ws, "this recording belongs to another operator", 1008)
            return
        if not token or job.owner_token_hash != _hash(token):
            await _close(ws, "wrong owner token for this recording", 1008)
            return
        if job.account_id is not None:
            account = await session.get(TestAccount, job.account_id)
            if (
                account is None
                or account.project_id != pr.id
                or account.origin != job.origin
                or account.retired_at is not None
            ):
                await _close(ws, "this recording has no active account on this origin", 1008)
                return
        ghost = await session.get(Agent, job.agent_id) if job.agent_id else None
        if (
            ghost is None
            or ghost.project_id != pr.id
            or ghost.status == "disabled"
            or not ghost.kex_public_key
        ):
            await _close(ws, "the assigned Ghost has no sealed project channel", 1008)
            return

    rec = live.get(job.id)
    if rec is None:
        # The control socket opens the relay before this one can exist, so
        # a viewer with no relay is either a closed dialog or a request
        # that skipped the control stream entirely. Both are refusals.
        await _close(ws, "this recording is not being driven", 1008)
        return
    if rec.viewer and rec.viewer != user.id:
        await _close(ws, "this recording already has a viewer", 1008)
        return
    if rec.viewer_attached:
        # An RFB session is a stateful handshake: a second noVNC cannot
        # resume the first one's framebuffer, and replaying pixels to it
        # would show a desktop with no working mouse. Refused honestly --
        # reopen the recording instead.
        await _close(
            ws,
            "this recording's desktop has already been opened; "
            "RFB cannot be resumed by a second viewer. Stop this "
            "recording and open a new one.",
            1008,
        )
        return
    rec.viewer = user.id
    rec.viewer_attached = True
    try:
        await ws.send_text(_frame("ready", job=job.id, origin=job.origin, viewer="desktop"))
        if not await _open(ws, rec):
            return
        await _pump(ws, rec)
    except WebSocketDisconnect:
        pass
    except Exception as e:  # noqa: BLE001
        log.warning("desktop viewer %d ended: %s", job.id, type(e).__name__)
    finally:
        if rec.viewer == user.id:
            rec.viewer = 0
            rec.desktop_ready = False
            rec.rfb_opened = False


async def _open(ws: WebSocket, rec) -> bool:
    """`rfb_open` to the Ghost, once. -> whether the desktop can be pumped.

    After `ready` this socket is BINARY ONLY, so a failure here cannot be
    reported as JSON on it (noVNC would parse it as RFB). It is a close
    with a code and reason, and the operator's control socket is told in
    words it can render.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + OPEN_GRACE
    while not rec.stream and loop.time() < deadline:
        await asyncio.sleep(0.2)
    if not rec.stream:
        await _fail(
            ws,
            rec,
            1011,
            "no browser has attached to this recording yet, so there is no desktop to show",
        )
        return False
    if not await live.open_desktop(rec.job_id):
        await _fail(
            ws, rec, 1011, "the browser's stream is not reachable; the desktop was not opened"
        )
        return False
    return True


async def _fail(ws: WebSocket, rec, code: int, why: str) -> None:
    log.info("desktop viewer %d refused: %s", rec.job_id, why)
    rec.note = why
    try:
        await ws.close(code=code, reason=why[:120])
    except Exception:  # noqa: BLE001
        pass


async def _pump(ws: WebSocket, rec) -> None:
    """Both directions, binary only, until either side ends.

    Two tasks rather than one loop with a timeout: a desktop that goes quiet
    (a static page) must not read as a dead one, and a viewer that goes
    quiet must not stop the Ghost's damage rectangles arriving.
    """
    from_ghost = asyncio.create_task(_to_viewer(ws, rec))
    from_viewer = asyncio.create_task(_from_viewer(ws, rec))
    try:
        done, pending = await asyncio.wait(
            {from_ghost, from_viewer}, return_when=asyncio.FIRST_COMPLETED
        )
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        for t in (from_ghost, from_viewer):
            t.cancel()
        await asyncio.gather(from_ghost, from_viewer, return_exceptions=True)


async def _to_viewer(ws: WebSocket, rec) -> None:
    while True:
        chunk = await rec.rfb_in.get()
        if chunk is None:
            # The Ghost's stream ended. Say so as text -- the one thing on
            # this socket that is not RFB -- and close: a viewer left open
            # on a stream that is gone is a frozen picture that looks live.
            await _fail(ws, rec, 1000, "the browser's desktop stream ended")
            return
        await ws.send_bytes(chunk)


async def _from_viewer(ws: WebSocket, rec) -> None:
    while True:
        msg = await ws.receive()
        if msg.get("type") == "websocket.disconnect":
            return
        data = msg.get("bytes")
        if data:
            if not await live.rfb_write(rec.job_id, data):
                await _fail(ws, rec, 1011, "the browser is not connected")
                return
            continue
        text = msg.get("text")
        if text:
            # After `ready` this socket is binary only. A text frame is a
            # client mistake; it is NOT echoed back as JSON (that would be
            # RFB garbage to the other end) and it must not reach the RFB
            # server as bytes. Ignored, logged.
            log.info("desktop viewer %d: ignored a text frame after ready", rec.job_id)


async def _close(ws: WebSocket, why: str, code: int) -> None:
    """A refusal BEFORE `ready`. After `ready` nothing text is ever sent."""
    log.info("desktop viewer closed: %s", why)
    try:
        await ws.send_text(_frame("error", detail=why))
        await ws.close(code=code)
    except Exception:  # noqa: BLE001
        pass


async def _user(ws: WebSocket, session) -> User | None:
    token = ws.cookies.get(COOKIE)
    if not token:
        return None
    ident = decode_token(token)
    if not ident:
        return None
    try:
        u = await session.get(User, int(ident.get("sub")))
    except (TypeError, ValueError):
        return None
    return u if u is not None and u.is_active else None
