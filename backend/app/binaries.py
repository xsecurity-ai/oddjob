"""Programs people collected, and what Ghidra said about them.

Oddjob never opens such a file. A separate, optional container does (`ghidra/`),
and its answer is treated as hostile: the file it read may have taken it over.
`Result` takes that answer a line at a time and accepts nothing it does not
know, within the limits below.

The file and the answer are sealed under the server's own key, as a cloud
account is, and each piece is bound to its row, so one moved to another program
does not open. Rows go with their program and their project (ON DELETE CASCADE).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .events import broker
from .models import Binary, BinaryPart
from .security import SECRET

PIECE = 1 << 20
ENV_SECRET = "ODDJOB_GHIDRA_SECRET"
MIN_SECRET = 32
#: It asks every ten seconds while it has nothing to do.
SEEN_FOR = 60
#: Added to a run's time for fetching the file and sending the answer.
GRACE = timedelta(minutes=10)
MAX_ATTEMPTS = 2

# What an answer may hold. ghidra/scripts/OddjobExport.java stays under these.
MAX_RESULT = 64 << 20
MAX_LINE = 2 << 20
MAX_NAME = 300
MAX_STRING = 1000
MAX_CODE = 200_000
MAX_ROWS = {"sections": 1000, "imports": 20_000, "exports": 20_000,
            "strings": 50_000, "functions": 20_000}
MAX_CALLS = 200


class Unreadable(Exception):
    """A piece that is missing, altered, or sealed under another key."""


class BadResult(Exception):
    """An answer that is not one. `status` is what the worker is told."""

    def __init__(self, why: str, status: int = 422):
        super().__init__(why)
        self.status = status


# ------------------------------------------------------------------ sealing
def _cipher() -> ChaCha20Poly1305:
    return ChaCha20Poly1305(HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"oddjob-binary-v1").derive(SECRET.encode()))


def _aad(binary_id: int, kind: str, n: int) -> bytes:
    return f"binary:{binary_id}:{kind}:{n}".encode()


def seal(binary_id: int, kind: str, n: int, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + _cipher().encrypt(nonce, data, _aad(binary_id, kind, n))


def unseal(part: BinaryPart) -> bytes:
    try:
        return _cipher().decrypt(part.sealed[:12], part.sealed[12:],
                                 _aad(part.binary_id, part.kind, part.n))
    except InvalidTag:
        raise Unreadable("this program was stored under another ODDJOB_SECRET and "
                         "cannot be opened; delete it and upload it again") from None


def pack(binary_id: int, kind: str, n: int, value: Any) -> bytes:
    return seal(binary_id, kind, n, zlib.compress(
        json.dumps(value, separators=(",", ":")).encode(), 6))


def unpack(part: BinaryPart) -> Any:
    return json.loads(zlib.decompress(unseal(part)))


async def part(session: AsyncSession, binary_id: int, kind: str, n: int = 0
               ) -> BinaryPart:
    row = await session.get(BinaryPart, (binary_id, kind, n))
    if row is None:
        raise Unreadable("this part of the analysis is not there")
    return row


# ------------------------------------------------------------------ worker
class Seen:
    """When the worker last called. In memory: there is one process."""
    at: float | None = None


def secret() -> str | None:
    value = (os.environ.get(ENV_SECRET) or "").strip()
    return value if len(value) >= MIN_SECRET else None


def is_worker(authorization: str | None) -> bool:
    want = secret()
    given = (authorization or "").removeprefix("Bearer ").strip()
    # Hashed first, so neither the length nor the text is compared directly.
    return want is not None and hmac.compare_digest(
        hashlib.sha256(given.encode("utf-8", "replace")).digest(),
        hashlib.sha256(want.encode()).digest())


async def worker_state(session: AsyncSession) -> dict:
    """Whether a worker is there. One reading a file does not call meanwhile."""
    since = None if Seen.at is None else time.monotonic() - Seen.at
    busy = await session.scalar(select(func.count(Binary.id)).where(
        Binary.status == "running")) or 0
    return {"configured": secret() is not None,
            "connected": secret() is not None and since is not None
            and (since < SEEN_FOR or bool(busy)),
            "busy": bool(busy)}


NO_WORKER = (
    "No Ghidra worker is connected, so nothing can be analyzed. {why} A person who "
    "administers the Oddjob server starts it with the `ghidra` compose profile and "
    "ODDJOB_GHIDRA_SECRET; docs/binaries.md has the steps.")


def no_worker(state: dict) -> str:
    return NO_WORKER.format(why=(
        "It is set up but has not called in the last minute." if state["configured"]
        else "It is not set up on this server."))


async def limits(session: AsyncSession) -> dict:
    from .routers.settings import load_all
    s = await load_all(session)

    def n(key: str, least: int, most: int) -> int:
        v = s.get(key)
        return min(most, max(least, v if isinstance(v, int) else least))
    return {"max_bytes": n("binaries.max_mb", 1, 500) << 20,
            "quota": n("binaries.quota_gb", 1, 1000) << 30,
            "seconds": n("binaries.minutes", 5, 240) * 60}


async def changed(project_code: str) -> None:
    await broker.publish("binaries", action="update", project=project_code)


def fail(b: Binary, why: str) -> None:
    b.status, b.detail = "failed", why
    b.finished_at, b.ticket_hash = datetime.now(UTC), None


def overdue(b: Binary) -> bool:
    """Its worker went away, or never answered. -> True when it was changed."""
    if b.status != "running" or b.started_at is None or \
            datetime.now(UTC) < b.started_at + timedelta(seconds=b.seconds or 0) + GRACE:
        return False
    fail(b, "The worker did not answer in time.")
    return True


# ------------------------------------------------------------- the answer
#: Left out of any text: control characters, and those that reorder a line.
_DROP = dict.fromkeys((*range(9), *range(11, 32), *range(127, 160), 0x061c, 0x200b,
                       0x200e, 0x200f, *range(0x2028, 0x202f), *range(0x2066, 0x206a),
                       0xfeff))
_ADDRESS = re.compile(r"(?:[A-Za-z0-9_.\-]{1,60}:{1,2})?[0-9a-fA-F]{1,16}")
_PERMS = re.compile(r"[r-][w-][x-]")


def clean(value: Any, most: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise BadResult("text was expected")
    return value[:most].translate(_DROP).encode("utf-8", "replace").decode()


def _address(value: Any, empty: bool = False) -> str:
    if value == "" and empty:
        return ""
    if not isinstance(value, str) or not _ADDRESS.fullmatch(value):
        raise BadResult("an address was expected")
    return value


def _count(value: Any) -> int:
    if type(value) is not int or not 0 <= value < 1 << 63:
        raise BadResult("a number was expected")
    return value


def _calls(value: Any) -> list:
    if not isinstance(value, list) or len(value) > MAX_CALLS:
        raise BadResult("too many calls on one function")
    return [[_address(a, empty=True), clean(n, MAX_NAME)] for a, n in value]


_ROW = {
    "sections": lambda name, at, size, perms: [
        clean(name, MAX_NAME), _address(at), _count(size),
        perms if isinstance(perms, str) and _PERMS.fullmatch(perms) else "---"],
    "imports": lambda lib, name: [clean(lib, MAX_NAME), clean(name, MAX_NAME)],
    "exports": lambda at, name: [_address(at), clean(name, MAX_NAME)],
    "strings": lambda at, text: [_address(at), clean(text, MAX_STRING)],
    "functions": lambda at, name, size, kind, callers, callees: [
        _address(at), clean(name, MAX_NAME) or "?", _count(size),
        "thunk" if kind == "thunk" else "code", _count(callers), _count(callees)],
}
_INFO = ("format", "arch", "compiler", "compiler_spec", "image_base", "ghidra")


class Result:
    """One answer, checked as it arrives. Nothing is stored until it is whole."""

    def __init__(self, binary_id: int):
        self.id = binary_id
        self.size = 0
        self.rest = b""
        self.info: dict | None = None
        self.end: dict | None = None
        self.rows: dict[str, list] = {k: [] for k in MAX_ROWS}
        self.at: dict[str, int] = {}
        self.code: dict[int, bytes] = {}
        self.decompiled: set[int] = set()

    def feed(self, data: bytes) -> None:
        self.size += len(data)
        if self.size > MAX_RESULT:
            raise BadResult(f"it is larger than {MAX_RESULT >> 20} MB", 413)
        *lines, self.rest = (self.rest + data).split(b"\n")
        for line in lines:
            self._line(line)
        if len(self.rest) > MAX_LINE:
            raise BadResult("one line is too long", 413)

    def _line(self, raw: bytes) -> None:
        if not raw.strip():
            return
        if len(raw) > MAX_LINE:
            raise BadResult("one line is too long", 413)
        try:
            d = json.loads(raw)
            kind = d["k"]
            if self.end is not None:
                raise BadResult("something follows the end")
            if kind == "failed":
                raise Failed(clean(d["why"], 200) or "no reason given")
            if (kind == "info") != (self.info is None):
                raise BadResult("it does not begin with one summary")
            if kind == "info":
                self.info = {k: clean(d.get(k), MAX_NAME) for k in _INFO}
                self.info["functions_found"] = _count(d["functions_found"])
            elif kind in MAX_ROWS:
                self._rows(kind, d["v"])
            elif kind == "code":
                self._code(d)
            elif kind == "end":
                self.end = {k: _count(d[k]) for k in ("decompiled", "failed", "not_reached")}
            else:
                raise BadResult("a line of an unknown kind")
        except (ValueError, KeyError, TypeError, RecursionError):
            raise BadResult("a line that cannot be read") from None

    def _rows(self, kind: str, rows: Any) -> None:
        have = self.rows[kind]
        if not isinstance(rows, list) or len(have) + len(rows) > MAX_ROWS[kind]:
            raise BadResult(f"too many {kind}")
        for r in rows:
            row = _ROW[kind](*r)
            if kind == "functions":
                if row[0] in self.at:
                    raise BadResult("a function is there twice")
                self.at[row[0]] = len(have)
            have.append(row)

    def _code(self, d: dict) -> None:
        n = self.at.get(_address(d["at"]))
        if n is None or n in self.code:
            raise BadResult("code for no listed function")
        c = d["c"]
        if isinstance(c, str) and len(c) > MAX_CODE:
            raise BadResult("one function is too long", 413)
        if c is not None:
            self.decompiled.add(n)
        self.code[n] = pack(self.id, "code", n, {
            "c": None if c is None else clean(c, MAX_CODE),
            "callers": _calls(d["callers"]), "callees": _calls(d["callees"])})

    def parts(self) -> list[dict]:
        """What to store. Refuses an answer that stops half way."""
        if self.rest.strip():
            self._line(self.rest)
            self.rest = b""
        if self.info is None or self.end is None:
            raise BadResult("it is not complete")
        functions = [[*r, n in self.decompiled] for n, r in enumerate(self.rows["functions"])]
        overview = {**self.info, **self.end,
                    "strings_listed": len(self.rows["strings"]),
                    "functions_listed": len(functions),
                    **{k: self.rows[k] for k in ("sections", "imports", "exports")}}
        whole = {"overview": overview, "functions": functions,
                 "strings": self.rows["strings"]}
        return [{"binary_id": self.id, "kind": k, "n": 0, "sealed": pack(self.id, k, 0, v)}
                for k, v in whole.items()] + [
            {"binary_id": self.id, "kind": "code", "n": n, "sealed": s}
            for n, s in self.code.items()]


class Failed(Exception):
    """The worker says that Ghidra could not read the file."""


# ------------------------------------------------------------------ reading
def _shown(rows: list, q: str, *columns: int) -> list:
    want = q.casefold()
    return [r for r in rows if not want or any(want in r[c].casefold() for c in columns)]


def read_overview(p: BinaryPart, q: str, most: int = 300) -> dict:
    d = unpack(p)
    imports = _shown(d.pop("imports"), q, 0, 1)
    exports = _shown(d.pop("exports"), q, 1)
    sections = d.pop("sections")
    return {
        **d, "sections": [dict(zip(("name", "address", "size", "permissions"), r, strict=True))
                          for r in sections[:most]],
        "imports": [{"library": a, "name": b} for a, b in imports[:most]],
        "imports_total": len(imports),
        "exports": [{"address": a, "name": b} for a, b in exports[:most]],
        "exports_total": len(exports)}


def _function(r: list) -> dict:
    return dict(zip(("address", "name", "size", "kind", "callers", "callees", "decompiled"),
                    r, strict=True))


def read_functions(p: BinaryPart, q: str, sort: str, limit: int, offset: int) -> dict:
    rows = _shown(unpack(p), q.removeprefix("0x"), 0, 1)
    if sort != "address":
        rows.sort(key=lambda r: -r[{"size": 2, "callers": 4}[sort]])
    return {"items": [_function(r) for r in rows[offset:offset + limit]], "matched": len(rows)}


def read_strings(p: BinaryPart, q: str, limit: int, offset: int) -> dict:
    rows = _shown(unpack(p), q, 1)
    return {"items": [{"address": a, "text": t} for a, t in rows[offset:offset + limit]],
            "matched": len(rows)}


def find_function(p: BinaryPart, which: str) -> list[tuple[int, dict]]:
    """By address, else by exact name, else by the last part of a name."""
    rows = list(enumerate(unpack(p)))
    which = which.strip()
    at = which.lower().removeprefix("0x").lstrip("0")
    for test in (lambda r: r[0].lower().lstrip("0") == at, lambda r: r[1] == which,
                 lambda r: r[1].rsplit("::", 1)[-1] == which):
        if got := [(n, _function(r)) for n, r in rows if test(r)]:
            return got
    return []


def read_code(p: BinaryPart, start: int, count: int, most: int = 40_000) -> dict:
    d = unpack(p)
    lines = (d["c"] or "").split("\n")
    shown: list[str] = []
    room = most
    for line in lines[start - 1:start - 1 + count]:
        # A single line longer than that is cut, so that the next read moves on.
        if shown and len(line) + 1 > room:
            break
        shown.append(line[:most])
        room -= len(line) + 1
    end = start + len(shown)

    def calls(of: str) -> list:
        return [{"address": a or None, "name": n} for a, n in d[of]]
    return {"code": "\n".join(shown) if d["c"] is not None else None, "start": start,
            "total_lines": len(lines) if d["c"] is not None else 0,
            "next_start": end if d["c"] is not None and end <= len(lines) else None,
            "called_by": calls("callers"), "calls": calls("callees")}
