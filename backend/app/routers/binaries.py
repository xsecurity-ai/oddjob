"""Programs collected in an engagement, and the worker that reads them.

Two callers. `router` is for people and models, by project role like everything
else. `worker` is the Ghidra container (`ghidra/`), which has a secret of its own
and three calls: the next file, its bytes, and the answer.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import delete, func, insert, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import ClientDisconnect

from .. import audit
from .. import binaries as bins
from ..db import SessionLocal, get_session, release
from ..models import ROLE_ORDER, Binary, BinaryPart, Project, User
from ..repos import service as repos
from ..security import effective_role, get_current_user, is_person, require_project

router = APIRouter(prefix="/api/binaries", tags=["binaries"])
worker = APIRouter(prefix="/api/ghidra", tags=["binaries"], include_in_schema=True)

Name = Query(..., min_length=1, max_length=255)
Q = Annotated[str, Query(max_length=200)]
#: One more than a page: how a tool learns whether there is another.
Limit = Annotated[int, Query(ge=1, le=501)]
Offset = Annotated[int, Query(ge=0)]


class BinaryOut(BaseModel):
    id: int
    project_code: str
    name: str
    size: int
    sha256: str | None
    sha1: str | None
    md5: str | None
    status: str
    detail: str | None
    created_by: str | None
    created_at: datetime
    requested_by: str | None
    started_at: datetime | None
    finished_at: datetime | None


def _out(b: Binary, code: str) -> dict:
    return BinaryOut(project_code=code, **{
        k: getattr(b, k) for k in BinaryOut.model_fields if k != "project_code"}
    ).model_dump(mode="json")


def _in_tool() -> bool:
    from ..toolrun import IN_TOOL
    return IN_TOOL.get()


def _person(request: Request, what: str) -> None:
    if _in_tool() or not is_person(request):
        raise HTTPException(403, f"{what} needs a signed-in person in Oddjob; an "
                                 f"API key or the assistant cannot do it")


async def _load(session: AsyncSession, user: User, binary_id: int,
                minimum: str = "readonly") -> tuple[Binary, Project]:
    b = await session.get(Binary, binary_id)
    role = await effective_role(session, user, b.project_id) if b else None
    if b is None or role is None or b.status == "uploading":
        raise HTTPException(404, "binary not found")
    if ROLE_ORDER[role] < ROLE_ORDER[minimum]:
        raise HTTPException(403, f"{minimum} access is required for this")
    if bins.overdue(b):
        await session.commit()
    return b, await session.get(Project, b.project_id)


async def _read(session: AsyncSession, request: Request, user: User, binary_id: int
                ) -> Binary:
    """A program that has been analyzed, for somebody who may read its code."""
    # As for a repository's files: code carries secrets, so not for readonly.
    b, pr = await _load(session, user, binary_id, "user")
    who = ("person" if not _in_tool() and is_person(request)
           else "agent" if audit.current_actor() == "agent" else "mcp")
    if why := await repos.source_refusal(session, who, pr):
        raise HTTPException(403, why)
    if b.status != "done":
        raise HTTPException(409, {
            "new": "This file has not been analyzed yet. Start it with analyze_binary.",
            "queued": "This file is waiting for the Ghidra worker. Try again in a minute.",
            "running": "Ghidra is reading this file. It can take several minutes.",
        }.get(b.status, f"The analysis failed: {b.detail}"))
    return b


async def _drain(request: Request, most: int = 16 << 20) -> None:
    """Read a little more of a refused body. A caller still sending does not see
    an answer that comes with a closed connection."""
    try:
        async with asyncio.timeout(10):
            async for chunk in request.stream():
                most -= len(chunk)
                if most < 0:
                    return
    except (TimeoutError, RuntimeError, ClientDisconnect):
        return


async def _open(session: AsyncSession, binary_id: int, kind: str, fn, *args, n: int = 0):
    """Unseal and read one piece away from the event loop."""
    try:
        p = await bins.part(session, binary_id, kind, n)
        await release(session)
        return await asyncio.to_thread(fn, p, *args)
    except bins.Unreadable as e:
        raise HTTPException(409, str(e)) from None


# ------------------------------------------------------------------- files
@router.get("")
async def list_binaries(limit: Limit = 200, offset: Offset = 0,
                        pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    """The project's programs, newest first, and whether Ghidra is connected."""
    rows = (await session.execute(
        select(Binary).where(Binary.project_id == pr.id, Binary.status != "uploading")
        .order_by(Binary.id.desc()).limit(limit).offset(offset))).scalars().all()
    return {"items": [_out(b, pr.code) for b in rows],
            "worker": await bins.worker_state(session)}


@router.post("", status_code=201)
async def upload_binary(request: Request, response: Response, name: str = Name,
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Store a program; the body is the file. The same bytes twice are one file."""
    _person(request, "uploading a program")
    label = " ".join("".join(c for c in name if c.isprintable()).split())
    label = re.split(r"[/\\]", label)[-1][:255]
    if not label:
        raise HTTPException(422, "name: a name is required")
    lim = await bins.limits(session)
    too_big = HTTPException(413, f"the file is over the {lim['max_bytes'] >> 20} MB limit")
    if (request.headers.get("content-length") or "0").isdigit() and \
            int(request.headers.get("content-length") or 0) > lim["max_bytes"]:
        await _drain(request)
        raise too_big
    # What an interrupted upload left behind.
    await session.execute(delete(Binary).where(
        Binary.status == "uploading",
        Binary.updated_at < datetime.now(UTC) - timedelta(hours=1)))
    used = await session.scalar(select(func.coalesce(func.sum(Binary.size), 0)))
    if used >= lim["quota"]:
        raise HTTPException(507, f"program files already use the {lim['quota'] >> 30} GB "
                                 f"allowed. Delete one, or raise the limit in Site Config")
    code, pid = pr.code, pr.id
    b = Binary(project_id=pid, name=label, status="uploading", created_by=user.username)
    session.add(b)
    await session.commit()
    bid = b.id
    size, n, buf = 0, 0, bytearray()
    sums = [hashlib.sha256(), hashlib.sha1(usedforsecurity=False),
            hashlib.md5(usedforsecurity=False)]

    async def store(data: bytes, at: int) -> None:
        # A transaction for each piece: a slow upload must not hold one open.
        session.add(BinaryPart(binary_id=bid, kind="file", n=at,
                               sealed=bins.seal(bid, "file", at, data)))
        await session.commit()
        session.expunge_all()
    try:
        async for chunk in request.stream():
            size += len(chunk)
            if size > lim["max_bytes"]:
                raise too_big
            buf += chunk
            while len(buf) >= bins.PIECE:
                piece = bytes(buf[:bins.PIECE])
                del buf[:bins.PIECE]
                for h in sums:
                    h.update(piece)
                await store(piece, n)
                n += 1
        if not size:
            raise HTTPException(422, "the uploaded file is empty")
        if buf:
            for h in sums:
                h.update(buf)
            await store(bytes(buf), n)
        b = await session.get(Binary, bid)
        b.sha256, b.sha1, b.md5 = (h.hexdigest() for h in sums)
        b.size, b.status = size, "new"
        sha = b.sha256
        await audit.record(session, "ui", "binary.upload", user=user, project_code=code,
                           detail=f"uploaded program {bid} ({label}, {size} bytes)")
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
            await session.execute(delete(Binary).where(Binary.id == bid))
            await session.commit()
            b = (await session.execute(select(Binary).where(
                Binary.project_id == pid, Binary.sha256 == sha))).scalar_one()
            response.status_code = 200
    except BaseException:
        async with SessionLocal() as s:
            await s.execute(delete(Binary).where(Binary.id == bid,
                                                 Binary.status == "uploading"))
            await s.commit()
        raise
    await bins.changed(code)
    return _out(b, code)


@router.get("/{binary_id}")
async def get_binary(binary_id: int, user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    b, pr = await _load(session, user, binary_id)
    return {**_out(b, pr.code), "worker": await bins.worker_state(session)}


@router.delete("/{binary_id}")
async def delete_binary(binary_id: int, request: Request,
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Delete a program and its analysis, for good."""
    _person(request, "deleting a program")
    b, pr = await _load(session, user, binary_id, "user")
    await audit.record(session, "ui", "binary.delete", user=user, project_code=pr.code,
                       detail=f"deleted program {b.id} ({b.name}) and its analysis")
    await session.execute(delete(Binary).where(Binary.id == b.id))
    await session.commit()
    await bins.changed(pr.code)
    return {"deleted": binary_id}


async def _pieces(binary_id: int) -> AsyncIterator[bytes]:
    n = 0
    while True:
        async with SessionLocal() as s:
            p = await s.get(BinaryPart, (binary_id, "file", n))
        if p is None:
            return
        yield bins.unseal(p)
        n += 1


async def _file(binary_id: int, name: str) -> StreamingResponse:
    pieces = _pieces(binary_id)
    try:
        # The first before the headers, while it can still be an error.
        first = await anext(pieces)
    except (bins.Unreadable, StopAsyncIteration) as e:
        raise HTTPException(409, str(e) or "the file is not there") from None

    async def body():
        yield first
        async for p in pieces:
            yield p
    return StreamingResponse(body(), media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "Cache-Control": "no-store"})


@router.get("/{binary_id}/download")
async def download_binary(binary_id: int, request: Request,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """The file as it was uploaded."""
    _person(request, "downloading a program")
    b, pr = await _load(session, user, binary_id, "user")
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", b.name)
    await audit.record(session, "ui", "binary.download", user=user, project_code=pr.code,
                       detail=f"downloaded program {b.id} ({b.name})")
    await session.commit()
    return await _file(binary_id, name)


# ---------------------------------------------------------------- analysis
@router.post("/{binary_id}/analyze")
async def analyze_binary(binary_id: int, again: bool = False,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Queue it for Ghidra. One that is done, or on its way, is only reported."""
    b, pr = await _load(session, user, binary_id, "user")
    state = await bins.worker_state(session)
    if b.status in ("queued", "running") or (b.status == "done" and not again):
        return {**_out(b, pr.code), "worker": state, "started": False}
    if not state["connected"]:
        raise HTTPException(503, bins.no_worker(state))
    b.status, b.detail, b.attempts = "queued", None, 0
    b.requested_by, b.requested_at = user.username, datetime.now(UTC)
    b.started_at = b.finished_at = None
    await audit.record(session, audit.current_actor(), "binary.analyze", user=user,
                       project_code=pr.code, detail=f"queued program {b.id} ({b.name}) "
                                                    f"for Ghidra")
    await session.commit()
    await bins.changed(pr.code)
    return {**_out(b, pr.code), "worker": state, "started": True}


@router.get("/{binary_id}/overview")
async def binary_overview(binary_id: int, request: Request, q: Q = "",
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Format, architecture, hashes, sections, imports and exports."""
    b = await _read(session, request, user, binary_id)
    about = {k: getattr(b, k) for k in ("id", "name", "size", "sha256", "sha1", "md5")}
    return {**about, **await _open(session, binary_id, "overview", bins.read_overview, q)}


@router.get("/{binary_id}/functions")
async def binary_functions(binary_id: int, request: Request, q: Q = "",
                           sort: Literal["address", "size", "callers"] = "address",
                           limit: Limit = 100, offset: Offset = 0,
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Functions whose name or address contains `q`."""
    await _read(session, request, user, binary_id)
    return await _open(session, binary_id, "functions", bins.read_functions,
                       q, sort, limit, offset)


@router.get("/{binary_id}/function")
async def read_function(binary_id: int, request: Request,
                        function: Annotated[str, Query(min_length=1, max_length=300)],
                        start: Annotated[int, Query(ge=1)] = 1,
                        count: Annotated[int, Query(ge=1, le=5000)] = 800,
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """One function: its decompiled C, who calls it and what it calls."""
    await _read(session, request, user, binary_id)
    got = await _open(session, binary_id, "functions", bins.find_function, function)
    if not got:
        raise HTTPException(404, "no such function in this program")
    if len(got) > 1:
        return {"matches": [f for _, f in got[:50]],
                "note": "Several functions have this name. Ask again by address."}
    n, about = got[0]
    note = {} if about["decompiled"] else {"code": None, "note": (
        "This is a thunk: it only jumps to another function."
        if about["kind"] == "thunk" else
        "Ghidra could not decompile this function, or did not reach it in time.")}
    if await session.get(BinaryPart, (binary_id, "code", n)) is None:
        return {**about, **note}
    code = await _open(session, binary_id, "code", bins.read_code, start, count, n=n)
    return {**about, **code, **note}


@router.get("/{binary_id}/strings")
async def binary_strings(binary_id: int, request: Request, q: Q = "",
                         limit: Limit = 100, offset: Offset = 0,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Strings that contain `q`."""
    await _read(session, request, user, binary_id)
    return await _open(session, binary_id, "strings", bins.read_strings, q, limit, offset)


# ------------------------------------------------------- the worker's calls
async def _worker(request: Request) -> None:
    if not bins.is_worker(request.headers.get("authorization")):
        raise HTTPException(401, "not the Ghidra worker")
    bins.Seen.at = time.monotonic()


async def _job(request: Request, session: AsyncSession, lock: bool = False) -> Binary:
    """The run this ticket names, while it is running."""
    ticket = request.headers.get("x-ghidra-job", "")
    q = select(Binary).where(Binary.status == "running", Binary.ticket_hash
                             == hashlib.sha256(ticket.encode()).hexdigest())
    b = (await session.execute(q.with_for_update() if lock else q)).scalar_one_or_none()
    if b is None or bins.overdue(b):
        await session.commit()
        raise HTTPException(404, "no such job")
    return b


@worker.post("/next", dependencies=[Depends(_worker)])
async def next_job(session: AsyncSession = Depends(get_session)):
    """The oldest file waiting, or 204. It is told nothing about whose it is."""
    await session.execute(text("SELECT pg_advisory_xact_lock(hashtext('ghidra-next'))"))
    lim = await bins.limits(session)
    # There is one worker and it is asking, so what it was doing has stopped.
    for b in (await session.execute(select(Binary).where(
            Binary.status == "running").with_for_update())).scalars():
        if b.attempts >= bins.MAX_ATTEMPTS:
            bins.fail(b, "The worker stopped twice while reading this file. It may "
                         "need more memory.")
        else:
            b.status, b.ticket_hash = "queued", None
    await session.flush()
    b = (await session.execute(
        select(Binary).where(Binary.status == "queued")
        .order_by(Binary.requested_at, Binary.id).limit(1).with_for_update()
    )).scalar_one_or_none()
    if b is None:
        await session.commit()
        return Response(status_code=204)
    ticket = secrets.token_urlsafe(32)
    b.status, b.started_at, b.seconds = "running", datetime.now(UTC), lim["seconds"]
    b.ticket_hash = hashlib.sha256(ticket.encode()).hexdigest()
    b.attempts += 1
    out = {"job": ticket, "sha256": b.sha256, "size": b.size, "seconds": b.seconds}
    code = (await session.get(Project, b.project_id)).code
    await session.commit()
    await bins.changed(code)
    return out


@worker.get("/file", dependencies=[Depends(_worker)])
async def job_file(request: Request, session: AsyncSession = Depends(get_session)):
    b = await _job(request, session)
    bid = b.id
    await release(session)
    return await _file(bid, "program")


@worker.post("/result", dependencies=[Depends(_worker)])
async def job_result(request: Request, session: AsyncSession = Depends(get_session)):
    """What Ghidra found, as JSON lines. Anything wrong with it fails the job."""
    b = await _job(request, session)
    bid = b.id
    await release(session)
    why, status, parts = None, 200, []
    result = bins.Result(bid)
    try:
        async with asyncio.timeout(bins.GRACE.total_seconds()):
            buf = bytearray()
            async for chunk in request.stream():
                buf += chunk
                if len(buf) >= bins.PIECE:
                    data, buf = bytes(buf), bytearray()
                    await asyncio.to_thread(result.feed, data)
            await asyncio.to_thread(result.feed, bytes(buf))
            parts = await asyncio.to_thread(result.parts)
    except bins.Failed as e:
        why = f"{str(e)[:1].upper()}{str(e)[1:]}."
    except bins.BadResult as e:
        why, status = f"The worker's answer was refused: {e}.", e.status
    except TimeoutError:
        why, status = "The worker's answer did not arrive in time.", 408
    b = await _job(request, session, lock=True)
    code = (await session.get(Project, b.project_id)).code
    if why:
        bins.fail(b, why)
    else:
        await session.execute(delete(BinaryPart).where(
            BinaryPart.binary_id == bid, BinaryPart.kind != "file"))
        for i in range(0, len(parts), 500):
            await session.execute(insert(BinaryPart), parts[i:i + 500])
        b.status, b.detail, b.finished_at, b.ticket_hash = (
            "done", None, datetime.now(UTC), None)
    await session.commit()
    await bins.changed(code)
    if status != 200:
        await _drain(request)
        raise HTTPException(status, why)
    return {"ok": True}
