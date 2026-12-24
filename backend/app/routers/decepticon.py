"""The per-project Decepticon integration: switch, sync token, pushed files."""
from __future__ import annotations

import hashlib
import re
import secrets
import zlib
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from .. import decepticon, decepticon_sync
from ..db import get_session
from ..events import broker
from ..models import DecepticonFile, DecepticonLink, Project
from ..security import require_project

router = APIRouter(prefix="/api", tags=["decepticon"])

TOKEN_PREFIX = "odc_"
#: Stored bytes per project, before compression.
PROJECT_LIMIT = 2 * 1024 ** 3


class LinkIn(BaseModel):
    enabled: bool
    #: Issue a new token, ending the old one.
    rotate: bool = False


class FileOut(BaseModel):
    id: int
    engagement: str
    path: str
    size: int
    note: str
    updated_at: datetime


class LinkOut(BaseModel):
    enabled: bool = False
    token_prefix: str | None = None
    #: Only in the answer to the request that created it.
    token: str | None = None
    last_sync_at: datetime | None = None
    files: int = 0
    findings: int = 0
    unmatched: int = 0


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def _state(session: AsyncSession, pr: Project, token: str | None = None) -> LinkOut:
    link = await session.get(DecepticonLink, pr.id)
    notes = (await session.execute(
        select(DecepticonFile.note).where(DecepticonFile.project_id == pr.id))).scalars().all()
    if link is None:
        return LinkOut(files=len(notes))
    return LinkOut(
        enabled=link.enabled, token_prefix=link.token_prefix, token=token,
        last_sync_at=link.last_sync_at, files=len(notes),
        findings=sum(n.startswith(("filed", "already filed")) for n in notes),
        unmatched=notes.count(decepticon.UNMATCHED))


@router.get("/projects/{project}/decepticon", response_model=LinkOut)
async def get_link(pr: Project = Depends(require_project("user")),
                   session: AsyncSession = Depends(get_session)):
    return await _state(session, pr)


@router.put("/projects/{project}/decepticon", response_model=LinkOut)
async def set_link(body: LinkIn, pr: Project = Depends(require_project("admin")),
                   session: AsyncSession = Depends(get_session)):
    link = await session.get(DecepticonLink, pr.id)
    if link is None:
        link = DecepticonLink(project_id=pr.id)
        session.add(link)
    token = None
    link.enabled = body.enabled
    if body.enabled and (body.rotate or not link.token_hash):
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        link.token_hash, link.token_prefix = _digest(token), token[:10]
    await session.commit()
    return await _state(session, pr, token)


@router.get("/projects/{project}/decepticon/files", response_model=list[FileOut])
async def list_files(pr: Project = Depends(require_project("user")),
                     session: AsyncSession = Depends(get_session),
                     limit: int = Query(5000, ge=1, le=5000),
                     offset: int = Query(0, ge=0)):
    rows = (await session.execute(
        select(DecepticonFile).options(defer(DecepticonFile.content))
        .where(DecepticonFile.project_id == pr.id)
        .order_by(DecepticonFile.engagement, DecepticonFile.path)
        .offset(offset).limit(limit))).scalars()
    return [FileOut.model_validate(r, from_attributes=True) for r in rows]


@router.get("/projects/{project}/decepticon/files/{file_id}")
async def download_file(file_id: int, pr: Project = Depends(require_project("user")),
                        session: AsyncSession = Depends(get_session)):
    row = await session.get(DecepticonFile, file_id)
    if row is None or row.project_id != pr.id:
        raise HTTPException(404, "no such file")
    # ASCII only: a response header cannot carry the rest.
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", row.path.rsplit("/", 1)[-1]) or "file"
    # Always a download: these are a target's responses, not pages to render.
    return Response(zlib.decompress(row.content), media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/decepticon/client")
async def client_script():
    return FileResponse(Path(decepticon_sync.__file__), filename="decepticon_sync.py",
                        media_type="text/x-python")


# ------------------------------------------------- the sync client's two calls
async def _linked(request: Request,
                  session: AsyncSession = Depends(get_session)) -> DecepticonLink:
    """The project a sync token belongs to. The token opens nothing else."""
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    link = None
    if token.startswith(TOKEN_PREFIX):
        link = await session.scalar(select(DecepticonLink).where(
            DecepticonLink.token_hash == _digest(token)))
    if link is None or not link.enabled:
        raise HTTPException(401, "not a live Decepticon sync token")
    return link


Engagement = Query(..., min_length=1, max_length=120, pattern=r"^[\w. -]+$")


@router.get("/decepticon/ingest")
async def held(engagement: str = Engagement, link: DecepticonLink = Depends(_linked),
               session: AsyncSession = Depends(get_session)):
    """What need not be sent again. A finding with no target yet is left out."""
    rows = (await session.execute(
        select(DecepticonFile.path, DecepticonFile.sha256).where(
            DecepticonFile.project_id == link.project_id,
            DecepticonFile.engagement == engagement,
            DecepticonFile.note != decepticon.UNMATCHED))).all()
    return {"files": dict(rows)}


@router.post("/decepticon/ingest")
async def ingest(request: Request, engagement: str = Engagement,
                 path: str = Query(..., min_length=1, max_length=700),
                 link: DecepticonLink = Depends(_linked),
                 session: AsyncSession = Depends(get_session)):
    if path.startswith("/") or ".." in path.split("/") or "\x00" in path:
        raise HTTPException(422, "path must be relative to the engagement folder")
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > decepticon_sync.MAX_BYTES:
            raise HTTPException(413, "file is over 16 MB")
    data = bytes(data)

    # One writer per project: two passes must not both insert a path.
    token_hash = link.token_hash
    await session.refresh(link, with_for_update=True)
    if not link.enabled or link.token_hash != token_hash:
        raise HTTPException(401, "not a live Decepticon sync token")
    pr = await session.get(Project, link.project_id)
    path_hash = _digest(f"{engagement}\x00{path}")
    row = await session.scalar(select(DecepticonFile).options(defer(DecepticonFile.content))
                               .where(DecepticonFile.project_id == pr.id,
                                      DecepticonFile.path_hash == path_hash))
    total = await session.scalar(select(func.coalesce(func.sum(DecepticonFile.size), 0))
                                 .where(DecepticonFile.project_id == pr.id))
    if total - (row.size if row else 0) + len(data) > PROJECT_LIMIT:
        raise HTTPException(413, "this project's Decepticon storage is full")
    note = await decepticon.apply(session, pr, engagement, path, data)
    if row is None:
        row = DecepticonFile(project_id=pr.id, engagement=engagement, path=path,
                             path_hash=path_hash)
        session.add(row)
    row.sha256, row.size = hashlib.sha256(data).hexdigest(), len(data)
    row.content, row.note = zlib.compress(data, 6), note[:200]
    row.updated_at = link.last_sync_at = datetime.now(UTC)
    code = pr.code
    await session.commit()
    if note.startswith("filed"):
        await broker.publish("vulns", action="update", project=code)
    return {"note": note}
