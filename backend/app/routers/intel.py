"""HTTP adapter for the scoped target intel filesystem."""
from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import intel
from ..db import get_session
from ..intel_guide import FINDING_OR_INTEL
from ..models import User
from ..security import get_current_user, require_project

log = logging.getLogger(__name__)


class IntelRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def handle(request: Request):
            try:
                return await handler(request)
            except SQLAlchemyError as exc:
                # A DB exception can render its parameters, including a full
                # Intel body. Keep that out of Uvicorn's error traceback.
                log.warning("Intel database operation failed: %s", type(exc).__name__)
                raise HTTPException(503, "Intel database operation failed") from None

        return handle


router = APIRouter(prefix="/api/intel", tags=["intel"], route_class=IntelRoute)
ObjectId = Annotated[int, Field(gt=0, le=2_147_483_647)]


class StrictBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FindIn(StrictBody):
    path: str = "/targets"
    name: str | None = None
    path_glob: str | None = None
    cursor: str | None = None
    limit: int = 20


class GrepIn(StrictBody):
    pattern: str
    path: str = "/targets"
    mode: str = "fixed"
    ignore_case: bool = False
    files_only: bool = False
    context: int = 0
    glob: str | None = None
    cursor: str | None = None
    limit: int = 20


class ChangeIn(StrictBody):
    changes: list[dict] = Field(max_length=64)
    reason: str = ""


class BackfillIn(StrictBody):
    notes: bool = False
    finding_ids: list[ObjectId] = Field(default_factory=list, max_length=100)
    apply: bool = False


async def _context(request: Request, project: str | None = None,
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)) -> intel.Access:
    pr = None
    if project is not None:
        pr = await require_project("readonly")(request, user, session)
    key = getattr(request.state, "api_key_name", None)
    return await intel.access(session, user, project=pr, source="mcp" if key else "ui",
                              actor=str(key) if key else user.username)


async def _write_context(ctx: intel.Access = Depends(_context)) -> intel.Access:
    if ctx.project is None:
        raise HTTPException(422, "a project is required for this operation")
    return ctx


@router.get("/ls")
async def ls(path: str = "/targets", cursor: str | None = None, limit: int = 20,
             file_id: ObjectId | None = None,
             ctx: intel.Access = Depends(_context), session: AsyncSession = Depends(get_session)):
    return await intel.ls(session, ctx, path=path, cursor=cursor, limit=limit, file_id=file_id)


@router.get("/read")
async def read(path: str | None = None, file_id: ObjectId | None = None, start_line: int = 1,
               line_count: int = 100, revision: int | None = None, char_offset: int = 0,
               ctx: intel.Access = Depends(_context), session: AsyncSession = Depends(get_session)):
    return await intel.read(session, ctx, path=path, file_id=file_id, start_line=start_line,
                            line_count=line_count, revision=revision, char_offset=char_offset)


@router.post("/find")
async def find(body: FindIn, ctx: intel.Access = Depends(_context),
               session: AsyncSession = Depends(get_session)):
    return await intel.find(session, ctx, **body.model_dump())


@router.post("/grep")
async def grep(body: GrepIn, ctx: intel.Access = Depends(_context),
               session: AsyncSession = Depends(get_session)):
    return await intel.grep(session, ctx, **body.model_dump())


@router.get("/backlinks")
async def backlinks(target_id: ObjectId, finding_id: ObjectId, cursor: str | None = None,
                    limit: int = 20,
                    ctx: intel.Access = Depends(_context),
                    session: AsyncSession = Depends(get_session)):
    return await intel.backlinks(session, ctx, target_id=target_id, finding_id=finding_id,
                                 cursor=cursor, limit=limit)


@router.post("/{target_id}/changes", description=(
    "Curate one target's shared Intel in an atomic, version-checked batch. "
    "Search for an existing page before creating one.\n\n" + FINDING_OR_INTEL
))
async def change(target_id: ObjectId, body: ChangeIn, ctx: intel.Access = Depends(_write_context),
                 session: AsyncSession = Depends(get_session)):
    result = await intel.change(session, ctx, target_id, body.changes, reason=body.reason)
    await session.commit()
    if result.get("changed"):
        await intel.publish(session, target_id)
    return result


@router.post("/{target_id}/backfill")
async def backfill(target_id: ObjectId, body: BackfillIn,
                   ctx: intel.Access = Depends(_write_context),
                   session: AsyncSession = Depends(get_session)):
    result = await intel.backfill(session, ctx, target_id, **body.model_dump())
    if body.apply:
        await session.commit()
        if result.get("changed"):
            await intel.publish(session, target_id, "backfill")
    return result


@router.delete("/{target_id}/files/{file_id}")
async def purge(target_id: ObjectId, file_id: ObjectId, expected: str,
                ctx: intel.Access = Depends(_write_context),
                session: AsyncSession = Depends(get_session)):
    result = await intel.purge(session, ctx, target_id, file_id, expected)
    await session.commit()
    await intel.publish(session, target_id, "purge")
    return result
