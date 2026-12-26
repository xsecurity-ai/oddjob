"""A project's trash over HTTP: what is in it, restore, delete permanently, and
how long it keeps things. See `app/trash.py`."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, trash
from ..db import get_session
from ..events import broker
from ..models import Project, User
from ..security import get_current_user, require_person, require_project

router = APIRouter(prefix="/api/projects/{project}/trash", tags=["trash"])


class TrashItemOut(BaseModel):
    id: int
    kind: str
    #: The id the target, finding or report had, and gets back.
    record_id: int
    name: str
    host: str | None
    #: trashed, or moving / restoring while the worker is at it.
    state: str
    deleted_at: datetime
    deleted_by: str | None
    #: person | chat | session | mcp | api_key
    via: str
    via_detail: str | None
    reason: str | None
    purge_at: datetime
    closed_out: bool
    size_bytes: int
    #: {table: rows}
    contents: dict[str, int]
    #: A live target with the same name, found or added since.
    found_again: int | None
    error: str | None


class TrashPage(BaseModel):
    total: int
    size_bytes: int
    retention_days: int
    follows_site: bool
    next_purge_at: datetime
    items: list[TrashItemOut]


class RetentionOut(BaseModel):
    #: What applies. 0: a delete is permanent at once.
    days: int
    site_days: int
    project_days: int | None
    max_days: int = trash.MAX_DAYS


class ImpactOut(BaseModel):
    days: int
    current_days: int
    lowers: bool
    in_trash: int
    removed_at_next_purge: int
    purged_sooner: int
    next_purge_at: datetime
    first_purge_at: datetime | None
    #: What somebody has to agree to when `lowers`.
    warning: str


class RetentionIn(BaseModel):
    #: null follows the site.
    days: int | None = Field(ge=0, le=trash.MAX_DAYS)
    #: Required when it goes down.
    confirm: bool = False


class RestoreIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    #: For a target whose name is taken again: fold it into that one.
    merge: bool = False


class PurgeIn(BaseModel):
    #: Leave out for everything in the trash.
    ids: list[int] | None = Field(default=None, max_length=5000)
    #: The project's code, typed out. Required without `ids`.
    confirm: str = ""


def impact_out(im: dict) -> ImpactOut:
    return ImpactOut(**im, warning=trash.warn(im))


@router.get("", response_model=TrashPage)
async def list_trash(pr: Project = Depends(require_project("user")),
                     q: str | None = Query(None, max_length=200),
                     kind: Literal["target", "finding", "report"] | None = None,
                     sort: Literal["deleted_at", "name", "kind", "deleted_by",
                                   "size_bytes"] = "deleted_at",
                     order: Literal["asc", "desc"] = "desc",
                     limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                     session: AsyncSession = Depends(get_session)):
    """Deleted targets, findings and reports that can still be restored."""
    return await trash.listing(session, pr.id, q=q, kind=kind, sort=sort,
                               desc=order == "desc", limit=limit, offset=offset)


@router.get("/retention", response_model=RetentionOut)
async def get_retention(pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    r = await trash.retention(session, pr.id)
    return RetentionOut(days=r.days, site_days=r.site_days, project_days=r.project_days)


@router.get("/retention/preview", response_model=ImpactOut)
async def preview_retention(days: int | None = Query(None, ge=0, le=trash.MAX_DAYS),
                            pr: Project = Depends(require_project("admin")),
                            session: AsyncSession = Depends(get_session)):
    """What a value would remove, and when. Without `days`: the site's."""
    if days is None:
        days = await trash.site_days(session)
    return impact_out(await trash.impact(session, days, project_id=pr.id))


@router.put("/retention", response_model=RetentionOut)
async def set_retention(body: RetentionIn, pr: Project = Depends(require_project("admin")),
                        user: User = Depends(require_person),
                        session: AsyncSession = Depends(get_session)):
    """How long this project keeps what is deleted. A person's decision: a model
    that could lower it could destroy evidence. Nothing is purged here."""
    days = await trash.site_days(session) if body.days is None else body.days
    im = await trash.impact(session, days, project_id=pr.id)
    if im["lowers"] and not body.confirm:
        raise HTTPException(428, trash.warn(im) + " Repeat with confirm=true to go ahead.")
    was, pr.trash_retention_days = pr.trash_retention_days, body.days
    await audit.record(
        session, "ui", "trash.retention", user=user, project_code=pr.code,
        detail=f"trash retention {_named(was)} -> {_named(body.days)} (now {days} day(s)); "
               f"{im['removed_at_next_purge']} item(s) go at the next purge")
    await session.commit()
    await broker.publish("trash", action="retention", project=pr.code)
    return await get_retention(pr, session)


def _named(days: int | None) -> str:
    return "site default" if days is None else "none" if not days else f"{days} day(s)"


@router.post("/restore")
async def restore(body: RestoreIn, request: Request,
                  pr: Project = Depends(require_project("user")),
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Bring items back. Each one stands alone: a conflict on one is reported and
    the others are restored. Hosts first, so that their findings can follow."""
    code, via = pr.code, trash.channel(request)
    found = {it.id: it.kind for it in await trash.mine(session, pr.id, body.ids)}
    done, failed = [], []
    for i in sorted(dict.fromkeys(body.ids), key=lambda i: (found.get(i) != "target", i)):
        if i not in found:
            failed.append({"id": i, "error": "not in this project's trash"})
            continue
        try:
            out = await trash.restore(session, i, user=user, via=via, merge=body.merge)
            await session.commit()
        except trash.Conflict as e:
            await session.rollback()
            failed.append({"id": i, "error": e.reason, "merge_into": e.merge})
            continue
        done.append(out)
        await trash.announce(pr.id, code, found[i], out["target_id"], restored=True)
    if any(d["state"] == "restoring" for d in done):
        trash.worker.wake()
    return {"restored": done, "failed": failed}


@router.post("/purge")
async def purge(body: PurgeIn, pr: Project = Depends(require_project("admin")),
                user: User = Depends(require_person),
                session: AsyncSession = Depends(get_session)):
    """Delete items for good, or everything in the trash. Cannot be undone, so
    only a person who is admin here, and never a model or an API key."""
    if body.ids is None and body.confirm.strip() != pr.code:
        n = await trash.held(session, pr.id)
        raise HTTPException(428, f"this deletes all {n} item(s) in {pr.code}'s trash for good. "
                                 f"Repeat with confirm={pr.code} to go ahead.")
    n = await trash.condemn(session, pr.id, body.ids, f"deleted permanently by {user.username}")
    await audit.record(session, "ui", "trash.delete", user=user, project_code=pr.code,
                       detail=f"deleted {n} item(s) in the trash permanently"
                              + ("" if body.ids is None else f": {body.ids[:100]}"))
    await session.commit()
    trash.worker.wake()
    await broker.publish("trash", action="purge", project=pr.code)
    return {"deleted": n}
