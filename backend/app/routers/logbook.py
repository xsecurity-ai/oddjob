"""The log book over HTTP: per target, and across an engagement.

    GET    /api/targets/{project}/{host}/logbook          readonly+
    POST   /api/targets/{project}/{host}/logbook          user+
    GET    /api/targets/{project}/{host}/logbook/check    readonly+
    GET    /api/targets/{project}/{host}/logbook/digest   readonly+
    GET    /api/logbook?project=                          readonly+
    PATCH  /api/logbook/{id}                              author or admin
    DELETE /api/logbook/{id}                              author or admin

The target routes take the project in the PATH, like every other route
under `/api/targets/{project}/{host}`, so `require_project` resolves the
ACL the same way and a host is found through `in_project` -- a shared
target answers in every engagement it belongs to.

Who wrote it is decided here, not by the caller. A request that
authenticated with an API key is `mcp` and labelled with the key's
name; a session is `manual`. The agent's entries never come through
HTTP (see agent/logbooktools.py) and the automatic ones are written by
the code that ran the attempt. A body cannot claim to be a ghost.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, logbook
from ..db import get_session
from ..events import broker
from ..models import ROLE_ORDER, LogbookEntry, Project, Target, User
from ..query import parse_when
from ..security import effective_role, get_current_user, require_project
from ..targetshare import in_project, projects_of
from .targets import _find

router = APIRouter(tags=["logbook"])


class LogbookIn(BaseModel):
    """What a caller may write. Loose types on purpose: the rules (lengths,
    the outcome vocabulary, tag shape) live in `app/logbook.clean`, shared
    with the agent tools, and a 422 from there names the field in words a
    model can act on rather than as a pydantic error path."""
    action: str | None = None
    outcome: str | None = None
    technique: str | None = None
    detail: str | None = None
    hands_on_minutes: int | None = Field(default=None, strict=True,
        description="Optional operator-reported hands-on minutes; null means unknown.")
    tags: list[str] | str | None = None
    port: int | None = None
    url: str | None = None
    web_id: int | None = None
    task_id: int | None = None
    vuln_id: int | None = None
    poc_id: int | None = None


def _role_rank(role: str | None) -> int:
    return ROLE_ORDER.get(role or "", -1)


def _may_edit(e: LogbookEntry, user: User, role: str | None) -> bool:
    """Author (still holding `user`), or an admin of the engagement."""
    if _role_rank(role) >= ROLE_ORDER["admin"]:
        return True
    return (e.author_user_id is not None and e.author_user_id == user.id
            and _role_rank(role) >= ROLE_ORDER["user"])


def _who(request: Request, user: User) -> tuple[str, str]:
    key = getattr(request.state, "api_key_name", None)
    if key:
        return "mcp", str(key)
    return "manual", user.username


def _window(stmt, since: str | None, until: str | None):
    """`since` inclusive, `until` exclusive, on when the entry was made."""
    start, end = parse_when("since", since), parse_when("until", until)
    if start is not None:
        stmt = stmt.where(LogbookEntry.created_at >= start)
    if end is not None:
        stmt = stmt.where(LogbookEntry.created_at < end)
    return stmt


@router.get("/api/targets/{project}/{host}/logbook")
async def target_logbook(project: str, host: str, request: Request,
                         outcome: str | None = None, source: str | None = None,
                         technique: str | None = None, q: str | None = None,
                         limit: int = Query(100, ge=1, le=1000),
                         offset: int = Query(0, ge=0),
                         since: str | None = None,
                         until: str | None = None,
                         pr: Project = Depends(require_project("readonly")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """What was tried against this target, newest first."""
    t = await _find(session, project, host)
    stmt = logbook.filtered(select(LogbookEntry).where(LogbookEntry.target_id == t.id),
                            outcome=outcome, source=source, technique=technique, q=q)
    stmt = _window(stmt, since, until)
    total = int((await session.execute(
        select(func.count()).select_from(stmt.subquery()))).scalar_one())
    rows = (await session.execute(
        stmt.order_by(LogbookEntry.created_at.desc(), LogbookEntry.id.desc())
        .limit(limit).offset(offset))).scalars().all()
    codes = await logbook.project_codes(session, [r.project_id for r in rows])
    role = getattr(request.state, "role", None)
    return {"items": [logbook.out(r, host=t.host, project=codes.get(r.project_id),
                                  can_edit=_may_edit(r, user, role)) for r in rows],
            "total": total, "limit": limit, "offset": offset,
            "counts": await logbook.counts(session, t.id)}


@router.get("/api/targets/{project}/{host}/logbook/check")
async def target_logbook_check(project: str, host: str,
                               technique: str | None = None, q: str | None = None,
                               _: Project = Depends(require_project("readonly")),
                               session: AsyncSession = Depends(get_session)):
    """Have we tried this? Matching prior attempts, and a one-line verdict."""
    t = await _find(session, project, host)
    try:
        res = await logbook.check(session, t.id, technique=technique, q=q)
    except logbook.LogbookError as e:
        raise HTTPException(422, str(e)) from None
    return {"host": t.host, **res}


@router.get("/api/targets/{project}/{host}/logbook/digest")
async def target_logbook_digest(project: str, host: str,
                                _: Project = Depends(require_project("readonly")),
                                session: AsyncSession = Depends(get_session)):
    """The compact digest `get_target` carries: counts and the recent
    attempts, failures first."""
    t = await _find(session, project, host)
    return await logbook.digest(session, t.id)


@router.post("/api/targets/{project}/{host}/logbook", status_code=201)
async def add_logbook_entry(project: str, host: str, request: Request,
                            body: LogbookIn,
                            pr: Project = Depends(require_project("user")),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """Record an attempt against this target -- a success OR a failure.

    Body: action (required, one line), outcome (success | failure |
    partial | inconclusive | info), technique, detail (markdown), tags,
    hands_on_minutes (reported by the operator, not tool runtime), port, url,
    web_id, task_id, vuln_id, poc_id.
    """
    t = await _find(session, project, host)
    source, actor = _who(request, user)
    try:
        e = await logbook.create(session, t, pr.id, source=source, actor=actor,
                                 user_id=user.id,
                                 fields=body.model_dump(exclude_unset=True))
    except logbook.LogbookError as err:
        raise HTTPException(422, str(err)) from None
    await audit.record(session, "ui", "logbook.create", user=user, project_code=pr.code,
                       detail=f"{t.host}: [{e.outcome}] {e.action}"[:500])
    await session.commit()
    await session.refresh(e)
    await broker.publish("logbook", action="create", host=t.host, project=pr.code)
    role = getattr(request.state, "role", None)
    return logbook.out(e, host=t.host, project=pr.code,
                       can_edit=_may_edit(e, user, role))


@router.get("/api/logbook")
async def project_logbook(request: Request,
                          host: str | None = None, outcome: str | None = None,
                          source: str | None = None, technique: str | None = None,
                          q: str | None = None,
                          limit: int = Query(100, ge=1, le=1000),
                          offset: int = Query(0, ge=0),
                          since: str | None = None,
                          until: str | None = None,
                          pr: Project = Depends(require_project("readonly")),
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Every attempt on the engagement's targets, newest first.

    `host` is a substring of the target name. A target shared in from
    another engagement brings its log book with it, as it brings its
    notes.
    """
    stmt = (select(LogbookEntry, Target.host)
            .join(Target, Target.id == LogbookEntry.target_id)
            .where(in_project(pr.id)))
    if host and host.strip():
        stmt = stmt.where(Target.host.ilike(f"%{host.strip().lower()}%"))
    stmt = logbook.filtered(stmt, outcome=outcome, source=source,
                            technique=technique, q=q)
    stmt = _window(stmt, since, until)
    total = int((await session.execute(
        select(func.count()).select_from(stmt.subquery()))).scalar_one())
    rows = (await session.execute(
        stmt.order_by(LogbookEntry.created_at.desc(), LogbookEntry.id.desc())
        .limit(limit).offset(offset))).all()
    codes = await logbook.project_codes(session, [e.project_id for e, _ in rows])
    role = getattr(request.state, "role", None)
    return {"items": [logbook.out(e, host=h, project=codes.get(e.project_id),
                                  can_edit=_may_edit(e, user, role))
                      for e, h in rows],
            "total": total, "limit": limit, "offset": offset}


async def _entry_for_edit(session: AsyncSession, entry_id: int,
                          user: User) -> tuple[LogbookEntry, Target, str]:
    """The entry, its target, and the engagement code the caller acts in.

    A role on ANY engagement the target belongs to counts, as for every
    other child-by-id route (`assert_role_for_target`); the strongest
    wins. No role at all is a 404, so an id cannot be probed.
    """
    e = await session.get(LogbookEntry, entry_id)
    if e is None:
        raise HTTPException(404, "no such log book entry")
    t = await session.get(Target, e.target_id)
    best: tuple[str, int] | None = None
    for pid in await projects_of(session, t.id):
        r = await effective_role(session, user, pid)
        if r is not None and (best is None or _role_rank(r) > _role_rank(best[0])):
            best = (r, pid)
    if best is None:
        raise HTTPException(404, "no such log book entry")
    if not _may_edit(e, user, best[0]):
        raise HTTPException(403, "only the entry's author or an admin of "
                                 "the engagement can change it")
    pr = await session.get(Project, best[1])
    return e, t, pr.code if pr else ""


@router.patch("/api/logbook/{entry_id}")
async def edit_logbook_entry(entry_id: int, body: LogbookIn,
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    e, t, code = await _entry_for_edit(session, entry_id, user)
    try:
        await logbook.update(session, e, body.model_dump(exclude_unset=True),
                             actor=user.username)
    except logbook.LogbookError as err:
        raise HTTPException(422, str(err)) from None
    await session.commit()
    await session.refresh(e)
    await broker.publish("logbook", action="update", host=t.host, project=code)
    pc = await logbook.project_codes(session, [e.project_id])
    return logbook.out(e, host=t.host, project=pc.get(e.project_id), can_edit=True)


@router.delete("/api/logbook/{entry_id}", status_code=204)
async def delete_logbook_entry(entry_id: int,
                               user: User = Depends(get_current_user),
                               session: AsyncSession = Depends(get_session)):
    e, t, code = await _entry_for_edit(session, entry_id, user)
    what = f"{t.host}: [{e.outcome}] {e.action}"
    await session.delete(e)
    await audit.record(session, "ui", "logbook.delete", user=user,
                       project_code=code, detail=what[:500])
    await session.commit()
    await broker.publish("logbook", action="delete", host=t.host, project=code)
