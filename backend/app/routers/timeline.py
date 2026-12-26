"""The project's timeline: everything that happened on the engagement,
newest first, as one table.

There is no single events table to read this from. The per-host log
(`events`) is free text with no link back to the scan or finding behind
an entry, and it does not cover what is not about one host (a report, a
scan of a range). So the timeline is assembled from the tables that
hold the facts -- each row keeps a reference (`ref_type`, `ref`) to the
thing it is about, which is what lets the UI open the scan's output or
the finding itself when a row is clicked.

Sources, and what a row means:

    scan        a Ghost task finished (done or failed)      -> task output
    finding     a vulnerability was recorded                -> the finding
    host        a target was discovered                     -> the host
    credential  a credential was recorded                   -> its host
    proof       a PoC was written or run                    -> the PoC
    shell       a shell session was caught                  -> the session
    report      a report was requested                      -> the report
    event       a host log entry not covered above (a note,
                an edit, a status change)                   -> the host

All times are UTC.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

import sqlalchemy as sa
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import String, case, cast, func, literal, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, redact
from ..db import get_session
from ..events import broker
from ..filtering import apply_filters
from ..models import (
    ROLE_ORDER,
    AgentTask,
    Credential,
    Event,
    Poc,
    Project,
    Report,
    ShellSession,
    Target,
    User,
    Vuln,
)
from ..query import apply_search, parse_when
from ..schemas import EventOut, Page
from ..security import effective_role, get_current_user, require_project
from ..targetshare import in_project

router = APIRouter(prefix="/api/timeline", tags=["timeline"])

KINDS = ("scan", "finding", "host", "credential", "proof", "shell", "report", "event")

#: Host-log kinds that another source already reports, with a link to
#: the real row. Shown twice, the timeline would say a finding was made
#: two times.
_DUPLICATED = ("discovered", "vuln", "credential", "ghost", "scan")

#: Filterable fields, and the API's contract with the UI's column list.
FILTERABLE = ("kind", "title", "detail", "host", "status")


class TimelineItem(BaseModel):
    at: datetime
    kind: str
    #: What a click opens: task id, vuln id, host name, poc id, session
    #: id, report id, or host name for an event. Always a string.
    ref: str | None = None
    title: str
    detail: str | None = None
    #: A task row whose summary is withheld from read-only users and models.
    output_sensitive: bool = False
    host: str | None = None
    status: str | None = None


def _null():
    return cast(sa.null(), String)


def _sources(pr: Project) -> dict[str, sa.Select]:
    """One SELECT per source, all with the same seven columns."""
    txt = lambda c: cast(c, String)          # noqa: E731
    return {
        "scan": select(
            AgentTask.finished_at.label("at"), literal("scan").label("kind"),
            txt(AgentTask.id).label("ref"),
            (AgentTask.kind + literal(" ") + AgentTask.status).label("title"),
            # The summary is what the tool said: filled in after paging, so
            # that no search or count can probe it.
            _null().label("detail"),
            # The subject lives in the task's JSON args; it is filled in
            # per row after paging (see `_subjects`), not filterable here.
            _null().label("host"), AgentTask.status.label("status"),
        ).where(AgentTask.project_id == pr.id, AgentTask.finished_at.isnot(None)),
        "finding": select(
            Vuln.created_at.label("at"), literal("finding").label("kind"),
            txt(Vuln.id).label("ref"), Vuln.title.label("title"),
            txt(Vuln.port).label("detail"), Target.host.label("host"),
            Vuln.severity.label("status"),
        ).join(Target, Target.id == Vuln.target_id).where(in_project(pr.id)),
        "host": select(
            Target.created_at.label("at"), literal("host").label("kind"),
            Target.host.label("ref"), literal("Host discovered").label("title"),
            Target.kind.label("detail"), Target.host.label("host"),
            _null().label("status"),
        ).where(in_project(pr.id)),
        "credential": select(
            Credential.created_at.label("at"), literal("credential").label("kind"),
            Credential.host.label("ref"),
            (literal("Credential: ") + func.coalesce(Credential.username, "")).label("title"),
            Credential.kind.label("detail"), Credential.host.label("host"),
            _null().label("status"),
        ).where(Credential.project_id == pr.id),
        "proof": select(
            func.coalesce(Poc.validated_at, Poc.created_at).label("at"),
            literal("proof").label("kind"), txt(Poc.id).label("ref"),
            Poc.title.label("title"), _null().label("detail"),
            Target.host.label("host"), Poc.status.label("status"),
        ).join(Target, Target.id == Poc.target_id).where(in_project(pr.id)),
        "shell": select(
            ShellSession.created_at.label("at"), literal("shell").label("kind"),
            txt(ShellSession.id).label("ref"),
            (literal("Shell session from ") + func.coalesce(ShellSession.peer, "?")).label("title"),
            txt(ShellSession.listen_port).label("detail"), Target.host.label("host"),
            ShellSession.state.label("status"),
        ).outerjoin(Target, Target.id == ShellSession.target_id)
         .where(ShellSession.project_id == pr.id),
        "report": select(
            Report.created_at.label("at"), literal("report").label("kind"),
            txt(Report.id).label("ref"), Report.title.label("title"),
            Report.kind.label("detail"), _null().label("host"),
            Report.status.label("status"),
        ).where(Report.project_id == pr.id),
        "event": select(
            Event.at.label("at"), literal("event").label("kind"),
            Target.host.label("ref"),
            # Cut in SQL, so that a search matches what is shown.
            case((Event.summary.like("%eplay%"),
                  func.regexp_replace(Event.summary, redact.URL_PATTERN, r"\1\2", "g")),
                 else_=Event.summary).label("title"),
            Event.actor.label("detail"), Target.host.label("host"),
            Event.kind.label("status"),
        ).join(Target, Target.id == Event.target_id)
         .where(in_project(pr.id), Event.kind.notin_(_DUPLICATED)),
    }


def _kind_pushdown(raw: str | None, logic: str) -> set[str] | None:
    """The sources a kind filter limits the query to, or None for all.

    Only for AND, and only `is`/`isAnyOf`: then a source the filter
    excludes cannot contribute a row, so it need not be read at all.
    """
    if logic.lower() != "and" or not (raw or "").strip():
        return None
    try:
        items = json.loads(raw)
    except ValueError:
        return None
    keep: set[str] | None = None
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict) or it.get("field") != "kind":
            continue
        op, v = it.get("op") or it.get("operator"), it.get("value")
        if op in ("is", "equals", "=") and v not in (None, ""):
            vals = {str(v).lower()}
        elif op == "isAnyOf" and isinstance(v, list) and v:
            vals = {str(x).lower() for x in v}
        else:
            continue
        keep = vals if keep is None else keep & vals
    return keep


def _only_kind_filters(raw: str | None) -> bool:
    try:
        items = json.loads(raw) if (raw or "").strip() else []
    except ValueError:
        return False
    # Only what `_kind_pushdown` can express, or `total` counts excluded rows.
    return all(isinstance(i, dict) and i.get("field") == "kind"
               and (i.get("op") or i.get("operator")) in ("is", "equals", "=", "isAnyOf")
               for i in items) and (not items or _kind_pushdown(raw, "and") is not None)


async def _subjects(session: AsyncSession,
                    ids: list[int]) -> tuple[dict[int, str], set[int]]:
    """What each finished task was run against, from its args, and which of
    them have a summary to withhold (app/redact.py)."""
    if not ids:
        return {}, set()
    from .agents import _subject
    rows = (await session.execute(
        select(AgentTask.id, AgentTask.kind, AgentTask.args)
        .where(AgentTask.id.in_(ids)))).all()
    out = {}
    hidden = {tid for tid, kind, args in rows if redact.sensitive(kind, args)}
    for tid, kind, args in rows:
        try:
            out[tid] = _subject(kind, json.loads(args) if args else {}) or ""
        except Exception:                        # noqa: BLE001
            out[tid] = ""
        if tid in hidden:
            out[tid] = redact.cut(out[tid]) or ""
    return out, hidden


@router.get("", response_model=Page[TimelineItem])
async def timeline(
    pr: Project = Depends(require_project("readonly")),
    q: str | None = Query(None, description="search title, detail and host"),
    filters: str | None = Query(
        None, description='column filters as JSON, e.g. '
                          '[{"field":"kind","op":"isAnyOf","value":["scan","finding"]}]'),
    logic: str = Query("and", pattern="^(and|or)$"),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    since: str | None = Query(None, description="ISO 8601 with timezone, inclusive"),
    until: str | None = Query(None, description="ISO 8601 with timezone, exclusive"),
    _: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Everything that happened on the engagement, newest first, in UTC."""
    role = await effective_role(session, _, pr.id)
    operator = role is not None and ROLE_ORDER[role] >= ROLE_ORDER["user"]
    srcs = _sources(pr)
    keep = _kind_pushdown(filters, logic)
    if keep is not None:
        unknown = keep - set(KINDS)
        if unknown == keep:
            return Page(items=[], total=0, limit=limit, offset=offset)
        srcs = {k: v for k, v in srcs.items() if k in keep}
    # Inside each source, so the per-source cut and the count both see it.
    # Direct callers that pass neither get the Query default, not a string.
    start = parse_when("since", since if isinstance(since, str) else None)
    end = parse_when("until", until if isinstance(until, str) else None)
    if start is not None:
        srcs = {k: s.where(s.selected_columns.at >= start) for k, s in srcs.items()}
    if end is not None:
        srcs = {k: s.where(s.selected_columns.at < end) for k, s in srcs.items()}

    # The common case -- no search, nothing filtered but the kind -- is
    # answered without reading every row: each source contributes only
    # its own newest offset+limit, which is all the page can contain.
    fast = (not (q or "").strip() and _only_kind_filters(filters)
            and (logic == "and" or keep is not None or not (filters or "").strip()))
    direction = (lambda c: c.desc()) if order == "desc" else (lambda c: c.asc())
    parts = []
    for s in srcs.values():
        if fast:
            sub = s.order_by(direction(s.selected_columns.at)).limit(offset + limit).subquery()
            parts.append(select(*sub.c))
        else:
            parts.append(s)
    u = sa.union_all(*parts).subquery("u")

    stmt = select(u)
    stmt = apply_search(stmt, q, [u.c.title, u.c.detail, u.c.host])
    try:
        stmt = apply_filters(stmt, filters, {f: u.c[f] for f in FILTERABLE}, logic)
    except HTTPException:
        raise

    if fast:
        total = 0
        for s in srcs.values():
            total += int((await session.execute(
                select(func.count()).select_from(s.subquery()))).scalar_one())
    else:
        total = int((await session.execute(
            select(func.count()).select_from(stmt.subquery()))).scalar_one())

    rows = (await session.execute(
        stmt.order_by(direction(u.c.at), u.c.kind, u.c.ref).offset(offset).limit(limit)
    )).all()

    ids = [int(r.ref) for r in rows if r.kind == "scan"]
    said = dict((await session.execute(
        select(AgentTask.id, AgentTask.summary).where(AgentTask.id.in_(ids)))).all())
    subj, hidden = await _subjects(session, ids)
    items = []
    for r in rows:
        at = r.at
        if isinstance(at, str):
            at = datetime.fromisoformat(at)
        if at is not None and at.tzinfo is None:
            at = at.replace(tzinfo=UTC)
        host, detail, withheld = r.host, r.detail, False
        if r.kind == "scan":
            host = subj.get(int(r.ref)) or None
            withheld = int(r.ref) in hidden
            detail = said.get(int(r.ref))
            if withheld and not operator and detail:
                detail = redact.MASK
        items.append(TimelineItem(at=at, kind=r.kind, ref=r.ref, title=r.title or "",
                                  detail=detail, host=host, status=r.status,
                                  output_sensitive=withheld))
    return Page(items=items, total=total, limit=limit, offset=offset)


# ------------------------------------------------------- entries by hand
class EntryPatch(BaseModel):
    summary: str | None = Field(default=None, min_length=1, max_length=2000)
    detail: str | None = None


def why_not_editable(e: Event, user: User, role: str | None) -> str | None:
    """Why this person may not change this entry, or None.

    The timeline is evidence of what happened, so only what somebody wrote by
    hand can be changed; the rest follows the record it describes.
    """
    by_hand = (e.kind == "note" and e.source != "c2") or (
        e.kind == "scan" and e.user_id is not None)
    if not by_hand:
        return ("Oddjob recorded this entry itself; change the record it "
                "describes instead")
    rank = ROLE_ORDER.get(role or "", -1)
    if rank >= ROLE_ORDER["admin"]:
        return None
    # The built-in agent signs a note with the name of whoever it acts for.
    mine = e.user_id == user.id or (
        e.user_id is None and e.actor == f"agent({user.username})")
    if rank < ROLE_ORDER["user"] or not mine:
        return "only its author or a project admin may change it"
    return None


async def _entry(session: AsyncSession, pr: Project, entry_id: int,
                 user: User) -> tuple[Event, str]:
    row = (await session.execute(
        select(Event, Target.host).join(Target, Target.id == Event.target_id)
        .where(Event.id == entry_id, in_project(pr.id)))).first()
    if row is None:
        raise HTTPException(404, f"no timeline entry {entry_id} on {pr.code}")
    role = await effective_role(session, user, pr.id)
    if why := why_not_editable(row.Event, user, role):
        raise HTTPException(403, why)
    return row.Event, row.host


@router.patch("/entries/{entry_id}", response_model=EventOut)
async def edit_entry(entry_id: int, body: EntryPatch,
                     pr: Project = Depends(require_project("user")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Correct a note. What it said before is in the audit log."""
    e, host = await _entry(session, pr, entry_id, user)
    was = e.summary
    patch = body.model_dump(exclude_unset=True)
    if patch.get("summary") is not None:
        e.summary = patch["summary"]
    if "detail" in patch:
        e.detail = patch["detail"] or None
    await audit.record(session, audit.current_actor(), "timeline.edit", user=user,
                       project_code=pr.code,
                       detail=f"entry {e.id} on {host}; it said: {was}")
    await session.commit()
    await broker.publish("targets", action="timeline", host=host, project=pr.code)
    return EventOut.model_validate(e)


@router.delete("/entries/{entry_id}", status_code=204)
async def delete_entry(entry_id: int,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    e, host = await _entry(session, pr, entry_id, user)
    await audit.record(session, audit.current_actor(), "timeline.delete", user=user,
                       project_code=pr.code,
                       detail=f"entry {e.id} on {host}; it said: {e.summary}")
    await session.delete(e)
    await session.commit()
    await broker.publish("targets", action="timeline", host=host, project=pr.code)
