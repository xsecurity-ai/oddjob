"""Leads: record what was learned, and decide which of it gets used.

What a lead is, and what the standing orders do with one, is in
app/leads.py. This is the door in: an operator types leads in, an agent
proposes them, a person accepts or rejects them.
"""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit
from .. import leads as L
from ..db import get_session
from ..events import broker
from ..models import Lead, Project, Target, User
from ..security import get_current_user, require_project
from ..targetshare import in_project

router = APIRouter(prefix="/api/leads", tags=["leads"])


class LeadOut(BaseModel):
    id: int
    kind: str
    value: str
    #: The one host it is narrowed to; None for the whole engagement.
    host: str | None = None
    source: str
    note: str | None = None
    status: str
    created_by: str | None = None
    decided_by: str | None = None
    created_at: datetime
    decided_at: datetime | None = None


class LeadsIn(BaseModel):
    kind: str
    #: One or many. Each is normalised and filed on its own, so one bad
    #: value does not cost the rest.
    values: list[str] = Field(min_length=1, max_length=2000)
    #: Narrow to one host of this engagement. Only meaningful for
    #: `path_word`; the other kinds are engagement-wide.
    host: str | None = None
    #: Where it was seen and why it is worth trying.
    note: str | None = Field(None, max_length=4000)
    #: True for a suggestion (an agent's): filed as `proposed` unless the
    #: project auto-accepts. False is an operator's own lead: accepted.
    propose: bool = False


class LeadsCreated(BaseModel):
    created: list[LeadOut]
    #: Already on file -- unchanged, whatever their status.
    existing: list[LeadOut]
    #: value -> why it was not filed.
    refused: dict[str, str]


class LeadDecision(BaseModel):
    #: Omit to leave the decision as it is (e.g. to edit only the note).
    status: str | None = None
    #: Why it matters; empty string clears it.
    note: str | None = Field(default=None, max_length=2000)


async def _out(session: AsyncSession, rows: list[Lead]) -> list[LeadOut]:
    tids = {r.target_id for r in rows if r.target_id}
    uids = {u for r in rows for u in (r.created_by_id, r.decided_by_id) if u}
    hosts = dict((await session.execute(
        select(Target.id, Target.host).where(Target.id.in_(tids)))).all()) \
        if tids else {}
    names = dict((await session.execute(
        select(User.id, User.username).where(User.id.in_(uids)))).all()) \
        if uids else {}
    return [LeadOut(id=r.id, kind=r.kind, value=r.value,
                    host=hosts.get(r.target_id), source=r.source, note=r.note,
                    status=r.status, created_by=names.get(r.created_by_id),
                    decided_by=names.get(r.decided_by_id),
                    created_at=r.created_at, decided_at=r.decided_at)
            for r in rows]


@router.get("", response_model=list[LeadOut])
async def list_leads(project: str = Query(...),
                     status: str | None = Query(None),
                     kind: str | None = Query(None),
                     pr: Project = Depends(require_project("readonly")),
                     session: AsyncSession = Depends(get_session)):
    """This engagement's leads, newest first."""
    q = select(Lead).where(Lead.project_id == pr.id)
    if status:
        q = q.where(Lead.status == status)
    if kind:
        q = q.where(Lead.kind == kind)
    rows = (await session.execute(
        q.order_by(Lead.id.desc()).limit(5000))).scalars().all()
    return await _out(session, list(rows))


async def create_leads(body: LeadsIn, pr: Project, user: User,
                       session: AsyncSession) -> LeadsCreated:
    """File leads. Shared by the route and the in-process agent tool."""
    if body.kind not in L.KINDS:
        raise HTTPException(422, f"kind must be one of {', '.join(L.KINDS)}")
    target_id = None
    if body.host:
        if body.kind != "path_word":
            raise HTTPException(422, f"{body.kind} leads are engagement-wide; "
                                     f"only path_word can name a host")
        t = (await session.execute(select(Target).where(
            in_project(pr.id), Target.host == body.host.strip().lower())
        )).scalars().first()
        if t is None:
            raise HTTPException(404, f"no target {body.host!r} in {pr.code}")
        target_id = t.id

    status = ("accepted" if not body.propose or pr.leads_auto_accept
              else "proposed")
    source = "agent" if body.propose else "operator"
    now = datetime.now(UTC)
    created: list[Lead] = []
    existing: list[Lead] = []
    refused: dict[str, str] = {}
    seen: set[str] = set()
    for raw in body.values:
        try:
            v = L.clean(body.kind, raw)
        except ValueError as e:
            refused[str(raw)[:200]] = str(e)
            continue
        if v in seen:
            continue
        seen.add(v)
        q = select(Lead).where(Lead.project_id == pr.id, Lead.kind == body.kind,
                               Lead.value == v)
        q = q.where(Lead.target_id.is_(None) if target_id is None
                    else Lead.target_id == target_id)
        if (dup := (await session.execute(q)).scalars().first()) is not None:
            existing.append(dup)
            continue
        row = Lead(project_id=pr.id, kind=body.kind, value=v,
                   target_id=target_id, source=source,
                   note=(body.note or None), status=status,
                   created_by_id=user.id,
                   decided_by_id=user.id if status == "accepted" else None,
                   decided_at=now if status == "accepted" else None)
        session.add(row)
        created.append(row)
    await session.commit()
    if created:
        await audit.record(
            session, "ui", "lead.create", user=user, project_code=pr.code,
            detail=f"{len(created)} {body.kind} lead(s) as {status} "
                   f"({source}): {', '.join(r.value for r in created[:20])}",
            commit=True)
        await broker.publish("leads", action="update", project=pr.code)
    return LeadsCreated(created=await _out(session, created),
                        existing=await _out(session, existing),
                        refused=refused)


@router.post("", response_model=LeadsCreated)
async def add_leads(body: LeadsIn, project: str = Query(...),
                    pr: Project = Depends(require_project("user")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """File leads: your own (accepted) or a suggestion (`propose`).

    An accepted lead is used by the standing orders on their next cycle:
    each subject they have already worked is re-run with only the new
    words. Duplicates come back under `existing`, unchanged.
    """
    return await create_leads(body, pr, user, session)


async def _lead(session: AsyncSession, pr: Project, lead_id: int) -> Lead:
    row = await session.get(Lead, lead_id)
    if row is None or row.project_id != pr.id:
        raise HTTPException(404, f"no lead {lead_id} in {pr.code}")
    return row


@router.patch("/{lead_id}", response_model=LeadOut)
async def decide(lead_id: int, body: LeadDecision, project: str = Query(...),
                 pr: Project = Depends(require_project("user")),
                 user: User = Depends(get_current_user),
                 session: AsyncSession = Depends(get_session)):
    """Accept or reject a lead (or put it back to proposed), and/or edit
    its note.

    Rejecting one that was accepted stops it being used from now on;
    what was already sent with it was sent.
    """
    if body.status is None and body.note is None:
        raise HTTPException(422, "nothing to change: send status and/or note")
    if body.status is not None and body.status not in L.STATUSES:
        raise HTTPException(422, f"status must be one of {', '.join(L.STATUSES)}")
    row = await _lead(session, pr, lead_id)
    before = row.status
    if body.note is not None:
        row.note = body.note.strip() or None
    if body.status is not None:
        row.status = body.status
        row.decided_by_id = user.id if body.status != "proposed" else None
        row.decided_at = datetime.now(UTC) if body.status != "proposed" else None
    await session.commit()
    if body.note is not None and body.status is None:
        await broker.publish("leads", action="update", project=pr.code)
    if body.status is not None and before != body.status:
        await audit.record(session, "ui", "lead.decide", user=user,
                           project_code=pr.code,
                           detail=f"{row.kind} {row.value!r}: {before} -> "
                                  f"{body.status}", commit=True)
        await broker.publish("leads", action="update", project=pr.code)
    return (await _out(session, [row]))[0]


@router.delete("/{lead_id}", response_model=dict)
async def delete_lead(lead_id: int, project: str = Query(...),
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    row = await _lead(session, pr, lead_id)
    desc = f"{row.kind} {row.value!r} ({row.status})"
    await session.delete(row)
    await session.commit()
    await audit.record(session, "ui", "lead.delete", user=user,
                       project_code=pr.code, detail=desc, commit=True)
    await broker.publish("leads", action="update", project=pr.code)
    return {"ok": True}
