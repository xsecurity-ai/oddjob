"""AI tasks on one target or service ("agentic sessions" in these routes): start,
watch and stop them. The work is app/agent/sessions.py; AI -> Tasks reads them
through routers/missions.py, beside the tasks across a project.

Not the chat's `/api/agent/sessions`, which lists threads. The standing order
opens these; one may also be asked for by hand (the robot icon). Either way it
is approved on the approvals routes, never here.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, targetshare
from ..agent import missionctx, passes
from ..agent import sessions as core
from ..db import get_session
from ..events import broker
from ..models import (
    AgentMission,
    AgentTask,
    Approval,
    LlmCall,
    Project,
    Service,
    Target,
    User,
    Vuln,
)
from ..security import (
    effective_role,
    get_current_user,
    require_project,
    visible_project,
    visible_project_ids,
)
from . import approvals
from .approvals import WaitingOut

router = APIRouter(prefix="/api/agentic-sessions", tags=["agent"])


class AgenticSessionOut(BaseModel):
    id: int
    project_code: str
    thread: int
    target: str | None = None
    #: Set when this session is confined to one service on the target,
    #: rather than the whole host.
    service_id: int | None = None
    service_port: int | None = None
    service_protocol: str | None = None
    status: str
    #: Why it is where it is, in words; for one in line, its place.
    reason: str | None = None
    report: str | None = None
    #: Not finished.
    open: bool
    #: A person asked for it, rather than the standing order.
    by_hand: bool = False
    passes: int = 1
    pass_no: int = 1
    #: "human", "auto" or "rule", once its start has been decided.
    start_decided_by: str | None = None
    start_decided_by_user: str | None = None
    approvals_waiting: int = 0
    findings: int = 0
    ghost_tasks: int = 0
    turns_used: int
    max_turns: int
    #: What counts against `max_tokens`: input read fresh, output, and a
    #: tenth of the input the provider served from its cache.
    tokens_used: int
    max_tokens: int
    #: Everything sent and answered, and how much of it was cached. Cached is
    #: 0 when the provider does not say.
    tokens_total: int = 0
    tokens_cached: int = 0
    created_at: datetime
    finished_at: datetime | None = None
    #: For one in line: its place, how many are in line on the project, how
    #: many hold a place to run, and how many may.
    queue_position: int | None = None
    queue_length: int | None = None
    running_now: int | None = None
    running_limit: int | None = None
    #: When it got its place; None while it waits for one.
    started_at: datetime | None = None
    #: When its last finished turn began, and when the next is due.
    last_turn_at: datetime | None = None
    next_turn_at: datetime | None = None
    #: A turn is being taken now.
    in_turn: bool = False
    blocked_since: datetime | None = None
    #: Failures since its last good turn, and the newest one there ever was.
    errors: int = 0
    last_error: str | None = None
    last_error_at: datetime | None = None
    #: It ended with so little done that its host does not count as tested.
    incomplete: bool = False
    #: The session this one tries again, and the next one on the same host.
    retry_of: int | None = None
    next_session: int | None = None


class StateOut(BaseModel):
    at: datetime
    status: str
    reason: str | None = None


class DecisionOut(BaseModel):
    id: int
    tool_name: str
    subject: str
    status: str
    decided_by: str | None = None
    decided_by_user: str | None = None
    decided_at: datetime | None = None


class AgenticSessionDetail(AgenticSessionOut):
    #: Every approval of this session, and who or what decided each.
    decisions: list[DecisionOut] = []
    #: Every state it has been in, oldest first.
    journal: list[StateOut] = []


def _reason(m: AgentMission, place: int | None, waiting: int, running: int,
            in_turn: bool, busy: bool) -> str | None:
    if place is not None:
        return (f"queued: {place} of {waiting}, {running} running "
                f"(at most {core.MAX_RUNNING} at once on a project)")
    if m.status != "running" or m.reason:
        return m.reason
    if in_turn:
        return f"taking turn {m.turns_used} now"
    # One worker takes everybody's turns, one at a time.
    return ("its next turn is due, after the one another session is taking"
            if busy else "its next turn is due")


async def _out(session: AsyncSession,
               rows: list[AgentMission]) -> list[AgenticSessionOut]:
    if not rows:
        return []
    ids = [m.id for m in rows]
    threads = [m.session_id for m in rows]
    codes = dict((await session.execute(select(Project.id, Project.code).where(
        Project.id.in_({m.project_id for m in rows})))).all())
    hosts = dict((await session.execute(select(Target.id, Target.host).where(
        Target.id.in_({m.target_id for m in rows if m.target_id})))).all())
    services = {r.id: r for r in (await session.execute(
        select(Service.id, Service.port, Service.protocol).where(
            Service.id.in_({m.service_id for m in rows if m.service_id})))).all()}
    starts = {a.session_id: a for a in (await session.execute(
        select(Approval).where(Approval.session_id.in_(threads),
                               Approval.tool_name == core.START_TOOL))).scalars()}
    who = dict((await session.execute(select(User.id, User.username).where(
        User.id.in_({a.decided_by_user_id for a in starts.values()
                     if a.decided_by_user_id})))).all())
    waiting = dict((await session.execute(
        select(Approval.session_id, func.count(Approval.id))
        .where(Approval.session_id.in_(threads), Approval.status == "pending")
        .group_by(Approval.session_id))).all())
    findings = dict((await session.execute(
        select(Vuln.mission_id, func.count(Vuln.id))
        .where(Vuln.mission_id.in_(ids)).group_by(Vuln.mission_id))).all())
    tasks = dict((await session.execute(
        select(AgentTask.mission_id, func.count(AgentTask.id))
        .where(AgentTask.mission_id.in_(ids))
        .group_by(AgentTask.mission_id))).all())
    place, in_line, running = await core.in_line(
        session, {m.project_id for m in rows})
    spent = {r.session_id: r for r in (await session.execute(
        select(LlmCall.session_id, func.sum(LlmCall.total_tokens).label("total"),
               func.sum(LlmCall.cache_read_tokens).label("cached"))
        .where(LlmCall.session_id.in_(threads)).group_by(LlmCall.session_id))).all()}
    # Keyed as `going`/`unfinished` are: a host-wide session's "the next one"
    # is the next host-wide session, not a sibling scoped to one of its
    # services, and a service-scoped session's is the next of that same
    # service -- never each other's.
    later: dict[tuple[int, int | None], list[int]] = {}
    for tid, sid, mission_id in (await session.execute(
            select(AgentMission.target_id, AgentMission.service_id, AgentMission.id)
            .where(AgentMission.kind == "session",
                   AgentMission.project_id.in_({m.project_id for m in rows}),
                   AgentMission.target_id.in_({m.target_id for m in rows if m.target_id}))
            .order_by(AgentMission.id))).all():
        later.setdefault((tid, sid), []).append(mission_id)
    now = datetime.now(UTC)
    taking = set((await session.execute(select(AgentMission.id).where(
        AgentMission.lease_until > now, AgentMission.in_turn.is_(True)))).scalars())
    out = []
    for m in rows:
        used = spent.get(m.session_id)
        queued = m.id in place
        start = starts.get(m.session_id)
        svc = services.get(m.service_id) if m.service_id else None
        out.append(AgenticSessionOut(
            id=m.id, project_code=codes[m.project_id], thread=m.session_id,
            target=hosts.get(m.target_id), service_id=m.service_id,
            service_port=svc.port if svc else None,
            service_protocol=svc.protocol if svc else None,
            status=m.status,
            reason=_reason(m, place.get(m.id), in_line.get(m.project_id, 0),
                           running.get(m.project_id, 0), m.id in taking,
                           bool(taking)),
            report=m.report, open=m.status in core.OPEN,
            by_hand=(m.by_hand if m.by_hand is not None
                     else bool(start) and start.note == core.BY_HAND),
            passes=m.passes, pass_no=m.pass_no,
            start_decided_by=start.decided_by if start else None,
            start_decided_by_user=(who.get(start.decided_by_user_id)
                                   if start else None),
            approvals_waiting=waiting.get(m.session_id, 0),
            findings=findings.get(m.id, 0), ghost_tasks=tasks.get(m.id, 0),
            turns_used=m.turns_used, max_turns=m.max_turns,
            tokens_used=m.tokens_used, max_tokens=m.max_tokens,
            tokens_total=used.total if used else 0,
            tokens_cached=used.cached if used else 0,
            created_at=m.created_at, finished_at=m.finished_at,
            queue_position=place.get(m.id),
            queue_length=in_line.get(m.project_id) if queued else None,
            running_now=running.get(m.project_id, 0) if queued else None,
            running_limit=core.MAX_RUNNING if queued else None,
            started_at=m.started_at, last_turn_at=m.last_turn_at,
            next_turn_at=(m.next_run_at if m.status in missionctx.ACTIVE else None),
            in_turn=m.id in taking, blocked_since=m.blocked_since,
            errors=m.errors, last_error=m.last_error, last_error_at=m.last_error_at,
            incomplete=core.incomplete(m.status, m.reason, m.turns_used,
                                       m.max_turns, findings.get(m.id, 0)),
            retry_of=m.retry_of_id,
            next_session=next((i for i in later.get((m.target_id, m.service_id), ())
                               if i > m.id), None)))
    return out


async def _project_of(session_id: int, request: Request,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)) -> Project:
    """The project named, or the session's own when none is: a link from the
    all-projects page has only the id. Hidden and missing answer the same."""
    if request.query_params.get("project"):
        return await require_project("readonly")(request, user, session)
    pr = (await session.execute(
        select(Project).join(AgentMission, AgentMission.project_id == Project.id)
        .where(AgentMission.id == session_id,
               AgentMission.kind == "session"))).scalars().first()
    if pr is None or await effective_role(session, user, pr.id) is None:
        raise HTTPException(404, f"no session {session_id} that you can see")
    return pr


@router.get("", response_model=list[AgenticSessionOut])
async def list_sessions(project: str | None = Query(None),
                        limit: int = Query(200, ge=1, le=1000),
                        offset: int = Query(0, ge=0),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Sessions on one project, or on every project you can see; newest first."""
    q = (select(AgentMission).where(AgentMission.kind == "session")
         .order_by(AgentMission.id.desc()).limit(limit).offset(offset))
    ids = await visible_project_ids(session, user)
    if ids is not None:
        q = q.where(AgentMission.project_id.in_(ids))
    if project:
        pr = await visible_project(session, user, project)
        q = q.where(AgentMission.project_id == pr.id)
    return await _out(session, list((await session.execute(q)).scalars()))


async def _one(session: AsyncSession, pr: Project, session_id: int,
               *, lock: bool = False) -> AgentMission:
    q = select(AgentMission).where(
        AgentMission.id == session_id, AgentMission.project_id == pr.id,
        AgentMission.kind == "session")
    if lock:
        q = q.with_for_update()
    m = (await session.execute(q)).scalars().first()
    if m is None:
        raise HTTPException(404, f"no session {session_id} on {pr.code}")
    return m


@router.get("/waiting", response_model=list[WaitingOut])
async def waiting_approvals(project: str | None = Query(None),
                            limit: int = Query(500, ge=1, le=2000),
                            offset: int = Query(0, ge=0),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """What is waiting for a person, to read. Deciding is
    `POST /api/approvals/bulk` or `/api/approvals/{id}/decide`; the MCP server
    reads this and has no way to decide."""
    pr = await visible_project(session, user, project) if project else None
    return await approvals.waiting_rows(session, user, limit, offset, pr)


class StartIn(BaseModel):
    host: str
    #: With `port`, confine the session to that one service rather than the
    #: whole host. Left out, it is a host-wide session.
    port: int | None = None
    protocol: str = "tcp"
    #: What to work at, in words. It widens nothing: the host, the tools and
    #: what waits for approval are the same whatever it says.
    goal: str | None = Field(None, max_length=4000)
    max_turns: int = Field(core.Ask().turns, ge=1, le=1000)
    max_minutes: int = Field(core.Ask().minutes, ge=1, le=1440)
    #: 0: no limit of its own. The site's and the project's still hold.
    max_tokens: int = Field(core.Ask().tokens, ge=0, le=2_000_000_000)
    #: How many times it goes over the target before it may finish.
    passes: int = Field(core.Ask().passes, ge=1, le=passes.MAX_PASSES)


@router.post("", response_model=AgenticSessionOut, status_code=201)
async def start(body: StartIn,
                pr: Project = Depends(require_project("user")),
                user: User = Depends(get_current_user),
                session: AsyncSession = Depends(get_session)):
    """Start a task on one host, or (with `port`) on one service of it.
    It waits for approval like any other."""
    host = body.host.strip().lower()
    target = (await session.execute(
        select(Target).where(targetshare.in_project(pr.id),
                             func.lower(Target.host) == host,
                             Target.kind == "host")
        .limit(1))).scalars().first()
    if target is None:
        raise HTTPException(404, f"no host {host!r} on {pr.code}")
    proto = (body.protocol or "tcp").strip().lower()
    service = None
    if body.port is not None:
        service = (await session.execute(
            select(Service).where(Service.target_id == target.id,
                                  Service.port == body.port,
                                  Service.protocol == proto)
            .limit(1))).scalars().first()
        if service is None:
            raise HTTPException(
                404, f"no {proto} service at {host}:{body.port} on {pr.code}")
    code = pr.code
    try:
        made = await core.start_by_hand(
            session, pr, target, user, service=service,
            asked=core.Ask((body.goal or "").strip() or None, body.max_turns,
                           body.max_minutes, body.max_tokens, body.passes))
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    detail = f"session {made} on {host}" + (f":{body.port}/{proto}" if service else "")
    await audit.record(session, "ui", "agentic.start", user=user,
                       project_code=code, detail=detail)
    await session.commit()
    m = await session.get(AgentMission, made, populate_existing=True)
    return (await _out(session, [m]))[0]


@router.get("/{session_id}", response_model=AgenticSessionDetail)
async def get_one(session_id: int,
                  pr: Project = Depends(_project_of),
                  session: AsyncSession = Depends(get_session)):
    """One session. `project` may be left out."""
    m = await _one(session, pr, session_id)
    rows = (await session.execute(
        select(Approval).where(Approval.session_id == m.session_id)
        .order_by(Approval.id).limit(200))).scalars().all()
    who = dict((await session.execute(select(User.id, User.username).where(
        User.id.in_({a.decided_by_user_id for a in rows
                     if a.decided_by_user_id})))).all())
    return AgenticSessionDetail(
        **(await _out(session, [m]))[0].model_dump(),
        decisions=[DecisionOut(
            id=a.id, tool_name=a.tool_name, subject=a.subject, status=a.status,
            decided_by=a.decided_by,
            decided_by_user=who.get(a.decided_by_user_id),
            decided_at=a.decided_at) for a in rows],
        journal=[StateOut(**e) for e in json.loads(m.journal or "[]")])


@router.post("/{session_id}/stop", response_model=AgenticSessionOut)
async def stop(session_id: int,
               pr: Project = Depends(require_project("user")),
               user: User = Depends(get_current_user),
               session: AsyncSession = Depends(get_session)):
    """Stop it. A turn in progress runs no further tools, and its queued
    tasks are cancelled; tasks a Ghost already holds run to the end."""
    m = await _one(session, pr, session_id, lock=True)
    if m.status in core.OPEN:
        await core.end(session, m, "stopped", f"stopped by {user.username}")
    await session.commit()
    await session.refresh(m)
    await broker.publish("approvals", action="update", project=pr.code)
    return (await _out(session, [m]))[0]
