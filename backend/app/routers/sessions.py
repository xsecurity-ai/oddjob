"""Watch, start and stop agentic testing sessions. The work is
app/agent/sessions.py.

Not the chat's `/api/agent/sessions`, which lists threads: a session here is a
run of testing against one host. The standing order opens them; one may also
be asked for by hand. Either way it is approved on the approvals routes, never
here.
"""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, targetshare
from ..agent import sessions as core
from ..db import get_session
from ..events import broker
from ..models import (
    AgentMission,
    AgentTask,
    Approval,
    Project,
    Service,
    Target,
    User,
    Vuln,
)
from ..security import (
    get_current_user,
    require_project,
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
    reason: str | None = None
    report: str | None = None
    #: Not finished.
    open: bool
    #: "human", "auto" or "rule", once its start has been decided.
    start_decided_by: str | None = None
    start_decided_by_user: str | None = None
    approvals_waiting: int = 0
    findings: int = 0
    ghost_tasks: int = 0
    turns_used: int
    max_turns: int
    tokens_used: int
    max_tokens: int
    created_at: datetime
    finished_at: datetime | None = None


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
    out = []
    for m in rows:
        start = starts.get(m.session_id)
        svc = services.get(m.service_id) if m.service_id else None
        out.append(AgenticSessionOut(
            id=m.id, project_code=codes[m.project_id], thread=m.session_id,
            target=hosts.get(m.target_id), service_id=m.service_id,
            service_port=svc.port if svc else None,
            service_protocol=svc.protocol if svc else None,
            status=m.status, reason=m.reason,
            report=m.report, open=m.status in core.OPEN,
            start_decided_by=start.decided_by if start else None,
            start_decided_by_user=(who.get(start.decided_by_user_id)
                                   if start else None),
            approvals_waiting=waiting.get(m.session_id, 0),
            findings=findings.get(m.id, 0), ghost_tasks=tasks.get(m.id, 0),
            turns_used=m.turns_used, max_turns=m.max_turns,
            tokens_used=m.tokens_used, max_tokens=m.max_tokens,
            created_at=m.created_at, finished_at=m.finished_at))
    return out


@router.get("", response_model=list[AgenticSessionOut])
async def list_sessions(project: str | None = Query(None),
                        limit: int = Query(200, ge=1, le=1000),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Sessions on one project, or on every project you can see; newest first."""
    q = (select(AgentMission).where(AgentMission.kind == "session")
         .order_by(AgentMission.id.desc()).limit(limit))
    ids = await visible_project_ids(session, user)
    if ids is not None:
        q = q.where(AgentMission.project_id.in_(ids))
    if project:
        q = q.join(Project, Project.id == AgentMission.project_id).where(
            Project.code == project.strip().upper())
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
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """What is waiting for a person, to read. Deciding is
    `POST /api/approvals/bulk` or `/api/approvals/{id}/decide`; the MCP server
    reads this and has no way to decide."""
    rows = await approvals.waiting(limit=limit, user=user, session=session)
    want = (project or "").strip().upper()
    return [r for r in rows if not want or r.project_code == want]


class StartIn(BaseModel):
    host: str
    #: With `port`, confine the session to that one service rather than the
    #: whole host. Left out, it is a host-wide session.
    port: int | None = None
    protocol: str = "tcp"


@router.post("", response_model=AgenticSessionOut, status_code=201)
async def start(body: StartIn,
                pr: Project = Depends(require_project("user")),
                user: User = Depends(get_current_user),
                session: AsyncSession = Depends(get_session)):
    """Ask for a session on one host, or (with `port`) on one service of it.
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
        made = await core.start_by_hand(session, pr, target, user, service=service)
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
                  pr: Project = Depends(require_project("readonly")),
                  session: AsyncSession = Depends(get_session)):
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
            decided_at=a.decided_at) for a in rows])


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
