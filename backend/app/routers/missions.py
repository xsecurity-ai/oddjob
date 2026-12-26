"""Start, watch and stop the agent's missions. The work is app/agent/missions.py."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import targetshare
from ..agent import missions
from ..agent.missionctx import ACTIVE, _bare_target, writing
from ..db import get_session
from ..models import (
    AgentMission,
    AgentSession,
    AgentTask,
    Project,
    Target,
    User,
    Vuln,
)
from ..security import get_current_user, require_project
from .agent import _resolve_with_failover

router = APIRouter(prefix="/api/agent/missions", tags=["agent"])


class MissionIn(BaseModel):
    goal: str = Field(min_length=1, max_length=4000)
    max_turns: int = Field(10, ge=1, le=50)
    max_minutes: int = Field(120, ge=1, le=1440)
    max_tokens: int = Field(500_000, ge=1000, le=5_000_000)


class MissionOut(BaseModel):
    id: int
    thread: int
    goal: str
    status: str
    reason: str | None = None
    report: str | None = None
    active: bool
    #: Its thread takes no other messages: live, or still finishing a turn.
    writing: bool = False
    owner: str | None = None
    turns_used: int
    max_turns: int
    tokens_used: int
    max_tokens: int
    waiting_on: int = 0
    deadline: datetime
    created_at: datetime
    last_turn_at: datetime | None = None
    finished_at: datetime | None = None
    #: Distinct targets its scans named, and findings filed by or from it.
    scanned: int = 0
    findings: int = 0


class MissionTask(BaseModel):
    id: int
    kind: str
    status: str
    targets: list[str] = []
    created_at: datetime
    finished_at: datetime | None = None


class MissionFinding(BaseModel):
    id: int
    title: str
    severity: str
    host: str


class MissionDetail(MissionOut):
    tasks: list[MissionTask] = []
    finding_list: list[MissionFinding] = []
    found_hosts: list[str] = []


class MissionWarnings(BaseModel):
    """What could act on a mission's results without a person asking."""
    automation: list[str] = []
    shared_targets: int = 0


#: Project settings that start work on their own, and what to call them.
AUTOMATION = (
    ("auto_amass", "subdomain enumeration"), ("auto_resolve_ips", "IP resolution"),
    ("auto_reverse_dns", "reverse DNS"), ("auto_nmap", "port scanning"),
    ("auto_web", "web crawling"), ("auto_nuclei", "nuclei scanning"),
    ("auto_vhost", "virtual-host discovery"), ("auto_httpx", "HTTP probing"),
    ("auto_version_confirm", "version confirmation"), ("auto_poc", "automatic proofs"),
    ("validate_secrets", "secret checking"),
)

#: How many tasks and findings one mission's page carries.
DETAIL_ROWS = 200


def _targets(task: AgentTask) -> list[str]:
    """The hosts a task names. Only bare ones: a retried or hand-edited task
    can carry a URL with a login in it, and this page is for every member."""
    try:
        named = json.loads(task.args or "{}").get("targets") or []
    except (ValueError, AttributeError):
        return []
    if isinstance(named, str):
        named = re.split(r"[\s,]+", named)
    return [t for t in named if t and _bare_target(t)]


def _findings_of(pr: Project, mission_id: int):
    return (select(Vuln.id, Vuln.title, Vuln.severity, Target.host)
            .join(Target, Target.id == Vuln.target_id)
            .where(Vuln.mission_id == mission_id, targetshare.in_project(pr.id)))


async def _out(session: AsyncSession, pr: Project,
               m: AgentMission) -> MissionOut:
    named = (await session.execute(
        select(AgentTask).where(AgentTask.mission_id == m.id,
                                AgentTask.project_id == pr.id))).scalars().all()
    filed = (await session.execute(select(func.count()).select_from(
        _findings_of(pr, m.id).subquery()))).scalar_one()
    owner = await session.get(User, m.owner_id) if m.owner_id else None
    return MissionOut(
        thread=m.session_id, active=m.status in ACTIVE,
        writing=await writing(session, m.session_id),
        owner=owner.username if owner else None,
        waiting_on=await missions.outstanding(session, m.id),
        scanned=len({h for t in named for h in _targets(t)}), findings=filed,
        **{k: getattr(m, k) for k in (
            "id", "goal", "status", "reason", "report", "turns_used",
            "max_turns", "tokens_used", "max_tokens", "deadline",
            "created_at", "last_turn_at", "finished_at")})


@router.get("", response_model=list[MissionOut])
async def list_missions(limit: int = Query(20, ge=1, le=100),
                        pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    """This project's recent missions, newest first."""
    rows = (await session.execute(
        select(AgentMission).where(AgentMission.project_id == pr.id)
        .order_by(AgentMission.id.desc()).limit(limit))).scalars().all()
    return [await _out(session, pr, m) for m in rows]


@router.get("/warnings", response_model=MissionWarnings)
async def mission_warnings(pr: Project = Depends(require_project("readonly")),
                           session: AsyncSession = Depends(get_session)):
    """What a person should know before starting a mission here."""
    on = [label for field, label in AUTOMATION
          if getattr(pr, field) not in (False, None, "", "off")]
    return MissionWarnings(
        automation=on,
        shared_targets=await targetshare.shared_count(session, pr.id))


@router.get("/{mission_id}", response_model=MissionDetail)
async def get_mission(mission_id: int,
                      pr: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    """One mission with the tasks it queued and what came of them."""
    m = (await session.execute(
        select(AgentMission).where(AgentMission.id == mission_id,
                                   AgentMission.project_id == pr.id))
         ).scalars().first()
    if m is None:
        raise HTTPException(404, f"no mission {mission_id} on {pr.code}")
    tasks = (await session.execute(
        select(AgentTask).where(AgentTask.mission_id == m.id,
                                AgentTask.project_id == pr.id)
        .order_by(AgentTask.id.desc()).limit(DETAIL_ROWS))).scalars().all()
    findings = (await session.execute(
        _findings_of(pr, m.id).order_by(Vuln.id.desc()).limit(DETAIL_ROWS))).all()
    hosts = (await session.execute(
        select(Target.host).where(Target.mission_id == m.id,
                                  targetshare.in_project(pr.id))
        .order_by(Target.host).limit(DETAIL_ROWS))).scalars().all()
    return MissionDetail(
        **(await _out(session, pr, m)).model_dump(),
        tasks=[MissionTask(id=t.id, kind=t.kind, status=t.status,
                           targets=_targets(t), created_at=t.created_at,
                           finished_at=t.finished_at) for t in tasks],
        finding_list=[MissionFinding(id=i, title=title, severity=sev, host=host)
                      for i, title, sev, host in findings],
        found_hosts=list(hosts))


@router.post("", response_model=MissionOut, status_code=201)
async def start_mission(body: MissionIn,
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Give the agent a goal to work at unattended. One at a time per project."""
    goal = body.goal.strip()
    if not goal:
        raise HTTPException(422, "a mission needs a goal")
    provider, token, _model, _src, base_url, _cfg = (
        await _resolve_with_failover(session, pr))[0]
    if not (base_url if provider == "local" else token):
        raise HTTPException(422, "no model is configured for this project")
    now = datetime.now(UTC)
    thread = AgentSession(project_id=pr.id, opened_by_id=user.id, last_at=now,
                          title=f"Mission: {goal}"[:200])
    session.add(thread)
    await session.flush()
    m = AgentMission(
        project_id=pr.id, session_id=thread.id, owner_id=user.id, goal=goal,
        status="running", max_turns=body.max_turns, max_tokens=body.max_tokens,
        deadline=now + timedelta(minutes=body.max_minutes), next_run_at=now)
    session.add(m)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "a mission is already running on this "
                                 "project; stop it first") from None
    await session.refresh(m)
    return await _out(session, pr, m)


@router.post("/{mission_id}/stop", response_model=MissionOut)
async def stop_mission(mission_id: int,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Stop it. A turn in progress runs no further tools, and its queued
    tasks are cancelled; tasks a Ghost already holds run to the end."""
    m = (await session.execute(
        select(AgentMission).where(AgentMission.id == mission_id,
                                   AgentMission.project_id == pr.id)
        .with_for_update())).scalars().first()
    if m is None:
        raise HTTPException(404, f"no mission {mission_id} on {pr.code}")
    if m.status in ACTIVE:
        missions.finish(m, "stopped", f"stopped by {user.username}")
        await missions.cancel_queued(session, m.id)
    await session.commit()
    await session.refresh(m)
    return await _out(session, pr, m)
