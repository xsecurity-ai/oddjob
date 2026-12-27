"""Start, watch and stop the agent's missions. The work is app/agent/missions.py."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import targetshare
from ..agent import missions, writeback
from ..agent.missionctx import ACTIVE, _bare_target, writing_many
from ..automation import KITCHEN_SINK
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
from ..scopegate import as_host
from ..security import get_current_user, require_project
from .agent import _resolve_with_failover

router = APIRouter(prefix="/api/agent/missions", tags=["agent"])


class MissionIn(BaseModel):
    goal: str = Field(min_length=1, max_length=4000)
    max_turns: int = Field(500, ge=1, le=1000)
    max_minutes: int = Field(240, ge=1, le=1440)
    #: 0: no limit of its own. The site's and the project's still hold.
    max_tokens: int = Field(0, ge=0, le=2_000_000_000)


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
    ("auto_params", "hidden parameter discovery"), ("auto_graphql", "GraphQL checks"),
    ("auto_shares", "file share listing"), ("auto_xss", "cross-site scripting checks"),
    ("auto_jwt", "JSON Web Token checks"),
)

#: How many tasks and findings one mission's page carries.
DETAIL_ROWS = 200


def _targets(args: str | None) -> list[str]:
    """The hosts a task names. Only bare ones: a retried or hand-edited task
    can carry a URL with a login in it, and this page is for every member."""
    try:
        named = json.loads(args or "{}").get("targets") or []
    except (ValueError, AttributeError):
        return []
    if isinstance(named, str):
        named = re.split(r"[\s,]+", named)
    return [t for t in named if t and _bare_target(t)]


#: A task a Ghost picked up, as against one still waiting or cancelled first.
RAN = or_(AgentTask.started_at.is_not(None),
          AgentTask.status.in_(("running", "done")))


def _findings_of(pr: Project, *columns):
    return (select(*columns).join(Target, Target.id == Vuln.target_id)
            .where(targetshare.in_project(pr.id)))


async def _out_many(session: AsyncSession, pr: Project,
                    rows: list[AgentMission]) -> list[MissionOut]:
    """Serialize a page of missions with a fixed number of queries."""
    if not rows:
        return []
    ids = [m.id for m in rows]
    scanned: dict[int, set[str]] = {}
    # `args` alone: a task row also holds its whole output.
    for mission_id, args in (await session.execute(
            select(AgentTask.mission_id, AgentTask.args).where(
                AgentTask.mission_id.in_(ids), AgentTask.project_id == pr.id,
                RAN))).all():
        # By host: a name, a URL and a host:port are one target.
        scanned.setdefault(mission_id, set()).update(
            as_host(t).lower() for t in _targets(args))
    found = dict((await session.execute(
        _findings_of(pr, Vuln.mission_id, func.count(Vuln.id))
        .where(Vuln.mission_id.in_(ids)).group_by(Vuln.mission_id))).all())
    owners = dict((await session.execute(
        select(User.id, User.username).where(
            User.id.in_({m.owner_id for m in rows if m.owner_id})))).all())
    held = await writing_many(session, [m.session_id for m in rows])
    waiting = await missions.outstanding_many(session, ids)
    return [MissionOut(
        thread=m.session_id, active=m.status in ACTIVE,
        writing=m.session_id in held, owner=owners.get(m.owner_id),
        waiting_on=waiting.get(m.id, 0),
        scanned=len(scanned.get(m.id, ())), findings=found.get(m.id, 0),
        **{k: getattr(m, k) for k in (
            "id", "goal", "status", "reason", "report", "turns_used",
            "max_turns", "tokens_used", "max_tokens", "deadline",
            "created_at", "last_turn_at", "finished_at")}) for m in rows]


async def _out(session: AsyncSession, pr: Project,
               m: AgentMission) -> MissionOut:
    return (await _out_many(session, pr, [m]))[0]


@router.get("", response_model=list[MissionOut])
async def list_missions(limit: int = Query(20, ge=1, le=201),
                        offset: int = Query(0, ge=0),
                        pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    """This project's recent missions, newest first."""
    rows = (await session.execute(
        select(AgentMission).where(AgentMission.project_id == pr.id,
                                   AgentMission.kind == "mission")
        .order_by(AgentMission.id.desc()).limit(limit).offset(offset))).scalars().all()
    return await _out_many(session, pr, list(rows))


@router.get("/warnings", response_model=MissionWarnings)
async def mission_warnings(pr: Project = Depends(require_project("readonly")),
                           session: AsyncSession = Depends(get_session)):
    """What a person should know before starting a mission here."""
    policy = {field: getattr(pr, field) for field, _ in AUTOMATION}
    if pr.kitchen_sink:      # turns policies on without changing their settings
        policy.update({k: v for k, v in KITCHEN_SINK.items() if k in policy})
    on = [label for field, label in AUTOMATION
          if policy[field] not in (False, None, "", "off")]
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
                                   AgentMission.project_id == pr.id,
                                   AgentMission.kind == "mission"))
         ).scalars().first()
    if m is None:
        raise HTTPException(404, f"no mission {mission_id} on {pr.code}")
    tasks = (await session.execute(
        select(AgentTask.id, AgentTask.kind, AgentTask.status, AgentTask.args,
               AgentTask.created_at, AgentTask.finished_at)
        .where(AgentTask.mission_id == m.id, AgentTask.project_id == pr.id)
        .order_by(AgentTask.id.desc()).limit(DETAIL_ROWS))).all()
    findings = (await session.execute(
        _findings_of(pr, Vuln.id, Vuln.title, Vuln.severity, Target.host)
        .where(Vuln.mission_id == m.id)
        .order_by(Vuln.id.desc()).limit(DETAIL_ROWS))).all()
    hosts = (await session.execute(
        select(Target.host).where(Target.mission_id == m.id,
                                  targetshare.in_project(pr.id))
        .order_by(Target.host).limit(DETAIL_ROWS))).scalars().all()
    return MissionDetail(
        **(await _out(session, pr, m)).model_dump(),
        tasks=[MissionTask(id=t.id, kind=t.kind, status=t.status,
                           targets=_targets(t.args), created_at=t.created_at,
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
                                   AgentMission.project_id == pr.id,
                                   AgentMission.kind == "mission")
        .with_for_update())).scalars().first()
    if m is None:
        raise HTTPException(404, f"no mission {mission_id} on {pr.code}")
    if m.status in ACTIVE:
        missions.finish(m, "stopped", f"stopped by {user.username}")
        await missions.cancel_queued(session, m.id)
        await writeback.mission_ended(session, m)
    await session.commit()
    await session.refresh(m)
    return await _out(session, pr, m)
