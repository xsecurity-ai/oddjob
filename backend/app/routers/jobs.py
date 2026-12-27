"""The AI work queue (app/jobs.py): see it, and as a person, hold, steer,
stop or try it again. Nothing here raises a limit or approves anything."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, jobs
from ..agent import missions, team, writeback
from ..agent import sessions as agentic
from ..db import get_session
from ..models import (
    Agent,
    AgentJob,
    AgentMission,
    ApprovalRule,
    JobGoal,
    Project,
    Target,
    TargetLease,
    User,
    Vuln,
)
from ..security import (
    ROLE_ORDER,
    effective_role,
    get_current_user,
    require_person,
    visible_project,
    visible_project_ids,
)

router = APIRouter(prefix="/api/jobs", tags=["agent"])

STATUSES = (*jobs.OPEN, *jobs.ENDED)


class GoalOut(BaseModel):
    id: int
    job_id: int
    title: str
    status: str
    evidence: str | None = None
    set_by: str
    met_by: str | None = None
    met_at: datetime | None = None


class LeaseOut(BaseModel):
    job_id: int
    target: str
    expires_at: datetime


class JobOut(BaseModel):
    id: int
    project_code: str
    type: str
    status: str
    title: str
    target: str | None = None
    ghost: str | None = None
    connection: str | None = None
    model: str | None = None
    #: Why it is not running; for one asleep, what it sleeps on.
    waiting_for: str | None = None
    wake_at: datetime | None = None
    paused_by: str | None = None
    priority: int = 0
    tokens: int = 0
    cost: float = 0
    queued_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    mission_id: int | None = None
    vuln_id: int | None = None
    parent_id: int | None = None
    goals_open: int = 0
    goals_met: int = 0
    leases: list[LeaseOut] = Field(default_factory=list)


class JobDetail(JobOut):
    role: str | None = None
    model_reason: str | None = None
    brief: dict | None = None
    result: dict | None = None
    steer: str | None = None
    goals: list[GoalOut] = Field(default_factory=list)


class JobPage(BaseModel):
    items: list[JobOut]
    total: int
    #: How many of each status there are, whatever the filters.
    counts: dict[str, int]
    running: int
    max_parallel: int


class SteerIn(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


class GoalIn(BaseModel):
    title: str = Field(min_length=1, max_length=500)


class GoalPatch(BaseModel):
    status: str
    evidence: str | None = Field(None, max_length=8000)


def _json(text: str | None) -> dict | None:
    try:
        v = json.loads(text) if text else None
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def _goal(g: JobGoal, full: bool = True) -> GoalOut:
    return GoalOut(id=g.id, job_id=g.job_id, title=g.title, status=g.status,
                   evidence=g.evidence if full else None, set_by=g.set_by,
                   met_by=g.met_by, met_at=g.met_at)


async def _out(session: AsyncSession, user: User, rows: list[AgentJob]) -> list[JobOut]:
    ids = [j.id for j in rows]

    async def names(model, column, wanted) -> dict:
        wanted = {w for w in wanted if w is not None}
        if not wanted:
            return {}
        return dict((await session.execute(
            select(model.id, column).where(model.id.in_(wanted)))).all())

    codes = await names(Project, Project.code, [j.project_id for j in rows])
    hosts = await names(Target, Target.host, [j.target_id for j in rows])
    ghosts = await names(Agent, Agent.name, [j.agent_id for j in rows])
    goals: dict[tuple[int, str], int] = {}
    leases: dict[int, list[LeaseOut]] = {}
    if ids:
        for jid, status, n in (await session.execute(
                select(JobGoal.job_id, JobGoal.status, func.count(JobGoal.id))
                .where(JobGoal.job_id.in_(ids))
                .group_by(JobGoal.job_id, JobGoal.status))).all():
            goals[jid, status] = n
        for jid, host, until in (await session.execute(
                select(TargetLease.job_id, Target.host, TargetLease.expires_at)
                .join(Target, Target.id == TargetLease.target_id)
                .where(TargetLease.job_id.in_(ids), TargetLease.expires_at > jobs.now())
                .order_by(Target.host))).all():
            leases.setdefault(jid, []).append(
                LeaseOut(job_id=jid, target=host, expires_at=until))
    admin = user.is_site_admin
    out = []
    for j in rows:
        title = j.title
        if j.kind == "chat" and j.owner_id != user.id and not admin:
            title = "Somebody's question"
        out.append(JobOut(
            id=j.id, project_code=codes.get(j.project_id, ""), type=j.kind,
            status=j.status, title=title, target=hosts.get(j.target_id),
            ghost=ghosts.get(j.agent_id), connection=j.connection, model=j.model,
            waiting_for=j.wait_reason, wake_at=j.wake_at, paused_by=j.paused_by,
            priority=j.priority, tokens=j.tokens, cost=j.cost,
            queued_at=j.queued_at, started_at=j.started_at,
            finished_at=j.finished_at, mission_id=j.mission_id, vuln_id=j.vuln_id,
            parent_id=j.parent_id, goals_open=goals.get((j.id, "open"), 0),
            goals_met=goals.get((j.id, "met"), 0), leases=leases.get(j.id, [])))
    return out


async def _job(session: AsyncSession, user: User, job_id: int,
               minimum: str = "readonly") -> tuple[AgentJob, str]:
    job = await session.get(AgentJob, job_id)
    role = job and await effective_role(session, user, job.project_id)
    if job is None or role is None:
        raise HTTPException(404, f"no job {job_id}")
    if ROLE_ORDER[role] < ROLE_ORDER[minimum]:
        raise HTTPException(403, f"{minimum} required; you have {role}")
    if (minimum != "readonly" and job.kind == "chat" and job.owner_id != user.id
            and ROLE_ORDER[role] < ROLE_ORDER["admin"]):
        raise HTTPException(403, "only its asker or a project admin may do that")
    return job, role


async def _detail(session: AsyncSession, user: User, job_id: int) -> JobDetail:
    job, role = await _job(session, user, job_id)
    base = (await _out(session, user, [job]))[0]
    # What was asked and found is for whoever may work on the engagement.
    full = (ROLE_ORDER[role] >= ROLE_ORDER["user"]
            and base.title == job.title)
    goals = (await session.execute(select(JobGoal).where(JobGoal.job_id == job.id)
                                   .order_by(JobGoal.id))).scalars().all()
    return JobDetail(
        **base.model_dump(), role=job.role, model_reason=job.model_reason,
        brief=_json(job.brief) if full else None,
        result=_json(job.result) if full else None,
        steer=job.steer if full else None,
        goals=[_goal(g, full) for g in goals] if base.title == job.title else [])


@router.get("", response_model=JobPage)
async def list_jobs(project: str | None = None, status: str | None = None,
                    type: str | None = None,                     # noqa: A002
                    limit: int = Query(100, ge=1, le=500),
                    offset: int = Query(0, ge=0),
                    helpers: bool = Query(
                        False, description="List a task's planner and minions "
                                           "too; they are on the task itself"),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """AI work: queued, running, asleep and ended, newest first. Open work
    sorts above ended work."""
    conds = []
    if not helpers:
        conds.append(AgentJob.parent_id.is_(None))
    if project:
        conds.append(AgentJob.project_id == (await visible_project(
            session, user, project)).id)
    elif (seen := await visible_project_ids(session, user)) is not None:
        conds.append(AgentJob.project_id.in_(seen))
    counts = dict((await session.execute(
        select(AgentJob.status, func.count(AgentJob.id)).where(*conds)
        .group_by(AgentJob.status))).all())
    if status:
        conds.append(AgentJob.status.in_(status.split(",")))
    if type:
        conds.append(AgentJob.kind.in_(type.split(",")))
    total = await session.scalar(select(func.count(AgentJob.id)).where(*conds))
    rows = (await session.execute(
        select(AgentJob).where(*conds)
        .order_by(AgentJob.status.in_(jobs.ENDED), AgentJob.id.desc())
        .limit(limit).offset(offset))).scalars().all()
    running = await session.scalar(select(func.count(AgentJob.id)).where(
        AgentJob.status == jobs.RUNNING, AgentJob.lease_until > jobs.now()))
    return JobPage(items=await _out(session, user, list(rows)), total=total,
                   counts={s: counts.get(s, 0) for s in STATUSES},
                   running=running, max_parallel=await jobs.max_parallel(session))


@router.get("/{job_id}", response_model=JobDetail)
async def get_job(job_id: int, user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """One job: its goals, its brief and its result."""
    return await _detail(session, user, job_id)


async def _done(session: AsyncSession, user: User, job: AgentJob,
                action: str) -> JobDetail:
    code = (await session.get(Project, job.project_id)).code
    await audit.record(session, "ui", f"job.{action}", user=user,
                       project_code=code, detail=f"job {job.id}")
    job_id = job.id
    await session.commit()
    await jobs.announce(code)
    return await _detail(session, user, job_id)


async def _mission(session: AsyncSession, job: AgentJob) -> AgentMission | None:
    if job.mission_id is None:
        return None
    return await session.get(AgentMission, job.mission_id, with_for_update=True,
                             populate_existing=True)


async def _wake_helpers(session: AsyncSession, job: AgentJob) -> None:
    """Pause and resume reach a task's helpers: have them look now."""
    for _, m in await team.helpers(session, job.id):
        if m.finished_at is None:
            m.next_run_at = datetime.now(UTC)


def _open(job: AgentJob) -> None:
    if job.status in jobs.ENDED:
        raise HTTPException(409, "this job has ended")


@router.post("/{job_id}/cancel", response_model=JobDetail)
async def cancel(job_id: int, user: User = Depends(require_person),
                 session: AsyncSession = Depends(get_session)):
    """Stop it and everything it started. Queued Ghost tasks are cancelled; a
    task a Ghost already holds runs to its end."""
    job, _ = await _job(session, user, job_id, "user")
    _open(job)
    who = user.username
    m = await _mission(session, job)
    if m is not None and m.finished_at is None:
        if m.kind == "session":
            await agentic.end(session, m, "stopped", f"stopped by {who}")
        else:
            missions.finish(m, "stopped", f"stopped by {who}")
            await missions.cancel_queued(session, m.id)
            await writeback.mission_ended(session, m)
            await team.on_end(session, m)
    await jobs.cancel_tree(session, job, who)
    return await _done(session, user, job, "cancel")


@router.post("/{job_id}/pause", response_model=JobDetail)
async def pause(job_id: int, user: User = Depends(require_person),
                session: AsyncSession = Depends(get_session)):
    """Hold a task or session. A turn in progress runs no further tools."""
    job, _ = await _job(session, user, job_id, "user")
    _open(job)
    if job.mission_id is None:
        raise HTTPException(409, "only a task or a session can be paused; "
                                 "cancel this instead")
    job.paused_by = user.username
    if job.status != jobs.RUNNING:
        jobs.park(job, "paused", f"paused by {user.username}")
    await _wake_helpers(session, job)
    return await _done(session, user, job, "pause")


@router.post("/{job_id}/resume", response_model=JobDetail)
async def resume(job_id: int, user: User = Depends(require_person),
                 session: AsyncSession = Depends(get_session)):
    """Let a paused job take turns again. It approves nothing."""
    job, _ = await _job(session, user, job_id, "user")
    _open(job)
    if not job.paused_by:
        raise HTTPException(409, "it is not paused")
    job.paused_by = None
    m = await _mission(session, job)
    if m is not None:
        m.next_run_at = datetime.now(UTC)
    if job.status == "paused":
        jobs.park(job, "queued", "resumed")
    await _wake_helpers(session, job)
    return await _done(session, user, job, "resume")


@router.post("/{job_id}/steer", response_model=JobDetail)
async def steer(job_id: int, body: SteerIn, user: User = Depends(require_person),
                session: AsyncSession = Depends(get_session)):
    """A note the job reads at its next turn. It widens nothing: scope, rules
    of engagement and approvals are what they were."""
    job, _ = await _job(session, user, job_id, "user")
    _open(job)
    if job.mission_id is None:
        raise HTTPException(409, "only a task or a session can be steered")
    note = f"{user.username}: {body.note.strip()}"
    job.steer = f"{job.steer}\n{note}"[-8000:] if job.steer else note
    m = await _mission(session, job)
    if m is not None and m.finished_at is None:
        m.next_run_at = datetime.now(UTC)
    return await _done(session, user, job, "steer")


@router.post("/{job_id}/retry", response_model=JobDetail)
async def retry(job_id: int, user: User = Depends(require_person),
                session: AsyncSession = Depends(get_session)):
    """Try ended work again: a task or a session from where it stopped, with
    its allowance renewed; a triage by asking for it again."""
    job, _ = await _job(session, user, job_id, "user")
    if job.status not in ("failed", "cancelled"):
        raise HTTPException(409, "only failed or cancelled work is tried again")
    if job.parent_id is not None:
        raise HTTPException(409, "it belongs to a task; try that again instead")
    m = await _mission(session, job)
    if m is not None:
        if m.status == "denied":
            raise HTTPException(409, "it was refused; ask for a new one")
        now = datetime.now(UTC)
        allowed = (timedelta(minutes=m.max_minutes) if m.max_minutes
                   else max(m.deadline - m.created_at, timedelta(minutes=30)))
        # What was allowed for the task ended with it.
        await session.execute(
            update(ApprovalRule).where(ApprovalRule.mission_id == m.id)
            .values(enabled=False).execution_options(synchronize_session=False))
        m.status = "queued" if m.kind == "session" else "running"
        m.reason = m.finished_at = m.blocked_since = m.last_turn_at = None
        m.turns_used = m.tokens_used = m.errors = m.idle = 0
        m.deadline, m.next_run_at = now + allowed, now
    elif job.kind == "triage" and job.vuln_id is not None:
        v = await session.get(Vuln, job.vuln_id)
        if v is None:
            raise HTTPException(404, "the finding is gone")
        v.ai_triage_queued_at, v.ai_triage_attempts = datetime.now(UTC), 0
    else:
        raise HTTPException(409, "ask for this again from where it came")
    job.finished_at, job.paused_by = None, None
    jobs.park(job, "queued", "tried again")
    try:
        return await _done(session, user, job, "retry")
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "another task or session is already live "
                                 "there; stop it first") from None


@router.post("/{job_id}/goals", response_model=JobDetail, status_code=201)
async def add_goal(job_id: int, body: GoalIn, user: User = Depends(require_person),
                   session: AsyncSession = Depends(get_session)):
    """Set a goal on a job."""
    job, _ = await _job(session, user, job_id, "user")
    _open(job)
    session.add(JobGoal(project_id=job.project_id, job_id=job.id,
                        title=body.title.strip(), set_by=user.username))
    return await _done(session, user, job, "goal")


@router.patch("/{job_id}/goals/{goal_id}", response_model=JobDetail)
async def edit_goal(job_id: int, goal_id: int, body: GoalPatch,
                    user: User = Depends(require_person),
                    session: AsyncSession = Depends(get_session)):
    """Mark a goal met (with evidence), open again, or dropped."""
    job, _ = await _job(session, user, job_id, "user")
    g = await session.get(JobGoal, goal_id)
    if g is None or g.job_id != job.id:
        raise HTTPException(404, f"no goal {goal_id} on job {job_id}")
    if body.status not in ("open", "met", "dropped"):
        raise HTTPException(422, "status is open, met or dropped")
    if body.status == "met" and not (body.evidence or "").strip():
        raise HTTPException(422, "say what shows it was met")
    g.status = body.status
    met = body.status == "met"
    g.evidence = body.evidence.strip() if met else g.evidence
    g.met_by = user.username if met else None
    g.met_at = datetime.now(UTC) if met else None
    return await _done(session, user, job, "goal")
