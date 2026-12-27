"""AI -> Tasks: start, watch and stop the agent's tasks, those across a project
(app/agent/missions.py) and those on one target (app/agent/sessions.py). The
second kind starts, and is described in full, in routers/sessions.py."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import jobs, targetshare
from ..agent import missions, passes, team, writeback
from ..agent import sessions as agentic
from ..agent.missionctx import ACTIVE, _bare_target, writing_many
from ..automation import KITCHEN_SINK
from ..db import get_session
from ..events import broker
from ..models import (
    AgentJob,
    AgentMission,
    AgentSession,
    AgentTask,
    Approval,
    AuditEvent,
    LlmCall,
    Poc,
    Project,
    Target,
    User,
    Vuln,
)
from ..scopegate import as_host
from ..security import (
    get_current_user,
    require_project,
    visible_project,
    visible_project_ids,
)
from . import sessions as target_tasks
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
    critical: int = 0
    high: int = 0
    project_code: str = ""
    #: "mission" across the project, or "session" on one target.
    kind: str = "mission"
    target: str | None = None
    service_port: int | None = None
    service_protocol: str | None = None
    #: "Project", a host, or host:port/protocol.
    scope: str = "Project"
    #: Not finished; `active` leaves out one that has not started.
    open: bool = False
    #: Its status as the AI work queue says it (routers/jobs.py).
    state: str = "queued"
    #: Its place among queued work, when it is.
    queue_place: int | None = None
    #: "person" (`owner`) or "standing_order".
    started_by: str = "person"
    passes: int = 1
    pass_no: int = 1
    approvals_waiting: int = 0
    #: Ended with so little done that its target does not count as tested.
    incomplete: bool = False
    retry_of: int | None = None
    #: The next task on the same target or service.
    next_task: int | None = None
    #: Who or what let it start, and when it did: only for one on a target.
    approved_by: str | None = None
    started_at: datetime | None = None
    blocked_since: datetime | None = None
    last_error: str | None = None
    last_error_at: datetime | None = None


class PassOut(BaseModel):
    n: int
    summary: str
    #: Whether it did anything new. One that did not was asked for again.
    counted: bool
    at: datetime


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
    pass_log: list[PassOut] = []


class TokensOut(BaseModel):
    tokens_in: int = 0
    tokens_cached: int = 0
    tokens_out: int = 0


class MissionAgent(TokensOut):
    """One AI job of a task: the task's own (the orchestrator) or one that
    it started."""
    job_id: int | None = None
    #: orchestrator | planner | minion
    role: str
    title: str
    status: str
    reason: str | None = None
    #: The conversation it writes; null for one that has none.
    thread: int | None = None
    turns: int = 0
    started_at: datetime | None = None
    finished_at: datetime | None = None


class MissionTarget(BaseModel):
    host: str
    #: The task put it in the inventory.
    added: bool = False
    findings: int = 0
    #: Kinds of Ghost task that finished on it.
    done: list[str] = []
    waiting: int = 0
    failed: int = 0
    last_at: datetime | None = None


class MissionRetest(BaseModel):
    id: int
    vuln_id: int
    host: str
    finding: str
    severity: str
    verdict: str | None = None
    retested_at: datetime | None = None


class MissionEvent(BaseModel):
    at: datetime
    #: status | approval | model | task | control
    kind: str
    #: The job it concerns.
    job_id: int | None = None
    role: str
    text: str


class MissionEvents(BaseModel):
    items: list[MissionEvent]
    #: Older events were left out.
    truncated: bool = False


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


_JOB = select(AgentJob.id).where(AgentJob.mission_id == AgentMission.id)
#: A task's status in the words of the queue: what its job says, or what it
#: would say, for one that has none yet or has just ended.
STATE = func.coalesce(
    case((AgentMission.finished_at.is_(None),
          select(AgentJob.status).where(AgentJob.mission_id == AgentMission.id)
          .order_by(AgentJob.id).limit(1).scalar_subquery())),
    case(jobs.OF_MISSION, value=AgentMission.status, else_="queued"))


#: How deep a task's jobs are followed.
JOB_DEPTH = 5


async def _jobs_of(session: AsyncSession, pr: Project,
                   ids: list[int]) -> dict[int, list[AgentJob]]:
    """Each mission's jobs: its own first, then what it started, by id."""
    out: dict[int, list[AgentJob]] = {i: [] for i in ids}
    root: dict[int, int] = {}
    for job in (await session.execute(
            select(AgentJob).where(AgentJob.mission_id.in_(ids),
                                   AgentJob.project_id == pr.id)
            .order_by(AgentJob.id))).scalars():
        if not out[job.mission_id]:
            out[job.mission_id].append(job)
            root[job.id] = job.mission_id
    level = list(root)
    for _ in range(JOB_DEPTH):
        if not level:
            break
        rows = (await session.execute(
            select(AgentJob).where(AgentJob.parent_id.in_(level),
                                   AgentJob.project_id == pr.id)
            .order_by(AgentJob.id))).scalars().all()
        level = []
        for job in rows:
            if job.id not in root:
                root[job.id] = root[job.parent_id]
                out[root[job.id]].append(job)
                level.append(job.id)
    return out


async def _family(session: AsyncSession, pr: Project,
                  ids: list[int]) -> dict[int, int]:
    """Every mission that is part of one of these -> which one."""
    out = {i: i for i in ids}
    for mid, rows in (await _jobs_of(session, pr, ids)).items():
        for job in rows:
            if job.mission_id is not None:
                out.setdefault(job.mission_id, mid)
    return out


async def _mission(session: AsyncSession, pr: Project, mission_id: int,
                   lock: bool = False) -> AgentMission:
    # A task's planner and minions are reached through it, not as tasks.
    q = select(AgentMission).where(AgentMission.id == mission_id,
                                   AgentMission.project_id == pr.id,
                                   AgentMission.kind != team.KIND)
    m = (await session.execute(q.with_for_update() if lock else q)).scalars().first()
    if m is None:
        raise HTTPException(404, f"no task {mission_id} on {pr.code}")
    return m


def _findings_of(pr: Project, *columns):
    return (select(*columns).join(Target, Target.id == Vuln.target_id)
            .where(targetshare.in_project(pr.id)))


async def _out_many(session: AsyncSession, pr: Project,
                    rows: list[AgentMission]) -> list[MissionOut]:
    """Serialize a page of missions with a fixed number of queries."""
    if not rows:
        return []
    ids = [m.id for m in rows]
    family = await _family(session, pr, ids)
    scanned: dict[int, set[str]] = {}
    # `args` alone: a task row also holds its whole output.
    for mission_id, args in (await session.execute(
            select(AgentTask.mission_id, AgentTask.args).where(
                AgentTask.mission_id.in_(family), AgentTask.project_id == pr.id,
                RAN))).all():
        # By host: a name, a URL and a host:port are one target.
        scanned.setdefault(family[mission_id], set()).update(
            as_host(t).lower() for t in _targets(args))
    found: dict[int, list[int]] = {}
    for mission_id, *counts in (await session.execute(
            _findings_of(pr, Vuln.mission_id, func.count(Vuln.id), *(
                func.count(case((func.lower(Vuln.severity) == s, Vuln.id)))
                for s in ("critical", "high")))
            .where(Vuln.mission_id.in_(family)).group_by(Vuln.mission_id))).all():
        have = found.setdefault(family[mission_id], [0, 0, 0])
        found[family[mission_id]] = [a + b for a, b in zip(have, counts, strict=True)]
    owners = dict((await session.execute(
        select(User.id, User.username).where(
            User.id.in_({m.owner_id for m in rows if m.owner_id})))).all())
    held = await writing_many(session, [m.session_id for m in rows])
    waiting: dict[int, int] = {}
    for mission_id, n in (await missions.outstanding_many(session, list(family))).items():
        waiting[family[mission_id]] = waiting.get(family[mission_id], 0) + n
    none = [0, 0, 0]
    asked = dict((await session.execute(
        select(Approval.session_id, func.count(Approval.id)).where(
            Approval.session_id.in_([m.session_id for m in rows]),
            Approval.status == "pending").group_by(Approval.session_id))).all())
    states = dict((await session.execute(
        select(AgentMission.id, STATE).where(AgentMission.id.in_(ids)))).all())
    place: dict[int, int] = {}
    if "queued" in states.values():
        # The order app/agent/missions.py takes them in.
        place = {mid: n for n, mid in enumerate((await session.execute(
            select(AgentJob.mission_id)
            .join(AgentMission, AgentMission.id == AgentJob.mission_id)
            .where(AgentJob.status == "queued", AgentMission.status.in_(ACTIVE))
            .order_by(AgentJob.priority.desc(), AgentMission.next_run_at,
                      AgentMission.id))).scalars(), 1)}
    on_target = {s.id: s for s in await target_tasks._out(
        session, [m for m in rows if m.kind == "session"])}

    def more(m: AgentMission) -> dict:
        out = {"queue_place": place.get(m.id) if states[m.id] == "queued" else None,
               "open": m.status in ACTIVE, "reason": m.reason}
        if (s := on_target.get(m.id)) is None:
            return out
        at = f"{s.target or '(removed)'}"
        if s.service_port is not None:
            at += f":{s.service_port}/{s.service_protocol}"
        return {"target": s.target, "service_port": s.service_port,
                "service_protocol": s.service_protocol, "scope": at,
                "open": s.open, "reason": s.reason,
                "queue_place": s.queue_position or out["queue_place"],
                "started_by": "person" if s.by_hand else "standing_order",
                "incomplete": s.incomplete, "retry_of": s.retry_of,
                "next_task": s.next_session, "started_at": s.started_at,
                "approved_by": {"auto": f"automatically ({s.start_decided_by_user or '?'})",
                                "human": s.start_decided_by_user or "a person"}.get(
                                    s.start_decided_by, s.start_decided_by)}

    return [MissionOut(
        thread=m.session_id, active=m.status in ACTIVE,
        writing=m.session_id in held, owner=owners.get(m.owner_id),
        waiting_on=waiting.get(m.id, 0),
        scanned=len(scanned.get(m.id, ())), findings=found.get(m.id, none)[0],
        critical=found.get(m.id, none)[1], high=found.get(m.id, none)[2],
        project_code=pr.code, state=states[m.id],
        approvals_waiting=asked.get(m.session_id, 0), **more(m),
        **{k: getattr(m, k) for k in (
            "id", "kind", "goal", "status", "report", "turns_used",
            "passes", "pass_no", "blocked_since", "last_error", "last_error_at",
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


SCOPES = {
    "project": AgentMission.kind == "mission",
    "target": (AgentMission.kind == "session") & AgentMission.service_id.is_(None),
    "service": (AgentMission.kind == "session") & AgentMission.service_id.is_not(None),
}


@router.get("/all", response_model=list[MissionOut])
async def list_tasks(project: str | None = Query(None),
                     scope: str | None = Query(None, description="project | target | service"),
                     state: str | None = Query(None, description="Statuses, comma-separated"),
                     only: int | None = Query(None, description="Just this task"),
                     limit: int = Query(500, ge=1, le=1000),
                     offset: int = Query(0, ge=0),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Every AI task, across a project or on one target or service, on one
    project or on every one you can see: open ones first, then the newest."""
    if scope and scope not in SCOPES:
        raise HTTPException(422, f"scope is one of {', '.join(SCOPES)}")
    # What a task started is listed on it, not beside it.
    q = select(AgentMission).where(~_JOB.where(AgentJob.parent_id.is_not(None)).exists())
    if project:
        q = q.where(AgentMission.project_id == (
            await visible_project(session, user, project)).id)
    elif (seen := await visible_project_ids(session, user)) is not None:
        q = q.where(AgentMission.project_id.in_(seen))
    if scope:
        q = q.where(SCOPES[scope])
    if state:
        q = q.where(STATE.in_(state.split(",")))
    if only is not None:
        q = q.where(AgentMission.id == only)
    rows = (await session.execute(
        q.order_by(AgentMission.finished_at.is_not(None), AgentMission.id.desc())
        .limit(limit).offset(offset))).scalars().all()
    of: dict[int, list[AgentMission]] = {}
    for m in rows:
        of.setdefault(m.project_id, []).append(m)
    out = {}
    for pid, mine in of.items():
        out.update({t.id: t for t in await _out_many(
            session, await session.get(Project, pid), mine)})
    return [out[m.id] for m in rows]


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
    m = await _mission(session, pr, mission_id)
    family = await _family(session, pr, [m.id])
    tasks = (await session.execute(
        select(AgentTask.id, AgentTask.kind, AgentTask.status, AgentTask.args,
               AgentTask.created_at, AgentTask.finished_at)
        .where(AgentTask.mission_id.in_(family), AgentTask.project_id == pr.id)
        .order_by(AgentTask.id.desc()).limit(DETAIL_ROWS))).all()
    findings = (await session.execute(
        _findings_of(pr, Vuln.id, Vuln.title, Vuln.severity, Target.host)
        .where(Vuln.mission_id.in_(family))
        .order_by(Vuln.id.desc()).limit(DETAIL_ROWS))).all()
    hosts = (await session.execute(
        select(Target.host).where(Target.mission_id.in_(family),
                                  targetshare.in_project(pr.id))
        .order_by(Target.host).limit(DETAIL_ROWS))).scalars().all()
    return MissionDetail(
        **(await _out(session, pr, m)).model_dump(),
        tasks=[MissionTask(id=t.id, kind=t.kind, status=t.status,
                           targets=_targets(t.args), created_at=t.created_at,
                           finished_at=t.finished_at) for t in tasks],
        finding_list=[MissionFinding(id=i, title=title, severity=sev, host=host)
                      for i, title, sev, host in findings],
        found_hosts=list(hosts), pass_log=[PassOut(**p) for p in passes.log_of(m)])


async def _runs(session: AsyncSession, pr: Project, m: AgentMission,
                ) -> tuple[list[AgentJob], dict[int, AgentMission]]:
    """The task's jobs, its own first, and the runs those are, by id."""
    rows = (await _jobs_of(session, pr, [m.id]))[m.id]
    runs = {x.id: x for x in (await session.execute(
        select(AgentMission).where(
            AgentMission.id.in_({j.mission_id for j in rows if j.mission_id}),
            AgentMission.project_id == pr.id))).scalars()}
    runs[m.id] = m
    return rows, runs


def _role(job: AgentJob, first: AgentJob) -> str:
    if job is first:
        return "orchestrator"
    return "planner" if job.role == "planner" else "minion"


@router.get("/{mission_id}/agents", response_model=list[MissionAgent])
async def mission_agents(mission_id: int,
                         pr: Project = Depends(require_project("readonly")),
                         session: AsyncSession = Depends(get_session)):
    """Who works on a task: its orchestrator first, then the planner and the
    minions it started, each with its conversation and what it has used."""
    m = await _mission(session, pr, mission_id)
    rows, runs = await _runs(session, pr, m)
    sums = (func.sum(LlmCall.prompt_tokens + LlmCall.cache_write_tokens),
            func.sum(LlmCall.cache_read_tokens), func.sum(LlmCall.completion_tokens))
    threads = {x.session_id for x in runs.values()}
    by_thread = {t: n for t, *n in (await session.execute(
        select(LlmCall.session_id, *sums).where(
            LlmCall.project_id == pr.id, LlmCall.session_id.in_(threads))
        .group_by(LlmCall.session_id))).all()}
    by_job = {j: n for j, *n in (await session.execute(
        select(LlmCall.job_id, *sums).where(
            LlmCall.project_id == pr.id, LlmCall.session_id.is_(None),
            LlmCall.job_id.in_([j.id for j in rows]))
        .group_by(LlmCall.job_id))).all()}

    def used(thread: int | None, job_id: int | None) -> dict:
        n = [a + b for a, b in zip(by_thread.get(thread, [0] * 3),
                                   by_job.get(job_id, [0] * 3), strict=True)]
        return dict(zip(("tokens_in", "tokens_cached", "tokens_out"), n, strict=True))

    if not rows:           # started a moment ago, or before there was a queue
        return [MissionAgent(
            role="orchestrator", title=m.goal.split("\n")[0][:300],
            status=jobs.status_of(m), reason=m.reason, thread=m.session_id,
            turns=m.turns_used, started_at=m.created_at, finished_at=m.finished_at,
            **used(m.session_id, None))]
    out = []
    for job in rows:
        run = runs.get(job.mission_id)
        if run is m and job is not rows[0]:
            run = None
        thread = run.session_id if run else None
        out.append(MissionAgent(
            job_id=job.id, role=_role(job, rows[0]), title=job.title,
            status=job.status, reason=job.wait_reason, thread=thread,
            turns=run.turns_used if run else 0,
            started_at=job.started_at, finished_at=job.finished_at,
            **used(thread, job.id)))
    return out


@router.get("/{mission_id}/targets", response_model=list[MissionTarget])
async def mission_targets(mission_id: int,
                          pr: Project = Depends(require_project("readonly")),
                          session: AsyncSession = Depends(get_session)):
    """The hosts a task touched, and what was run on each."""
    m = await _mission(session, pr, mission_id)
    family = await _family(session, pr, [m.id])
    out: dict[str, MissionTarget] = {}

    def at(host: str) -> MissionTarget:
        return out.setdefault(host.lower(), MissionTarget(host=host.lower()))

    for kind, status, args, finished in (await session.execute(
            select(AgentTask.kind, AgentTask.status, AgentTask.args,
                   AgentTask.finished_at)
            .where(AgentTask.mission_id.in_(family), AgentTask.project_id == pr.id)
            .order_by(AgentTask.id))).all():
        for host in {as_host(t) for t in _targets(args)}:
            t = at(host)
            if status == "done":
                if kind not in t.done:
                    t.done.append(kind)
                t.last_at = max(filter(None, (t.last_at, finished)), default=None)
            elif status == "failed":
                t.failed += 1
            elif status != "cancelled":
                t.waiting += 1
    for host in (await session.execute(
            select(Target.host).where(Target.mission_id.in_(family),
                                      targetshare.in_project(pr.id)))).scalars():
        at(host).added = True
    for host, n in (await session.execute(
            _findings_of(pr, Target.host, func.count(Vuln.id))
            .where(Vuln.mission_id.in_(family)).group_by(Target.host))).all():
        at(host).findings += n
    return sorted(out.values(), key=lambda t: t.host)


@router.get("/{mission_id}/retests", response_model=list[MissionRetest])
async def mission_retests(mission_id: int,
                          pr: Project = Depends(require_project("readonly")),
                          session: AsyncSession = Depends(get_session)):
    """Proofs of this task's findings that were run again, newest first."""
    m = await _mission(session, pr, mission_id)
    family = await _family(session, pr, [m.id])
    rows = (await session.execute(
        select(Poc.id, Vuln.id, Target.host, Vuln.title, Vuln.severity,
               Poc.retest_verdict, Poc.retested_at)
        .join(Vuln, Vuln.id == Poc.vuln_id).join(Target, Target.id == Vuln.target_id)
        .where(targetshare.in_project(pr.id), Poc.retest_of_id.is_not(None),
               Vuln.mission_id.in_(family))
        .order_by(Poc.id.desc()).limit(DETAIL_ROWS))).all()
    return [MissionRetest(id=i, vuln_id=v, host=h, finding=t, severity=s,
                          verdict=verdict, retested_at=when)
            for i, v, h, t, s, verdict, when in rows]


#: How many events a task's oversight log shows.
EVENT_ROWS = 500

_CONTROL = {"job.pause": "paused it", "job.resume": "resumed it",
            "job.cancel": "stopped it", "job.steer": "sent it a note",
            "job.retry": "tried it again", "job.goal": "changed its goals"}


@router.get("/{mission_id}/events", response_model=MissionEvents)
async def mission_events(mission_id: int,
                         pr: Project = Depends(require_project("readonly")),
                         session: AsyncSession = Depends(get_session)):
    """What happened to a task and its agents, oldest first, from records kept
    anyway: states, approvals, model changes, Ghost tasks, and people's
    decisions."""
    m = await _mission(session, pr, mission_id)
    rows, runs = await _runs(session, pr, m)
    # A run belongs to the first job that has it.
    job_of: dict[int, AgentJob] = {}
    for job in rows:
        if job.mission_id is not None:
            job_of.setdefault(job.mission_id, job)
    by_id = {j.id: j for j in rows}
    of_thread = {x.session_id: x.id for x in runs.values()}
    found: list[MissionEvent] = []

    def add(at: datetime | None, kind: str, job: AgentJob | None, text: str) -> None:
        if at is not None:
            found.append(MissionEvent(
                at=at, kind=kind, job_id=job.id if job else None,
                role=_role(job, rows[0]) if job else "orchestrator", text=text))

    def newest(q, by):
        return session.execute(q.order_by(by.desc()).limit(EVENT_ROWS))

    for run in runs.values():
        for e in json.loads(run.journal or "[]"):
            why = e.get("reason") or ""
            add(datetime.fromisoformat(e["at"]), "status", job_of.get(run.id),
                why if why.startswith(e["status"])
                else e["status"] + (f": {why}" if why else ""))

    asked = (await newest(
        select(Approval, User.username)
        .outerjoin(User, User.id == Approval.decided_by_user_id)
        .where(Approval.project_id == pr.id, Approval.session_id.in_(of_thread)),
        Approval.id)).all()
    for a, who in asked:
        job = job_of.get(of_thread[a.session_id])
        add(a.created_at, "approval", job, f"asked to run {a.tool_name}")
        if a.status != "pending":
            by = ("automatically" if a.decided_by == "auto" else
                  f"by {who or a.decided_by or 'the server'}")
            add(a.decided_at, "approval", job, f"{a.tool_name} {a.status} {by}")

    tasks = (await newest(
        select(AgentTask.id, AgentTask.kind, AgentTask.status, AgentTask.mission_id,
               AgentTask.job_id, AgentTask.created_at, AgentTask.finished_at)
        .where(AgentTask.project_id == pr.id, AgentTask.mission_id.in_(runs)),
        AgentTask.id)).all()
    for t in tasks:
        job = by_id.get(t.job_id) or job_of.get(t.mission_id)
        add(t.created_at, "task", job, f"queued Ghost task {t.id} ({t.kind})")
        if t.status in ("done", "failed", "cancelled"):
            add(t.finished_at, "task", job, f"Ghost task {t.id} ({t.kind}) {t.status}")

    calls = (await newest(
        select(LlmCall.id, LlmCall.session_id, LlmCall.created_at, LlmCall.connection,
               LlmCall.provider, LlmCall.model)
        .where(LlmCall.project_id == pr.id, LlmCall.session_id.in_(of_thread)),
        LlmCall.id)).all()
    last: dict[int, str] = {}
    for c in reversed(calls):
        model = f"{c.connection or c.provider} ({c.model})"
        before = last.get(c.session_id)
        if before != model:
            add(c.created_at, "model", job_of.get(of_thread[c.session_id]),
                f"model changed from {before} to {model}" if before
                else f"runs on {model}")
        last[c.session_id] = model

    marks = {f"job {j.id}": j for j in rows}
    acts = (await newest(
        select(AuditEvent).where(
            AuditEvent.project_code == pr.code, AuditEvent.action.in_(_CONTROL),
            AuditEvent.detail.in_(marks), AuditEvent.at >= m.created_at),
        AuditEvent.id)).scalars().all()
    for e in acts:
        add(e.at, "control", marks[e.detail],
            f"{e.username or 'somebody'} {_CONTROL[e.action]}")

    found.sort(key=lambda e: e.at)
    return MissionEvents(
        items=found[-EVENT_ROWS:],
        truncated=len(found) > EVENT_ROWS
        or EVENT_ROWS in (len(asked), len(tasks), len(calls), len(acts)))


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
        max_minutes=body.max_minutes,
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
    m = await _mission(session, pr, mission_id, lock=True)
    if m.kind == "session":
        if m.status in agentic.OPEN:
            await agentic.end(session, m, "stopped", f"stopped by {user.username}")
            await broker.publish("approvals", action="update", project=pr.code)
    elif m.status in ACTIVE:
        missions.finish(m, "stopped", f"stopped by {user.username}")
        await missions.cancel_queued(session, m.id)
        await team.on_end(session, m)
        await writeback.mission_ended(session, m)
    await session.commit()
    await session.refresh(m)
    return await _out(session, pr, m)
