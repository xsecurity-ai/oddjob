"""The queue for AI work.

Every chat turn, task, session, proof, validation and triage is an `AgentJob`.
It asks to run (`admit`) and holds a slot only while it runs; waiting on a
Ghost task, a person or the clock is asleep and holds nothing. The model is
always called by this server. A Ghost is where the work's network calls go: a
job sticks to one, and the tasks it queues are addressed to it.

Admission is one transaction behind one advisory lock, so the site's limit
holds across projects, kinds and processes. It checks, in order:

  * the site's limit on jobs running at once (`agent.max_parallel_jobs`).
    The last slot is kept for chat, where somebody is waiting.
  * the project's own limit, and its fair share while others are waiting;
  * token and cost limits, site and project, over the last 30 days;
  * a Ghost with a free AI slot, for work that cannot do without one;
  * the lease on the target, if the work is about one.
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import logging
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, event, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import ipv6
from .db import SessionLocal
from .events import broker
from .models import (
    Agent,
    AgentJob,
    AgentMission,
    AgentTask,
    LlmCall,
    LlmConnection,
    Project,
    Target,
    TargetLease,
)

log = logging.getLogger("oddjob.jobs")

MAX_KEY = "agent.max_parallel_jobs"
TOKEN_KEY = "agent.token_limit"
COST_KEY = "agent.cost_limit"
DEFAULT_MAX = 6
#: A running job that has not been heard from for this long has no slot.
RUN_LEASE = timedelta(minutes=2)
#: A target lease nobody renews frees itself.
TARGET_LEASE = timedelta(minutes=10)
#: What a task, session or anything else may live, asleep or awake.
MAX_AGE = timedelta(days=7)
#: A queued job nothing is waiting on any more.
ABANDONED = timedelta(minutes=10)
WINDOW = timedelta(days=30)

RUNNING = "running"
ASLEEP = ("sleeping", "waiting_approval", "waiting_answer", "paused")
OPEN = ("queued", RUNNING, *ASLEEP)
ENDED = ("completed", "failed", "cancelled")
#: Higher first; age breaks ties.
CHAT_PRIORITY = 100
#: Marks the reason of a task that is waiting its turn rather than asleep.
QUEUED = "queued: "
SEVERITY_PRIORITY = {"critical": 40, "high": 30, "medium": 20, "low": 10}
#: Kinds that can do nothing without a Ghost.
NEEDS_GHOST = frozenset({"session"})
#: Kinds that are one model call and touch nothing: they take no Ghost slot.
NO_GHOST = frozenset({"proof", "validation", "triage"})


def now() -> datetime:
    return datetime.now(UTC)


class NotYet(Exception):
    """The job may not run now. `status` is what it is meanwhile."""

    def __init__(self, reason: str, status: str = "queued") -> None:
        super().__init__(reason)
        self.reason, self.status = reason, status


def _int(value: object, default: int = 0) -> int:
    try:
        return int(float(str(value)))
    except (TypeError, ValueError):
        return default


async def _lock(session: AsyncSession) -> None:
    """Held to the end of the transaction."""
    await session.execute(text(
        "SELECT pg_advisory_xact_lock(hashtext('oddjob.jobs'))"))


def new(project_id: int, kind: str, title: str, **kw) -> AgentJob:
    return AgentJob(project_id=project_id, kind=kind, title=title.strip()[:300],
                    status="queued", queued_at=now(), **kw)


async def max_parallel(session: AsyncSession) -> int:
    from .routers.settings import load_all

    return max(1, _int((await load_all(session)).get(MAX_KEY), DEFAULT_MAX))


def _live(at: datetime):
    return (AgentJob.status == RUNNING) & (AgentJob.lease_until > at)


async def expire(session: AsyncSession) -> int:
    """Running tasks and sessions nobody is running go back in the queue,
    other work nobody is waiting on fails, and leases that ran out are
    dropped. Caller commits."""
    at = now()
    await session.execute(delete(TargetLease).where(TargetLease.expires_at <= at))
    # A chat or a worker's call that died has nobody to resume it.
    await session.execute(
        update(AgentJob)
        .where(AgentJob.mission_id.is_(None), AgentJob.parent_id.is_(None),
               ((AgentJob.status == RUNNING) & (AgentJob.lease_until <= at))
               | ((AgentJob.status == "queued") & (AgentJob.queued_at <= at - ABANDONED)))
        .values(status="failed", lease_until=None, finished_at=at,
                wait_reason="whatever was running it stopped")
        .execution_options(synchronize_session=False))
    done = await session.execute(
        update(AgentJob).where(AgentJob.status == RUNNING, AgentJob.lease_until <= at)
        .values(status="queued", lease_until=None,
                wait_reason="whatever was running it stopped")
        .execution_options(synchronize_session=False))
    return done.rowcount or 0


async def spent(session: AsyncSession, project_id: int | None) -> tuple[int, float]:
    """-> (tokens, cost) over the last 30 days, site-wide for no project."""
    since = now() - WINDOW
    tokens = select(func.coalesce(func.sum(
        LlmCall.total_tokens), 0)).where(
        LlmCall.created_at >= since)
    cost = select(func.coalesce(func.sum(LlmCall.cost), 0.0)).where(
        LlmCall.created_at >= since)
    if project_id is not None:
        tokens = tokens.where(LlmCall.project_id == project_id)
        cost = cost.where(LlmCall.project_id == project_id)
    return (int((await session.execute(tokens)).scalar_one()),
            float((await session.execute(cost)).scalar_one()))


async def over_budget(session: AsyncSession, pr: Project, cfg: dict) -> str | None:
    for who, pid, tokens_cap, cost_cap in (
            ("the site", None, cfg.get(TOKEN_KEY), cfg.get(COST_KEY)),
            ("this project", pr.id, pr.agent_token_limit, pr.agent_cost_limit)):
        tokens_cap = _int(tokens_cap)
        try:
            cost_cap = float(cost_cap or 0)
        except ValueError:
            cost_cap = 0.0
        if tokens_cap <= 0 and cost_cap <= 0:
            continue
        tokens, cost = await spent(session, pid)
        if tokens_cap > 0 and tokens >= tokens_cap:
            return f"{who}'s token limit for 30 days is used up"
        if cost_cap > 0 and cost >= cost_cap:
            return f"{who}'s cost limit for 30 days is used up"
    return None


# ------------------------------------------------------------------ Ghosts
def ai_slots(agent: Agent) -> int:
    """How many AI jobs one Ghost carries: half its slots, at least one.
    Claiming (routers/agents.py) already keeps one slot free of scans."""
    from .routers.agents import NO_CEILING, effective_parallel

    return max(1, effective_parallel(agent, NO_CEILING) // 2)


async def _ghosts(session: AsyncSession, project_id: int) -> list[Agent]:
    from .routers.agents import _eligible_agents

    return [a for a in await _eligible_agents(session, project_id)
            if a.paused_at is None and a.drain_requested_at is None
            and a.retired_at is None]


async def pick_ghost(session: AsyncSession, job: AgentJob) -> int | None:
    """The Ghost the job already sticks to if it can still serve, else the
    least busy with an AI slot free. Raises when there is one and none is."""
    online = await _ghosts(session, job.project_id)
    if not online:
        if job.kind in NEEDS_GHOST:
            raise NotYet("waiting for a Ghost: none on this project is online "
                         "and accepting work")
        return None
    busy = dict((await session.execute(
        select(AgentJob.agent_id, func.count(AgentJob.id))
        .where(_live(now()), AgentJob.id != job.id,
               AgentJob.agent_id.in_([a.id for a in online]))
        .group_by(AgentJob.agent_id))).all())
    free = [a for a in online if busy.get(a.id, 0) < ai_slots(a)]
    if not free:
        if job.kind == "chat":
            return job.agent_id
        raise NotYet("waiting for a Ghost with a free AI slot")
    target = (await session.get(Target, job.target_id)
              if job.target_id is not None else None)
    if target is not None and await ipv6.Needs(session, job.project_id)(
            "httpx", {"targets": [target.host]}):
        free = [a for a in free if a.ipv6_ok] or free
    for a in free:
        if a.id == job.agent_id:
            return a.id
    return min(free, key=lambda a: (busy.get(a.id, 0), a.id)).id


async def _move_tasks(session: AsyncSession, job: AgentJob, to: int | None) -> None:
    """What the job queued and nobody has taken follows it, but for work only
    on IPv6 and a Ghost without it: that goes back to the pool."""
    ghost = await session.get(Agent, to) if to is not None else None
    needs6 = ipv6.Needs(session, job.project_id)
    for task in (await session.execute(
            select(AgentTask).where(
                AgentTask.job_id == job.id, AgentTask.status == "queued",
                AgentTask.agent_id == job.agent_id)
            .with_for_update(skip_locked=True))).scalars().all():
        if (ghost is not None and not ghost.ipv6_ok
                and await needs6(task.kind, task.args)):
            task.agent_id = None
        else:
            task.agent_id = to


# ------------------------------------------------------------ target leases
async def take_leases(session: AsyncSession, job_id: int,
                      target_ids: list[int]) -> str | None:
    """Lease every one of the targets to the job, or none. -> why not.
    Caller commits."""
    if not target_ids:
        return None
    await _lock(session)
    at = now()
    # A task and its helpers are one tester: the lease is the task's.
    job_id = await session.scalar(select(
        func.coalesce(AgentJob.parent_id, AgentJob.id))
        .where(AgentJob.id == job_id)) or job_id
    held = {x.target_id: x for x in (await session.execute(
        select(TargetLease).where(TargetLease.target_id.in_(target_ids))
        .execution_options(populate_existing=True))).scalars()}
    # A holder that has ended holds nothing, whoever has yet to tidy it up.
    over = set((await session.execute(
        select(AgentJob.id).outerjoin(AgentMission, AgentMission.id == AgentJob.mission_id)
        .where(AgentJob.id.in_([x.job_id for x in held.values()]),
               AgentJob.status.in_(ENDED) | AgentMission.status.in_(
                   ("done", "stopped", "exhausted", "failed", "denied"))))).scalars())
    for x in held.values():
        if x.job_id != job_id and x.job_id not in over and x.expires_at > at:
            return (f"the target is being tested by job {x.job_id} until "
                    f"{x.expires_at:%H:%M} UTC unless it renews")
    for tid in dict.fromkeys(target_ids):
        row = held.get(tid)
        if row is None:
            session.add(TargetLease(target_id=tid, job_id=job_id,
                                    expires_at=at + TARGET_LEASE))
        else:
            row.job_id, row.expires_at = job_id, at + TARGET_LEASE
    await session.flush()
    return None


async def renew_leases(session: AsyncSession, job_id: int) -> None:
    await session.execute(
        update(TargetLease).where(or_(
            TargetLease.job_id == job_id,
            TargetLease.job_id == select(AgentJob.parent_id)
            .where(AgentJob.id == job_id).scalar_subquery()))
        .values(expires_at=now() + TARGET_LEASE)
        .execution_options(synchronize_session=False))


# ---------------------------------------------------------------- admission
async def admit(session: AsyncSession, job: AgentJob, cfg: dict) -> None:
    """Make `job` running, or raise `NotYet`. Caller commits, promptly:
    the lock is held until then."""
    await _lock(session)
    await expire(session)
    await session.refresh(job)
    if job.status in ENDED:
        raise NotYet("it has ended", job.status)
    if job.status == "paused" and job.paused_by:
        raise NotYet(f"paused by {job.paused_by}", "paused")
    pr = await session.get(Project, job.project_id, populate_existing=True)
    if why := await over_budget(session, pr, cfg):
        raise NotYet(why)
    at = now()
    cap = max(1, _int(cfg.get(MAX_KEY), DEFAULT_MAX))
    chat = job.kind == "chat"
    running = dict((await session.execute(
        select(AgentJob.project_id, func.count(AgentJob.id))
        .where(_live(at), AgentJob.id != job.id)
        .group_by(AgentJob.project_id))).all())
    total = sum(running.values())
    if total >= (cap if chat else max(1, cap - 1)):
        raise NotYet(f"waiting for a slot: {total} of {cap} AI jobs are running")
    mine = running.get(pr.id, 0)
    if (pr.agent_max_jobs or 0) > 0 and mine >= pr.agent_max_jobs:
        raise NotYet(f"waiting for one of this project's {pr.agent_max_jobs} AI slots")
    if not chat and mine:
        waiting = set((await session.execute(
            select(AgentJob.project_id).where(
                AgentJob.status == "queued", AgentJob.project_id != pr.id))).scalars())
        if waiting and mine >= math.ceil((cap - 1 or 1) / (len(waiting) + 1)):
            raise NotYet("waiting: other projects get their share first")
    ghost = None if job.kind in NO_GHOST else await pick_ghost(session, job)
    if (job.target_id is not None and not chat
            and (why := await take_leases(session, job.id, [job.target_id]))):
        raise NotYet(why, "sleeping")
    if ghost != job.agent_id and job.agent_id is not None:
        await _move_tasks(session, job, ghost)
    job.agent_id = ghost
    job.status, job.wait_reason, job.wake_at = RUNNING, None, None
    job.lease_until = at + RUN_LEASE
    job.started_at = job.started_at or at
    await session.flush()


def park(job: AgentJob, status: str, reason: str | None,
         wake_at: datetime | None = None) -> None:
    """Give the slot back without ending."""
    job.status, job.wait_reason, job.wake_at = status, reason, wake_at
    job.lease_until = None


async def close(session: AsyncSession, job: AgentJob, status: str,
                reason: str | None = None) -> None:
    """End a job and let go of what it held. Caller commits."""
    park(job, status, reason)
    job.finished_at = job.finished_at or now()
    await session.execute(delete(TargetLease).where(TargetLease.job_id == job.id))


async def cancel_tree(session: AsyncSession, job: AgentJob, who: str) -> list[int]:
    """Cancel a job and everything it started. -> the ids. Caller commits."""
    out, todo = [], [job]
    while todo:
        j = todo.pop()
        todo += (await session.execute(
            select(AgentJob).where(AgentJob.parent_id == j.id))).scalars().all()
        if j.status in ENDED:
            continue
        await close(session, j, "cancelled", f"stopped by {who}")
        await session.execute(
            update(AgentTask)
            .where(AgentTask.job_id == j.id, AgentTask.status == "queued")
            .values(status="cancelled", finished_at=now(),
                    error=f"the AI job that queued this was stopped by {who}")
            .execution_options(synchronize_session=False))
        out.append(j.id)
    return out


async def beat(job_id: int, sessions=None) -> None:
    """Keep a running job's slot and leases."""
    async with (sessions or SessionLocal)() as s:
        await s.execute(
            update(AgentJob).where(AgentJob.id == job_id, AgentJob.status == RUNNING)
            .values(lease_until=now() + RUN_LEASE))
        await renew_leases(s, job_id)
        await s.commit()


async def announce(code: str) -> None:
    await broker.publish("jobs", action="update", project=code)


# ------------------------------------------------- what the running work is
@dataclass(frozen=True)
class Running:
    job_id: int
    agent_id: int | None
    #: Whether the Ghost can run a task of this kind with these arguments.
    takes: Callable[[str, str | None], bool]


CURRENT: contextvars.ContextVar[Running | None] = contextvars.ContextVar(
    "oddjob_job", default=None)


@contextlib.asynccontextmanager
async def running(job_id: int, agent_id: int | None):
    """Tasks queued inside belong to the job and go to its Ghost."""
    from .routers.agents import _can_take

    def takes(_kind: str, _args: str | None) -> bool:
        return False

    if agent_id is not None:
        async with SessionLocal() as s:
            a = await s.get(Agent, agent_id)
            if a is not None:
                only6 = (set() if a.ipv6_ok
                         else await ipv6.names_only_on_ipv6(s, a.project_id))
                s.expunge(a)

                def takes(kind: str, args: str | None, a: Agent = a) -> bool:
                    # A Ghost without IPv6 is not given what only it covers.
                    return _can_take(a, kind) and (
                        a.ipv6_ok or not ipv6.needs(kind, args, only6))
    token = CURRENT.set(Running(job_id, agent_id, takes))
    try:
        yield
    finally:
        CURRENT.reset(token)


@event.listens_for(AgentTask, "before_insert")
def _stick(_mapper, _connection, task: AgentTask) -> None:
    cur = CURRENT.get()
    if cur is None:
        return
    task.job_id = task.job_id or cur.job_id
    if task.agent_id is None and cur.agent_id is not None and cur.takes(task.kind, task.args):
        task.agent_id = cur.agent_id


# --------------------------------------------------------- one-shot workers
#: How long a worker's call waits its turn before it gives up.
SLOT_WAIT = 300.0

@contextlib.asynccontextmanager
async def slot(project_id: int | None, kind: str, title: str, *,
               vuln_id: int | None = None, severity: str | None = None,
               sessions=None):
    """Hold a slot around one model call, waiting for one if need be.
    Raises `NotYet` if it may not run at all: over a limit, cancelled, or no
    turn within `SLOT_WAIT`. Yields None for work that belongs to no project."""
    if project_id is None or CURRENT.get() is not None:
        yield None
        return
    from .routers.settings import load_all

    sessions = sessions or SessionLocal
    if vuln_id is not None:
        # Never the finding's own title: it may be unpublished, or deleted.
        title = f"Finding {vuln_id}"
    async with sessions() as s:
        job = new(project_id, kind, title, vuln_id=vuln_id,
                  priority=CHAT_PRIORITY if kind == "chat"
                  else SEVERITY_PRIORITY.get(severity or "", 0))
        s.add(job)
        await s.commit()
        job_id = job.id
        code = (await s.get(Project, project_id)).code
        until = asyncio.get_running_loop().time() + SLOT_WAIT
        while True:
            try:
                await admit(s, job, await load_all(s))
                await s.commit()
                break
            except NotYet as e:
                await s.rollback()
                await s.refresh(job)
                if ("limit" in e.reason or job.status in ENDED
                        or asyncio.get_running_loop().time() >= until):
                    if job.status not in ENDED:
                        await close(s, job, "failed", e.reason)
                        await s.commit()
                    await announce(code)
                    raise
                if job.wait_reason != e.reason:
                    job.wait_reason = e.reason
                    await s.commit()
                    await announce(code)
                await asyncio.sleep(1)
        ghost = job.agent_id
    await announce(code)
    ok, why = False, None
    pulse = asyncio.create_task(heartbeat(job_id, sessions))
    try:
        async with running(job_id, ghost):
            yield job
        ok = True
    except BaseException as e:
        why = type(e).__name__
        raise
    finally:
        pulse.cancel()
        async with sessions() as s:
            row = await s.get(AgentJob, job_id)
            if row is not None and row.status == RUNNING:
                await close(s, row, "completed" if ok else "failed", why)
                await s.commit()
        await announce(code)


async def account(session: AsyncSession, call: LlmCall) -> None:
    """Put one model call on its job: which job, which connection, what it
    cost. Every usage row passes here (app/agent/llmcontent.py)."""
    cur = CURRENT.get()
    if call.job_id is None and cur is not None:
        call.job_id = cur.job_id
    if call.job_id is None:
        return
    job = await session.get(AgentJob, call.job_id)
    if job is None:
        call.job_id = None
        return
    call.connection = call.connection or job.connection
    tokens_in, tokens_out = call.prompt_tokens or 0, call.completion_tokens or 0
    cost = 0.0
    if call.connection:
        row = (await session.execute(select(LlmConnection).where(
            LlmConnection.name == call.connection))).scalar_one_or_none()
        if row is not None:
            cost = ((tokens_in * (row.price_in or 0))
                    + (tokens_out * (row.price_out or 0))) / 1_000_000
    call.cost = cost
    await session.execute(
        update(AgentJob).where(AgentJob.id == job.id)
        .values(tokens=AgentJob.tokens + tokens_in + tokens_out,
                cost=AgentJob.cost + cost)
        .execution_options(synchronize_session=False))


def brief_of(job: AgentJob) -> dict:
    try:
        return json.loads(job.brief or "{}")
    except ValueError:
        return {}


# ------------------------------------------------- tasks and sessions
#: What a task or session says, as the queue says it.
OF_MISSION = {
    "proposed": "waiting_approval", "queued": "queued", "running": "queued",
    "waiting": "sleeping", "paused": "waiting_approval", "done": "completed",
    "exhausted": "completed", "failed": "failed", "stopped": "cancelled",
    "denied": "cancelled",
}


def status_of(m: AgentMission) -> str:
    """What the job of a mission that has none yet would say."""
    from .agent.questions import WAITING
    if m.status == "paused" and (m.reason or "").startswith(WAITING):
        return "waiting_answer"
    return OF_MISSION.get(m.status, "queued")


def of_mission(m: AgentMission, job: AgentJob) -> None:
    """Bring a mission's job up to date with it. A running job is left to the
    worker running it."""
    want = status_of(m)
    if want in ENDED:
        if job.status not in ENDED:
            park(job, want, m.reason)
            job.finished_at = m.finished_at or now()
        return
    if job.status in ENDED or (job.status == RUNNING and job.lease_until
                               and job.lease_until > now()):
        return
    if job.paused_by:
        park(job, "paused", f"paused by {job.paused_by}")
    elif want == "sleeping" and (m.reason or "").startswith(QUEUED):
        park(job, "queued", m.reason.removeprefix(QUEUED), m.next_run_at)
    elif want == "sleeping":
        park(job, want, f"Sleeping: {m.reason or 'waiting'}", m.next_run_at)
    else:
        park(job, want, m.reason)


async def job_of(session: AsyncSession, m: AgentMission) -> AgentJob:
    """The job of a task or session, made if it has none yet."""
    job = (await session.execute(
        select(AgentJob).where(AgentJob.mission_id == m.id)
        .order_by(AgentJob.id).limit(1))).scalar_one_or_none()
    if job is None:
        job = new(m.project_id, m.kind, m.goal.split("\n")[0], mission_id=m.id,
                  owner_id=m.owner_id, target_id=m.target_id,
                  brief=json.dumps({"goal": m.goal}))
        session.add(job)
        await session.flush()
    return job


async def tasks_of(session: AsyncSession,
                   threads: set[int]) -> dict[int, AgentMission]:
    """Conversation -> the task it belongs to: its own, or for one of its
    minions the one that started it."""
    out = {m.session_id: m for m in (await session.execute(
        select(AgentMission).where(AgentMission.session_id.in_(threads))
        .order_by(AgentMission.id))).scalars()}
    first: dict[int, AgentJob] = {}
    for job in (await session.execute(
            select(AgentJob).where(AgentJob.mission_id.in_([m.id for m in out.values()]))
            .order_by(AgentJob.id))).scalars():
        first.setdefault(job.mission_id, job)
    for thread, m in list(out.items()):
        job, seen = first.get(m.id), set()
        while job is not None and job.parent_id is not None and job.id not in seen:
            seen.add(job.id)
            job = await session.get(AgentJob, job.parent_id)
            if job is not None and job.mission_id is not None:
                out[thread] = await session.get(AgentMission, job.mission_id)
    return out


async def task_of(session: AsyncSession, thread: int | None) -> AgentMission | None:
    return None if thread is None else (await tasks_of(session, {thread})).get(thread)


async def _unstick(session: AsyncSession) -> None:
    """Work pinned to a Ghost that can no longer take it goes back to any."""
    pinned = (await session.execute(
        select(AgentJob).where(AgentJob.status.in_(OPEN),
                               AgentJob.agent_id.is_not(None)))).scalars().all()
    able: dict[int, set[int]] = {}
    for job in pinned:
        if job.project_id not in able:
            able[job.project_id] = {a.id for a in await _ghosts(session, job.project_id)}
        if job.agent_id not in able[job.project_id]:
            await _move_tasks(session, job, None)
            job.agent_id = None


async def reconcile(session: AsyncSession) -> None:
    """Every open task and session has a job that says what it is doing, and
    a job whose task ended has let go. Commits."""
    have = select(AgentJob.id).where(AgentJob.mission_id == AgentMission.id)
    for m in (await session.execute(
            select(AgentMission).where(
                AgentMission.status.in_(("proposed", "queued", "running",
                                         "waiting", "paused")),
                ~have.exists()).limit(200))).scalars().all():
        await job_of(session, m)
    await _unstick(session)
    codes: set[int] = set()
    for job, m in (await session.execute(
            select(AgentJob, AgentMission)
            .join(AgentMission, AgentMission.id == AgentJob.mission_id)
            .where(AgentJob.status.in_(OPEN)))).all():
        before = job.status
        of_mission(m, job)
        if job.status in ENDED:
            await session.execute(
                delete(TargetLease).where(TargetLease.job_id == job.id))
        if job.status != before:
            codes.add(job.project_id)
    await session.commit()
    for pid in codes:
        pr = await session.get(Project, pid)
        await announce(pr.code)


# ----------------------------------------------------------------- chat
#: How long a question waits for a slot before it is turned away.
CHAT_WAIT = 20.0


async def start_chat(project_id: int, owner_id: int | None,
                     target_id: int | None = None) -> tuple[int, int | None]:
    """A running job for one chat turn -> (job id, Ghost). Raises `NotYet`."""
    from .routers.settings import load_all

    async with SessionLocal() as s:
        # Not the question itself: the thread already holds it, and only there.
        job = new(project_id, "chat", "Question in chat", owner_id=owner_id,
                  target_id=target_id, priority=CHAT_PRIORITY)
        s.add(job)
        await s.commit()
        code = (await s.get(Project, project_id)).code
        until = asyncio.get_running_loop().time() + CHAT_WAIT
        while True:
            try:
                await admit(s, job, await load_all(s))
                await s.commit()
                break
            except NotYet as e:
                await s.rollback()
                await s.refresh(job)
                if asyncio.get_running_loop().time() >= until:
                    await close(s, job, "cancelled", e.reason)
                    await s.commit()
                    raise
                await asyncio.sleep(1)
        out = job.id, job.agent_id
    await announce(code)
    return out


async def end_chat(job_id: int, ok: bool, connection: str | None = None,
                   model: str | None = None) -> None:
    async with SessionLocal() as s:
        job = await s.get(AgentJob, job_id)
        if job is None or job.status in ENDED:
            return
        job.connection, job.model = connection or job.connection, model or job.model
        await close(s, job, "completed" if ok else "failed")
        await s.commit()
        code = (await s.get(Project, job.project_id)).code
    await announce(code)


async def heartbeat(job_id: int, sessions=None) -> None:
    """Run beside a long call, so its slot is not taken for abandoned."""
    while True:
        await asyncio.sleep(RUN_LEASE.total_seconds() / 4)
        try:
            await beat(job_id, sessions)
        except Exception:                                       # noqa: BLE001
            log.warning("job %s: heartbeat failed", job_id, exc_info=True)
