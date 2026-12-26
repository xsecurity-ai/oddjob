"""One autoscaled fleet over several clouds.

A project with an `AutoscalePolicy` is sized here as a whole: the floor, the
ceiling and the hours target apply to the sum of its Ghosts. The arithmetic
and the drain rules are `autoscale`'s; what this adds is WHERE. Each launch
picks a cloud and a region, each scale-down or recycle picks which cloud to
take from, and every decision is written down with its reason.

* **Automatic.** Clouds that cannot launch are left out (credential, caps, no
  address room, backing off after a failure). A task waiting for a named cloud
  region narrows the choice to clouds with that region. Then: fewest Ghosts
  first, so the fleet stays spread out; on a tie the lower list price, when it
  is known for every cloud in the tie; then the most address room.
* **Manual split.** The percentages become whole Ghosts by largest remainder
  (`cloudsplit`). A cloud that cannot launch keeps what it has, and the others
  take the rest in proportion.

Nothing is drained just to match a split. Ghosts that go anyway (idle, over the
ceiling, a release behind) are taken from the cloud furthest over its share,
idle ones first, and their replacements go where the split is short. The one
exception is a cloud somebody turned off: its Ghosts are replaced elsewhere,
one at a time, each finishing its work first.

**Hung and failing clouds.** Launches and terminations run as tasks of their
own that are never cancelled (a worker thread cannot be, and its instance would
go unrecorded). A tick waits a bounded time for them and carries on. A launch
in flight holds a lease per project and cloud, so nothing launches there twice;
one that takes longer than LAUNCH_PATIENCE no longer counts as capacity, so
the other clouds fill in, but it does still count against the ceiling.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from . import autoscale, cloudaws, cloudsplit
from . import autoscale_policy as policies
from .autoscale_policy import LIVE_STATES, Cloud
from .db import SessionLocal
from .fleets import PROVIDERS, prices
from .models import (
    Agent,
    AgentTask,
    AutoscaleLease,
    AutoscalePolicy,
    AutoscaleState,
    CloudAccount,
    Project,
)

#: A tick's claim on its project. Longer than its bounded waits add up to.
UNIT_LEASE = timedelta(minutes=10)
#: A launch's claim on (project, cloud): longer than any launch can take, so
#: it only runs out if the process died.
LAUNCH_LEASE = timedelta(minutes=30)
#: After this a launch still in flight is not counted on any more.
LAUNCH_PATIENCE = timedelta(minutes=4)
#: How long a tick waits for one launch, for quota reads, and for
#: terminations, before it leaves them running and carries on.
LAUNCH_WAIT = 45.0
QUOTA_WAIT = 25.0
TERMINATE_WAIT = 25.0
#: Recorded decisions kept per project.
KEEP_DECISIONS = 20


# -------------------------------------------------------------------- leases
async def take_lease(session: AsyncSession, key: str,
                     ttl: timedelta) -> str | None:
    """Claim `key`, or None if somebody holds it. Commits."""
    now, token = datetime.now(UTC), secrets.token_hex(12)
    fresh = {"token": token, "taken_at": now, "expires_at": now + ttl}
    got = await session.scalar(
        pg_insert(AutoscaleLease).values(key=key, **fresh)
        .on_conflict_do_update(index_elements=[AutoscaleLease.key], set_=fresh,
                               where=AutoscaleLease.expires_at < now)
        .returning(AutoscaleLease.token))
    await session.commit()
    return token if got == token else None


async def drop_lease(session: AsyncSession, key: str, token: str) -> None:
    await session.execute(delete(AutoscaleLease).where(
        AutoscaleLease.key == key, AutoscaleLease.token == token))
    await session.commit()


# --------------------------------------------------------------------- state
async def _edit_state(project_id: int, edit) -> None:
    """Run `edit(clouds, decisions)` on the project's state under a row lock:
    a launch finishing late and the current tick both write it."""
    async with SessionLocal() as s:
        await s.execute(pg_insert(AutoscaleState).values(
            project_id=project_id).on_conflict_do_nothing())
        row = (await s.execute(select(AutoscaleState).where(
            AutoscaleState.project_id == project_id).with_for_update())).scalar_one()
        clouds = policies.loads(row.clouds, {})
        decisions = policies.loads(row.decisions, [])
        edit(clouds, decisions)
        row.clouds = json.dumps(clouds)
        row.decisions = json.dumps(decisions[:KEEP_DECISIONS])
        await s.commit()


async def note(project_id: int, now: datetime, action: str, reason: str,
               provider: str | None = None, region: str | None = None) -> None:
    """Record a decision. The same one again only moves its time."""
    entry = {"at": now.isoformat(), "action": action, "provider": provider,
             "region": region, "reason": reason[:400]}

    def edit(_clouds, decisions):
        last = decisions[0] if decisions else {}
        if action == "wait" and all(
                last.get(k) == entry[k] for k in ("action", "reason")):
            last["at"] = entry["at"]
        else:
            decisions.insert(0, entry)
    await _edit_state(project_id, edit)


async def _failed(project_id: int, provider: str, now: datetime,
                  error: str) -> None:
    def edit(clouds, _):
        c = clouds.setdefault(provider, {})
        c["failures"] = int(c.get("failures") or 0) + 1
        c["failed_at"] = now.isoformat()
        c["retry_at"] = (now + autoscale.backoff(c["failures"])).isoformat()
        c["error"] = error[:200]
    await _edit_state(project_id, edit)


#: Least time between two "Try now" for a project on one cloud, and how long
#: one that no sweep has picked up stays valid.
TRY_EVERY = timedelta(minutes=1)
TRY_VALID = timedelta(minutes=5)
_FAILURE = ("failures", "failed_at", "retry_at", "error", "blocked")


async def request_try(session: AsyncSession, project_id: int, provider: str) -> bool:
    """Let the next sweep skip `provider`'s wait once. False: asked for less
    than a minute ago. The count of failures stays, so a try that fails is
    followed by a longer wait."""
    if await take_lease(session, f"try:{project_id}:{provider}", TRY_EVERY) is None:
        return False
    at = datetime.now(UTC).isoformat()
    await _edit_state(project_id, lambda clouds, _: clouds.setdefault(
        provider, {}).update(try_at=at))
    return True


async def take_tries(session: AsyncSession, project_id: int, now: datetime,
                     only: str | None = None) -> set[str]:
    """The clouds to try now, each handed out once."""
    row = await session.get(AutoscaleState, project_id, populate_existing=True)
    asked = [p for p, s in policies.loads(row.clouds if row else None, {}).items()
             if s.get("try_at") and only in (None, p)]
    if not asked:
        return set()
    out: set[str] = set()

    def edit(clouds, _):
        for p in asked:
            at = clouds.get(p, {}).pop("try_at", None)
            if at and now - datetime.fromisoformat(at) < TRY_VALID:
                out.add(p)
    await session.commit()
    await _edit_state(project_id, edit)
    return out


# ---------------------------------------------------------------- tasks apart
#: Launches and terminations in flight, so they are not garbage-collected and
#: a Ghost is not terminated twice at once.
_tasks: set[asyncio.Task] = set()
_terminating: dict[int, int] = {}
#: Terminations at once per account, so that a cloud that has stopped
#: answering cannot hold every worker thread.
MAX_TERMINATING = 4
#: Quota reads in flight, per account: a hung one is waited on again, not
#: started again, or a dead cloud would use up the worker threads.
_reads: dict[int, asyncio.Task] = {}


def _spawn(coro) -> asyncio.Task:
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return t


async def drain_tasks() -> None:
    """Wait for this loop's launches and terminations. For tests."""
    loop = asyncio.get_running_loop()
    while mine := [t for t in _tasks if t.get_loop() is loop]:
        await asyncio.gather(*mine, return_exceptions=True)


async def _terminate(agent_id: int, reason: str | None) -> bool:
    """Terminate one Ghost with the account it was launched from. `reason`
    None means it was drained, and goes through the drain rules' last steps."""
    async with SessionLocal() as s:
        agent = await s.get(Agent, agent_id)
        if agent is None or agent.retired_at is not None:
            return False
        account = (await s.get(CloudAccount, agent.cloud_account_id)
                   if agent.cloud_account_id else None)
        if account is None:
            return False
        if reason is None:
            return await autoscale._terminate_drained(s, agent, account)
        return await autoscale._terminate_dead(s, agent, account, reason=reason)


def _start_terminate(agent: Agent, reason: str | None) -> asyncio.Task | None:
    account_id = agent.cloud_account_id or 0
    if agent.id in _terminating or sum(
            1 for a in _terminating.values() if a == account_id) >= MAX_TERMINATING:
        return None                     # a later tick gets to it
    _terminating[agent.id] = account_id

    async def run() -> bool:
        try:
            return await _terminate(agent.id, reason)
        except Exception as e:                           # noqa: BLE001
            print(f"autoscale: terminating Ghost {agent.id} failed: {e}")
            return False
        finally:
            _terminating.pop(agent.id, None)
    return _spawn(run())


async def _launch(project_id: int, account_id: int, provider: str, region: str,
                  instance_type: str | None, server_url: str,
                  serves: str | None, key: str, token: str,
                  now: datetime) -> tuple[bool, str]:
    """Launch one Ghost. -> (it is running, name or what went wrong)."""
    async with SessionLocal() as s:
        try:
            pr = await s.get(Project, project_id)
            account = await s.get(CloudAccount, account_id)
            if pr is None or account is None:
                return False, "the project or its account is gone"
            agent = (await cloudaws.provision(
                s, pr, account, 1, server_url=server_url, region=region,
                instance_type=instance_type, autoscaled=True, serves=serves))[0]
            if agent.cloud_state == "running":
                print(f"autoscale: {pr.code}: launched {agent.name} on "
                      f"{provider} in {region}")
                return True, agent.name
            error = agent.cloud_note or "the launch failed"
            await _failed(project_id, provider, now, error)
            return False, error
        except cloudaws.CeilingError as e:
            return False, str(e)            # full, not failing: no backoff
        except Exception as e:                           # noqa: BLE001
            await s.rollback()
            error = str(e) or type(e).__name__
            await _failed(project_id, provider, now, error)
            return False, error
        finally:
            await s.rollback()
            await drop_lease(s, key, token)


async def _quota(account: CloudAccount) -> tuple[dict | None, str | None]:
    """-> (the account's regions with their room, why it could not be read)."""
    task = _reads.get(account.id)
    if task is None or task.done() or task.get_loop() is not asyncio.get_running_loop():
        task = _reads[account.id] = _spawn(cloudaws.account_regions(account))
    done, _ = await asyncio.wait({task}, timeout=QUOTA_WAIT)
    if not done:
        return None, f"no answer from the provider within {QUOTA_WAIT:g}s"
    _reads.pop(account.id, None)
    if task.exception() is not None:
        return None, f"its regions could not be read: {task.exception()}"[:200]
    return task.result(), None


# ------------------------------------------------------------- pure decisions
def furthest_over(have: dict[str, int], weights: dict[str, int]) -> list[str]:
    """Clouds from the one furthest over its share, for a fleet one smaller
    than it is now, to the one furthest under."""
    want = cloudsplit.split_targets(max(sum(have.values()) - 1, 0), weights,
                                    None, have)
    order = {p: i for i, p in enumerate(have)}
    return sorted(have, key=lambda p: (-(have[p] - want.get(p, 0)), order[p]))


def drain_order(pool: list[Agent], busy: set[int], have: dict[str, int],
                weights: dict[str, int]) -> list[Agent]:
    """Idle Ghosts first; among them the most over-represented cloud first;
    then the oldest."""
    rank = {p: i for i, p in enumerate(furthest_over(have, weights))}
    return sorted(pool, key=lambda a: (
        a.id in busy, rank.get(provider_of(a), 0), a.id))


def provider_of(a: Agent) -> str:
    return a.cloud_provider or "aws"


@dataclass
class Option:
    """A cloud that could take the next Ghost."""
    cloud: Cloud
    have: int
    #: [(region, free or None)], in the order they would be used.
    regions: list[tuple[str, int]]
    room: int
    price: float | None
    #: The waiting task's region, when this cloud has it.
    wanted: str | None = None


def pick_regions(listing: dict, allowed: list[str], home: str,
                 have: dict[str, int]) -> list[tuple[str, int]]:
    """Regions with room for one more. With a list to choose from, the one
    with the fewest Ghosts first; with none, the account's home region first,
    because only there do its own network and image apply."""
    rows = {r["region"]: r for r in listing.get("regions") or [] if r.get("region")}
    names = allowed or list(rows)
    ok = [(n, int(rows[n]["free"])) for n in names
          if n in rows and (rows[n].get("free") or 0) > 0]
    if allowed:
        return sorted(ok, key=lambda r: (have.get(r[0], 0), r[0] != home, -r[1]))
    return sorted(ok, key=lambda r: (r[0] != home, have.get(r[0], 0), -r[1]))


def choose_auto(options: list[Option]) -> tuple[Option, str]:
    """The cloud for the next Ghost, and why, in a sentence."""
    if len(options) == 1:
        o = options[0]
        return o, f"{o.cloud.name} is the only enabled cloud that can launch now"
    least = min(o.have for o in options)
    tied = [o for o in options if o.have == least]
    if len(tied) == 1:
        o = tied[0]
        others = ", ".join(f"{x.cloud.name} {x.have}" for x in options if x is not o)
        return o, (f"{o.cloud.name} has the fewest Ghosts ({least}; {others}), "
                   f"which keeps the fleet spread out")
    names = " and ".join(o.cloud.name for o in tied)
    if all(o.price is not None for o in tied):
        low = min(o.price for o in tied)
        cheap = [o for o in tied if o.price == low]
        if len(cheap) == 1:
            o = cheap[0]
            return o, (f"{names} have {least} Ghosts each; {o.cloud.name} has the "
                       f"lower estimated price (${low:g} an hour for "
                       f"{o.cloud.instance_type})")
        why = "the same estimated price"
        tied = cheap
    else:
        unknown = ", ".join(o.cloud.instance_type or "?" for o in tied
                            if o.price is None)
        why = f"no known price for {unknown}"
    o = max(tied, key=lambda o: o.room)         # max keeps the first on a tie
    return o, (f"{names} have {least} Ghosts each and {why}; {o.cloud.name} has "
               f"room for {o.room} more")


def choose_manual(options: list[Option], blocked: dict[str, str],
                  have: dict[str, int], weights: dict[str, int],
                  names: dict[str, str]) -> tuple[Option | None, str]:
    """The cloud furthest below its share of a fleet one larger, with the
    clouds that cannot launch held at what they have."""
    size = sum(have.values()) + 1
    ideal = cloudsplit.split_targets(size, weights, None, have)
    want = cloudsplit.split_targets(size, weights,
                                    {p: have[p] for p in blocked if p in have}, have)
    short = [o for o in options if want.get(o.cloud.provider, 0) > o.have]
    if not short:
        return None, "no cloud with a share of the split can launch"
    o = max(short, key=lambda o: want[o.cloud.provider] - o.have)
    p = o.cloud.provider
    if ideal.get(p, 0) > o.have:
        return o, (f"{o.cloud.name} is below its {weights[p]}% share: {o.have} of "
                   f"{ideal[p]} at {size} Ghosts")
    missing = "; ".join(f"{names[q]}: {blocked[q]}" for q in weights
                        if q in blocked and have[q] < ideal.get(q, 0))
    return o, (f"{o.cloud.name} takes a Ghost that belongs elsewhere in the "
               f"split ({missing})")


# ----------------------------------------------------------------- the tick
@dataclass
class _Tick:
    pr: Project
    policy: AutoscalePolicy
    clouds: list[Cloud]
    now: datetime
    summary: dict
    #: Ghosts counted on per provider, every provider the fleet is in.
    have: dict[str, int] = field(default_factory=dict)
    #: Clouds a person asked to try now, whatever is left of their wait.
    tries: set[str] = field(default_factory=set)

    @property
    def on(self) -> list[Cloud]:
        return [c for c in self.clouds if c.enabled]

    @property
    def weights(self) -> dict[str, int]:
        """The split; in automatic mode, equal parts, which is what "stay
        spread out" means when something has to go."""
        manual = self.policy.mode == "manual"
        return {c.provider: c.row.share if manual else 1 for c in self.on}


async def project_unit(project_id: int, now: datetime) -> dict:
    """One pass over one project, if nobody else is at it."""
    summary = {"up": 0, "drained": 0, "terminated": 0}
    async with SessionLocal() as s:
        key = f"project:{project_id}"
        token = await take_lease(s, key, UNIT_LEASE)
        if token is None:
            return summary
        try:
            await _tick(s, project_id, now, summary)
        except Exception as e:                           # noqa: BLE001
            print(f"autoscale: project {project_id} failed: {e}")
        finally:
            await s.rollback()
            await drop_lease(s, key, token)
    return summary


async def _launches(session: AsyncSession, project_id: int) -> dict[str, datetime]:
    """Launches in flight: {provider: since}."""
    prefix = f"launch:{project_id}:"
    rows = (await session.execute(select(AutoscaleLease).where(
        AutoscaleLease.key.startswith(prefix, autoescape=True),
        AutoscaleLease.expires_at > datetime.now(UTC)))).scalars()
    return {r.key.removeprefix(prefix): r.taken_at for r in rows}


async def _live(session: AsyncSession, project_id: int,
                launches: dict[str, datetime]) -> int:
    """Everything of this project's that bills, launched by hand or not,
    draining or not, plus launches that have no row yet. What the fleet's
    ceiling is held against."""
    rows = (await session.execute(select(
        Agent.cloud_provider, Agent.cloud_state, Agent.autoscaled).where(
            Agent.project_id == project_id, Agent.cloud_account_id.is_not(None),
            Agent.cloud_state.in_(LIVE_STATES)))).all()
    begun = {p or "aws" for p, state, auto in rows
             if state == "provisioning" and auto}
    return len(rows) + sum(1 for p in launches if p not in begun)


async def _tick(session: AsyncSession, project_id: int, now: datetime,
                summary: dict) -> None:
    pr = await session.get(Project, project_id)
    policy, _ = await policies.resolve(session, project_id)
    if pr is None or policy is None or not policy.enabled:
        return
    t = _Tick(pr, policy, await policies.clouds_of(session, pr.id, policy),
              now, summary)
    await _forgive(session, t)
    t.tries = await take_tries(session, pr.id, now)
    min_n, max_n = max(1, policy.min_ghosts), policy.max_ghosts
    eta = await autoscale.project_eta_seconds(session, pr.id, now)
    fleet = list((await session.execute(select(Agent).where(
        Agent.project_id == pr.id, Agent.autoscaled.is_(True),
        Agent.cloud_account_id.is_not(None),
        Agent.retired_at.is_(None)).order_by(Agent.id))).scalars())
    launches = await _launches(session, pr.id)
    ending: list[asyncio.Task] = []
    asked_to_end = 0

    def end(a: Agent, reason: str | None) -> None:
        nonlocal asked_to_end
        asked_to_end += 1
        fleet.remove(a)
        task = _start_terminate(a, reason)
        if task is not None:
            ending.append(task)

    # REAP. Dead and never-enrolled Ghosts as before; also a launch that
    # failed, whose row would otherwise count as a Ghost for ever.
    for a in autoscale._dead(fleet, now):
        end(a, f"dead: no heartbeat for "
               f"{int(autoscale.DEAD_AFTER.total_seconds() // 60)} minutes")
    cleared = {c.account.id: c.account.failures_cleared_at for c in t.clouds
               if c.account is not None and c.account.failures_cleared_at}
    for a in autoscale._launch_stalled(fleet, now):
        if a.cloud_state == "provisioning" and provider_of(a) in launches:
            continue                    # still being launched, slowly
        mins = int(autoscale.ENROLL_DEADLINE.total_seconds() // 60)
        reason = f"{autoscale.NEVER_ENROLLED}{mins} minutes of launch"
        since = cleared.get(a.cloud_account_id)
        if since is None or a.created_at > since:
            await _failed(pr.id, provider_of(a), now, f"a Ghost {reason}")
        end(a, reason)
    for a in [a for a in fleet if a.last_seen is None
              and a.cloud_state in ("error", "terminated")]:
        end(a, (autoscale.LAUNCH_FAILED + (a.cloud_note or "no reason given")
                .removeprefix(autoscale.LAUNCH_FAILED))[:200])

    active = [a for a in fleet if a.drain_requested_at is None
              and a.cloud_state != "provisioning"]
    stuck = {p for p, since in launches.items()
             if datetime.now(UTC) - since > LAUNCH_PATIENCE}
    t.have = {p: sum(1 for a in active if provider_of(a) == p)
              + (1 if p in launches and p not in stuck else 0)
              for p in cloudaws.PROVIDER_KEYS}
    busy = {a.id for a in fleet
            if await autoscale._on_ghost_count(session, a.id) > 0}

    async def drain(a: Agent, why: str) -> None:
        a.drain_requested_at = now
        active.remove(a)
        t.have[provider_of(a)] -= 1
        await session.commit()
        summary["drained"] += 1
        await note(pr.id, now, "drain", f"{a.name}: {why}", provider_of(a),
                   a.cloud_region)

    # OVER THE CEILING, then SCALE DOWN: `autoscale._account_tick`'s rules, in
    # `drain_order`. Asked again after each one, as the shares have moved.
    while max_n is not None and sum(t.have.values()) > max_n and active:
        await drain(drain_order(active, busy, t.have, t.weights)[0],
                    f"the fleet is over its maximum of {max_n}")
    down = autoscale.wants_scale_down(eta)
    idle_long = {a.id for a in active if a.id not in busy and
                 now - await autoscale._idle_since(session, a) > autoscale.IDLE_GRACE}
    # Not one that queued work is waiting for by region: it would be launched
    # again on the next tick.
    asked = await _asked_regions(session, pr)
    while sum(t.have.values()) > min_n:
        pool = [a for a in active if a.id not in busy
                and (down or a.id in idle_long)
                and not asked & _serves(a.regions)]
        if not pool:
            break
        a = drain_order(pool, busy, t.have, t.weights)[0]
        await drain(a, "idle" if a.id in idle_long else "the work is nearly done")

    # FINISH DRAINING, once idle and with no terminal open.
    for a in [a for a in fleet if a.drain_requested_at is not None]:
        if a.id not in busy:
            end(a, None)
    await session.commit()              # hold no connection while waiting
    gone = 0
    if ending:
        done, _ = await asyncio.wait(ending, timeout=TERMINATE_WAIT)
        gone = sum(1 for d in done if d.result())
        summary["terminated"] += gone

    blocked = await _blocked(session, t, launches, stuck)

    # REPLACE one Ghost at a time: from a cloud that was turned off, or a
    # release behind. Only while some cloud can launch, or the fleet would
    # be rolled down to nothing. One whose instance is not gone yet still
    # bills, so it counts as the one being replaced.
    draining = gone < asked_to_end or any(
        a.drain_requested_at is not None for a in fleet)
    if not draining and len(blocked) < len(t.on) \
            and sum(t.have.values()) >= min_n:
        off = [a for a in active if provider_of(a) not in t.weights]
        stale = ([a for a in active if autoscale._is_stale(a.version)]
                 if policy.recycle_stale else [])
        if off:
            a = drain_order(off, busy, t.have, t.weights)[0]
            await drain(a, "its cloud is no longer enabled for this fleet")
        elif stale:
            a = drain_order(stale, busy, t.have, t.weights)[0]
            await drain(a, f"version {a.version} is a release behind")

    # SCALE UP, one Ghost a tick.
    size = sum(t.have.values())
    wanted, unknown = await _wanted_regions(session, pr, asked)
    if size < min_n:
        cause = f"below the minimum of {min_n}"
    elif max_n is not None and size >= max_n:
        if t.tries:
            await note(pr.id, now, "wait", f"asked to try now, but the fleet is at "
                                           f"its maximum of {max_n}")
        return
    elif autoscale.wants_scale_up(eta, policy.hours):
        cause = f"more than {policy.hours:g}h of work is queued"
    elif wanted and policy.mode == "auto":
        cause = f"a task waits for a Ghost in {wanted[0]}"
    else:
        if t.tries:
            await note(pr.id, now, "wait", "asked to try now, but the fleet needs "
                                           "no other Ghost")
        return
    await _scale_up(session, t, blocked, wanted, unknown, cause)


def _serves(regions: str | None) -> set[str]:
    return {r.strip().lower() for r in (regions or "").split(",") if r.strip()}


async def _asked_regions(session: AsyncSession, pr: Project) -> set[str]:
    """Region labels of queued work any Ghost could take, in `geo` mode."""
    if (pr.ghost_mode or "mesh").lower() != "geo":
        return set()
    return {r.strip().lower() for r in (await session.execute(
        select(AgentTask.region).where(
            AgentTask.project_id == pr.id, AgentTask.status == "queued",
            AgentTask.agent_id.is_(None), AgentTask.region.is_not(None))
        .distinct())).scalars() if r.strip()}


async def _wanted_regions(session: AsyncSession, pr: Project, asked: set[str]
                          ) -> tuple[list[str], list[str]]:
    """Of `asked`, what no Ghost serves: labels shaped like a cloud's region,
    and the rest. A label is matched to a region by exact name: "eu" may mean
    a client's network, which no cloud region stands for."""
    if not asked:
        return [], []
    served: set[str] = set()
    for regions in (await session.execute(select(Agent.regions).where(
            Agent.project_id == pr.id, Agent.retired_at.is_(None),
            Agent.drain_requested_at.is_(None),
            func.coalesce(Agent.cloud_state, "") != "error",
            Agent.regions.is_not(None)))).scalars():
        served |= _serves(regions)
    missing = sorted(asked - served)
    shaped = [r for r in missing
              if any(re.match(m.region_re, r) for m in PROVIDERS.values())]
    return shaped, [r for r in missing if r not in shaped]


async def _forgive(session: AsyncSession, t: _Tick) -> None:
    """Forget the failures from before a person fixed or tested the account."""
    state = await session.get(AutoscaleState, t.pr.id, populate_existing=True)
    seen = policies.loads(state.clouds if state else None, {})
    done = [c for c in t.clouds
            if policies.forgiven(seen.get(c.provider) or {}, c.account)]
    if not done:
        return

    def edit(clouds, _):
        for c in done:
            s = clouds.get(c.provider, {})
            if policies.forgiven(s, c.account):
                for k in _FAILURE:
                    s.pop(k, None)
    await session.commit()
    await _edit_state(t.pr.id, edit)


async def _blocked(session: AsyncSession, t: _Tick,
                   launches: dict[str, datetime], stuck: set[str]
                   ) -> dict[str, str]:
    """Enabled clouds that cannot launch now, as far as the database knows."""
    state = await session.get(AutoscaleState, t.pr.id, populate_existing=True)
    seen = policies.loads(state.clouds if state else None, {})
    live = await policies.live_counts(session, [c.account.id for c in t.on])
    here = {(p or "aws"): int(n) for p, n in await session.execute(
        select(Agent.cloud_provider, func.count()).where(
            Agent.project_id == t.pr.id, Agent.autoscaled.is_(True),
            Agent.cloud_state.in_(LIVE_STATES)).group_by(Agent.cloud_provider))}
    out = {}
    for c in t.on:
        p = c.provider
        why = policies.static_block(
            c, account_live=live.get(c.account.id, 0), here=here.get(p, 0),
            server_url=t.policy.server_url)
        s = seen.get(p) or {}
        if why is None and p in stuck:
            why = "a launch there has had no answer yet"
        elif why is None and p in launches:
            why = "a launch there is in progress"
        elif why is None and p not in t.tries and s.get("retry_at") \
                and datetime.fromisoformat(s["retry_at"]) > t.now:
            why = f"backing off after a failed launch: {s.get('error')}"
        if why:
            out[p] = why
    # A Ghost that arrived after the last failure clears the count.
    recovered = []
    for p, s in seen.items():
        if s.get("failures") and await session.scalar(select(func.count())
                .select_from(Agent).where(
                    Agent.project_id == t.pr.id, Agent.autoscaled.is_(True),
                    Agent.cloud_provider == p, Agent.last_seen.is_not(None),
                    Agent.created_at > datetime.fromisoformat(s["failed_at"]))):
            recovered.append(p)
    if recovered:
        def edit(clouds, _):
            for p in recovered:
                for k in _FAILURE:
                    clouds.get(p, {}).pop(k, None)
        await _edit_state(t.pr.id, edit)
    await session.commit()
    return out


async def _scale_up(session: AsyncSession, t: _Tick, blocked: dict[str, str],
                    wanted: list[str], unknown: list[str], cause: str) -> None:
    pr, now, policy = t.pr, t.now, t.policy
    names = {c.provider: c.name for c in t.on}
    ask = [c for c in t.on if c.provider not in blocked]
    read = dict(zip([c.provider for c in ask],
                    await asyncio.gather(*(_quota(c.account) for c in ask)),
                    strict=True))
    by_region: dict[tuple[str, str], int] = {}
    for p, region, n in await session.execute(
            select(Agent.cloud_provider, Agent.cloud_region, func.count()).where(
                Agent.project_id == pr.id, Agent.autoscaled.is_(True),
                Agent.cloud_state.in_(LIVE_STATES))
            .group_by(Agent.cloud_provider, Agent.cloud_region)):
        by_region[(p or "aws", region or "")] = int(n)
    await session.commit()

    options: list[Option] = []
    for c in ask:
        p = c.provider
        listing, error = read[p]
        if error:
            blocked[p] = error
            continue
        regions = pick_regions(
            listing, c.regions, c.account.region,
            {r: n for (q, r), n in by_region.items() if q == p})
        if not regions:
            blocked[p] = "no address room in " + (
                ", ".join(c.regions) if c.regions else "any region")
            continue
        hit = next((w for w in wanted if any(r == w for r, _ in regions)), None)
        if hit:
            regions.sort(key=lambda r: r[0] != hit)
        rooms = [n for _, n in regions]
        options.append(Option(
            c, t.have[p], regions,
            # DigitalOcean's limit is one for the account, repeated per region.
            max(rooms) if p == "digitalocean" else sum(rooms),
            prices.usd_per_hour(p, c.instance_type), hit))

    def seen(clouds, _):
        for c in t.on:
            s = clouds.setdefault(c.provider, {})
            s["blocked"] = blocked.get(c.provider)
            s["room"] = next((o.room for o in options if o.cloud is c), None)
    await _edit_state(pr.id, seen)

    extra = ""
    if unknown and policy.mode == "auto":
        extra = (f" Work also waits for region {', '.join(unknown)[:80]}, which is "
                 f"not the name of a cloud region, so no cloud was picked for it.")
    # At most one try per cloud: a launch that fails here moves on at once.
    while options:
        # Read each time round: another launch may have landed meanwhile.
        launches = await _launches(session, pr.id)
        live = await _live(session, pr.id, launches)
        await session.commit()
        if policy.max_ghosts is not None and live >= policy.max_ghosts:
            await note(pr.id, now, "wait",
                       f"{cause}, but {live} of at most {policy.max_ghosts} "
                       f"instances are running (Ghosts still draining and Ghosts "
                       f"launched by hand count)")
            return
        asked = next((o for o in options if o.cloud.provider in t.tries
                      and t.weights[o.cloud.provider]), None)
        if asked is not None:
            pick, why = asked, f"somebody asked to try {asked.cloud.name} now"
        elif policy.mode == "manual":
            pick, why = choose_manual(options, blocked, t.have, t.weights, names)
            if pick is None:
                break
        else:
            near = [o for o in options if o.wanted == wanted[0]] if wanted else []
            pick, why = choose_auto(near or options)
            if near:
                why = f"a task waits for {wanted[0]}; {why}"
        c, (region, _) = pick.cloud, pick.regions[0]
        ok, detail = await _try(session, t, c, region)
        if ok is None or ok:
            if ok:
                t.summary["up"] += 1
            await note(pr.id, now, "launch" if ok else "launching",
                       f"{cause}. {why}.{extra}"
                       + ("" if ok else f" {detail}."), c.provider, region)
            return
        blocked[c.provider] = detail
        options.remove(pick)
        await note(pr.id, now, "failed", f"{c.name} could not launch: {detail}",
                   c.provider, region)
    reasons = "; ".join(f"{names[p]}: {w}" for p, w in blocked.items())
    await note(pr.id, now, "wait",
               f"{cause}, but no enabled cloud can launch. {reasons}{extra}")


async def _try(session: AsyncSession, t: _Tick, c: Cloud,
               region: str) -> tuple[bool | None, str]:
    """Start one launch and wait a bounded time. -> (True, name), (False, why)
    or (None, ...) while it is still going."""
    key = f"launch:{t.pr.id}:{c.provider}"
    token = await take_lease(session, key, LAUNCH_LEASE)
    if token is None:
        return False, "a launch there is in progress"
    geo = (t.pr.ghost_mode or "mesh").lower() == "geo"
    task = _spawn(_launch(
        t.pr.id, c.account.id, c.provider, region,
        c.row.instance_type, c.account.server_url or t.policy.server_url or "",
        region.lower() if geo else None, key, token, t.now))
    done, _ = await asyncio.wait({task}, timeout=LAUNCH_WAIT)
    if not done:
        return None, "The launch is still in progress"
    return task.result()
