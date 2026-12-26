"""Autoscaling: grow and shrink a cloud account's Ghost fleet to fit the work.

This module sizes a project from ONE account's own settings, as it always
did, and runs the sweep. A project with an autoscaling policy
(`autoscale_policy`) is sized over all its clouds by `fleetscale`, which
reuses the arithmetic and the drain rules here.

Off by default, per cloud account (`CloudAccount.autoscale_enabled`). When on,
`autoscale_sweep` — driven once a minute from main.py's cloud loop — sizes each
account's fleet to the queue:

* **Scale up.** When the estimated time to clear a project's remaining work
  (queued + in-flight) is longer than the account's `autoscale_hours`, launch
  ONE more Ghost this tick, in one of the account's `autoscale_regions`
  (default: any region the account has enabled), up to `max_instances`. One per
  tick is deliberate: it is self-correcting and cannot overshoot a burst.

* **Scale down, gracefully.** A Ghost is NEVER torn out from under running
  work. Only an idle Ghost (nothing claimed or running) is scaled down, and
  only one the autoscaler itself launched (`autoscaled`). It is drained when it
  has sat idle past `IDLE_GRACE`, or when the whole project will finish within
  `SCALE_DOWN_ETA` — except we never drain the last active Ghost while work
  remains, which would strand the queue. Draining is a cordon: `drain_requested_at`
  is set, the dispatcher then hands it no new work (`_may_claim`), and it is
  terminated only once it is idle AND holds no live terminal — any open host
  shell is deactivated (closed) a tick before the instance is destroyed.

* **Recycle a stale Ghost.** When `autoscale_recycle_stale` is on (the default)
  and an autoscaled Ghost has fallen a minor release behind the server, it is
  cordoned the same way a scaled-down one is — its work drains, it is torn
  down, and the scale-up on the same tick brings up a replacement on the
  current image. It is the backstop for a Ghost that cannot update in place: a
  Ghost launched before `ghost_auto_update` existed has no watchtower and would
  otherwise sit on its boot image for the whole engagement. One recycle is in
  flight at a time, so the fleet rolls a Ghost at a time. See `_is_stale`.

* **Reap a dead Ghost.** A Ghost that called home at least once and then went
  silent for `DEAD_AFTER` (10 minutes) is treated as dead rather than slow and
  is cycled: terminated outright — no cordon-and-wait, because there is nothing
  live to drain from an unreachable box — and the floor/scale-up on the same
  sweep brings up a replacement. Only the autoscaler's own Ghosts on an
  autoscaling-enabled account, so it reaps the fleet it owns and never a
  hand-deployed Ghost. See `_is_dead`.

* **Reap a stalled launch.** A Ghost whose instance came up and took an Elastic
  IP but whose agent never enrolled (`cloud_state` running/provisioning with a
  NULL `last_seen`) sits there forever if left alone. It counts as a live
  instance, so it PINS THE FLOOR -- the autoscaler sees the floor as met and
  launches no real replacement, while the dead-on-arrival box bills by the hour.
  Past `ENROLL_DEADLINE` it is terminated like a dead one and the floor/scale-up
  brings up a replacement. This is the "launch timeout" `_is_dead` defers to.
  See `_launch_stalled`.

The ETA math is a pure function (`eta_seconds`) so it can be unit-tested without
a database or AWS; everything with side effects wraps it.
"""
from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta

from sqlalchemy import exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import cloudaws, ipv6
from .models import Agent, AgentTask, CloudAccount, Project, ShellSession
from .version import VERSION

#: Set to make the cloud-management loop run a sweep NOW instead of
#: waiting out its minute. The operator who just switched autoscaling on
#: should see the fleet start moving within a moment, not on the next
#: cycle boundary. One flag for the whole loop: a sweep also does IP
#: rotation and the EIP pass, and running those early is a no-op because
#: each is gated by its own cutoff. Created at import; not bound to a
#: loop until first awaited, which is fine on 3.10+.
wake_event = asyncio.Event()


def wake() -> None:
    """Cut the cloud-management loop's between-sweep wait short so a
    sweep runs as soon as possible. Safe to call before the loop has
    started (the flag is simply already set when it first waits) and safe
    to call repeatedly (a sweep clears it). Must be called from the event
    loop, which every request handler is."""
    wake_event.set()

#: Scale-DOWN thresholds. Constants, not settings: the operator sets only the
#: scale-up threshold (`autoscale_hours`); these are the "it's basically done"
#: and "this one is doing nothing" lines, which do not vary by engagement.
#: Fifteen minutes, matching the scale-up default (`autoscale_hours` 0.25h): the
#: fleet grows while more than fifteen minutes of work is queued and winds back
#: down once less than that remains. It does not flap at the boundary -- an idle
#: Ghost is the only one scale-down ever cordons (a busy one is left alone), so
#: near the line a working fleet simply holds.
SCALE_DOWN_ETA = timedelta(minutes=15)   # whole project clears within this
IDLE_GRACE = timedelta(minutes=15)       # a Ghost claimed nothing for this long

#: ETA model. A kind with fewer than MIN_SAMPLES recent finishes has no trusted
#: average, so it is costed at DEFAULT_TASK_SECONDS; HISTORY_WINDOW bounds how
#: far back "recent" reaches.
DEFAULT_TASK_SECONDS = 180.0
MIN_SAMPLES = 3
HISTORY_WINDOW = timedelta(days=7)

#: A Ghost heard from within this counts as live capacity. Generous on purpose:
#: under-counting capacity makes the ETA look worse and over-provisions.
LIVE_WITHIN = timedelta(minutes=10)

#: A Ghost that called home at least once and then went silent for longer than
#: this is treated as DEAD -- not slow -- and cycled: terminated outright, with
#: the floor/scale-up bringing up a replacement. The same 10 minutes as
#: LIVE_WITHIN, and by design: the moment a Ghost stops counting as live
#: capacity is the moment it stops counting as alive. Only ever applied to
#: autoscaled Ghosts on an autoscaling-enabled account (`autoscale_sweep`
#: gates on that), so the autoscaler only reaps the fleet it owns.
DEAD_AFTER = timedelta(minutes=10)

#: A Ghost whose INSTANCE launched but whose agent never enrolled. `_launch_one`
#: flips `cloud_state` to "running" the moment the EC2 instance is up and holds
#: its Elastic IP, but `last_seen` stays NULL until the Ghost itself boots,
#: dials home and enrolls. A box that never gets that far -- a bad image pull, a
#: boot failure, no route to the server -- sits at `cloud_state` running/
#: provisioning with a NULL `last_seen` forever. It counts as a live instance
#: (`cloudaws._running_count`, `_autoscaled_fleet`), so it PINS THE FLOOR: the
#: autoscaler thinks the floor is met and never launches a real replacement,
#: while the dead-on-arrival box burns an instance and an Elastic IP. `_is_dead`
#: will not reap it (it never beat, so there is no stopped heartbeat); this
#: deadline is the "launch timeout" that docstring defers to. Ten minutes: a
#: Ghost that has not dialled home within ten minutes of its instance coming up
#: is treated as dead on arrival and cycled -- terminated, with the floor/scale-
#: up launching a fresh one in its place. That is enough for a t3 cold boot, a
#: Ghost-image docker pull and enrol in the ordinary case, and short enough that
#: a stuck launch does not hold the floor hostage or burn an instance and an
#: Elastic IP for long. See `_launch_stalled`.
ENROLL_DEADLINE = timedelta(minutes=10)

#: Task statuses that are still work: queued (waiting), claimed (handed out,
#: not started), running. Matches the dispatcher's own "owes work" set.
REMAINING = ("queued", "claimed", "running")
#: Statuses that occupy a slot on a Ghost right now.
ON_GHOST = ("claimed", "running")


# --------------------------------------------------------------- pure ETA math
def eta_seconds(remaining_by_kind: dict[str, int],
                avg_by_kind: dict[str, float],
                capacity: int,
                default_secs: float = DEFAULT_TASK_SECONDS) -> float:
    """Seconds to clear the remaining work at `capacity` tasks at once.

    `remaining_by_kind` counts queued + in-flight tasks per kind; `avg_by_kind`
    is the average seconds a task of that kind has recently taken; a kind with
    no history is costed at `default_secs`. Capacity is floored at 1, so a
    project with work and no live Ghost yet gets a large (not infinite) ETA —
    which is exactly what makes it scale up from zero.
    """
    cap = max(int(capacity), 1)
    total = 0.0
    for kind, n in remaining_by_kind.items():
        total += n * avg_by_kind.get(kind, default_secs)
    return total / cap


def wants_scale_up(eta_s: float, threshold_hours: float) -> bool:
    return eta_s > threshold_hours * 3600.0


def wants_scale_down(eta_s: float) -> bool:
    """The whole project is nearly done — fewer than SCALE_DOWN_ETA of work."""
    return eta_s < SCALE_DOWN_ETA.total_seconds()


#: The first `major.minor.patch` in a version string, so a dev suffix
#: (`0.8.3-dev`, which the server carries in a working tree) is parsed the same
#: as the release it is built on. `.search`, not `.match`, for the same reason.
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _version_key(v: str | None) -> tuple[int, int, int]:
    """`(major, minor, patch)` for ordering, or `(-1, -1, -1)` when there is no
    version to read — a value that sorts below every real one, so an unknown
    version is treated as the OLDEST when picking which stale Ghost to recycle
    first, but (see `_is_stale`) is never itself judged stale on its own."""
    m = _VERSION_RE.search(v or "")
    if not m:
        return (-1, -1, -1)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _is_stale(ghost_version: str | None, current: str = VERSION) -> bool:
    """True when `ghost_version` trails `current` by at least a minor release.

    Minor, not patch: the build number bumps on every commit and the published
    `:develop` image lags a merge by its build time, so a Ghost one or two
    patches behind is effectively current and recycling it would only churn
    instances. A whole minor behind is the "its scanners and task set are
    genuinely old" line.

    A version that cannot be parsed — missing, or not `N.N.N` — is NEVER stale:
    we do not terminate and relaunch a Ghost on data we cannot reason about,
    and the server's own version is likewise trusted to be readable (it is the
    `VERSION` file). Returns False the moment either side is unreadable.
    """
    g = _version_key(ghost_version)
    c = _version_key(current)
    if g == (-1, -1, -1) or c == (-1, -1, -1):
        return False
    return (g[0], g[1]) < (c[0], c[1])


def _recycle_victim(active: list[Agent], fleet: list[Agent],
                    recycle_on: bool) -> Agent | None:
    """The one stale Ghost to cordon this tick to pull it onto the current
    image, or None. Pure, so the decision can be tested without a database or a
    cloud fleet; the side effects (cordon, replace) stay in `_account_tick`.

    None when recycling is off, when NO active Ghost is a minor behind, or while
    any Ghost is still draining — one recycle is in flight at a time, so the
    fleet rolls a Ghost at a time and never drains out from under the queue. A
    Ghost already draining (`drain_requested_at` set) but not yet terminated
    (`retired_at` None) is the one in flight; a terminated one no longer counts.
    Otherwise the OLDEST-versioned stale Ghost, so a fleet several releases
    apart is pulled current oldest-first.
    """
    if not recycle_on:
        return None
    if any(a.drain_requested_at is not None and a.retired_at is None
           for a in fleet):
        return None
    stale = [a for a in active if _is_stale(a.version)]
    if not stale:
        return None
    return min(stale, key=lambda a: _version_key(a.version))


def _is_dead(agent: Agent, now: datetime, dead_after: timedelta = DEAD_AFTER
             ) -> bool:
    """Has this Ghost stopped calling home? True when it beat at least once and
    then went silent past `dead_after`. A Ghost that has NEVER checked in
    (`last_seen` None) is not dead here -- it is a launch still coming up, the
    launch timeout's business (`_launch_stalled`, keyed on ENROLL_DEADLINE), not
    a heartbeat that stopped. Pure and naive-datetime-safe, so it is tested
    without a database or a clock."""
    ls = agent.last_seen
    if ls is None:
        return False
    if ls.tzinfo is None:
        ls = ls.replace(tzinfo=UTC)
    return (now - ls) > dead_after


def _dead(fleet: list[Agent], now: datetime) -> list[Agent]:
    """The Ghosts to reap this tick: every one gone dark past DEAD_AFTER,
    whatever its drain state (a Ghost that was draining and then died is still
    dead). Pure, so the decision is tested without a cloud; the termination
    side effect stays in `_account_tick`."""
    return [a for a in fleet if _is_dead(a, now)]


def _is_launch_stalled(agent: Agent, now: datetime,
                       deadline: timedelta = ENROLL_DEADLINE) -> bool:
    """Did this Ghost's instance come up but its agent never enrol? True when it
    has NEVER checked in (`last_seen` None) yet its cloud instance is counted as
    live (`provisioning`/`running`), and it has sat that way past `deadline`
    since the row -- and so the instance -- was created. "cycling" is excluded:
    a cycling Ghost enrolled on an earlier address, so it has a `last_seen`.
    A draining Ghost is excluded too; it is already on its way out.

    This is the launch-timeout counterpart to `_is_dead`: `_is_dead` catches a
    heartbeat that STOPPED, this catches one that never STARTED. Without it a
    dead-on-arrival instance counts toward the floor forever and no replacement
    is ever launched. Pure and naive-datetime-safe, tested without a cloud."""
    if agent.last_seen is not None or agent.drain_requested_at is not None:
        return False
    if agent.cloud_state not in ("provisioning", "running"):
        return False
    created = agent.created_at
    if created is None:                      # defensive; created_at is NOT NULL
        return False
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    return (now - created) > deadline


def _launch_stalled(fleet: list[Agent], now: datetime) -> list[Agent]:
    """The Ghosts whose launch stalled before enrolment, to reap this tick.
    Pure; the termination side effect stays in `_account_tick`."""
    return [a for a in fleet if _is_launch_stalled(a, now)]


#: A cloud whose launch failed is left alone for this long, doubling with each
#: failure in a row, and then tried again. A try can cost money even when it
#: fails: an instance that never enrolls bills until it is reaped.
BACKOFF = timedelta(minutes=5)
BACKOFF_MAX = timedelta(minutes=60)


def backoff(failures: int) -> timedelta:
    # The exponent is bounded too: the count is not.
    return min(BACKOFF * 2 ** min(max(failures - 1, 0), 10), BACKOFF_MAX)


#: How `retired_reason` starts on a launch that never became a Ghost.
LAUNCH_FAILED = "launch failed: "
NEVER_ENROLLED = "never enrolled within "


def _launch_failed(agent: Agent) -> bool:
    """A launch that failed before the Ghost ever checked in. Its row is not a
    Ghost, though its instance may still exist if terminating it failed too."""
    return agent.last_seen is None and agent.cloud_state == "error"


async def launch_hold(session: AsyncSession, account: CloudAccount, project_id: int
                      ) -> tuple[datetime, str] | None:
    """(when to try again, why) after launches that failed in a row, or None.

    Read from the rows of the launches, so a restart does not forget it, and by
    provider, so that replacing the account does not either. A Ghost that
    enrolled ends the run, and so does a person who fixed or tested the
    account. One still starting says nothing yet."""
    since = account.failures_cleared_at
    rows = (await session.execute(
        select(Agent).where(
            func.coalesce(Agent.cloud_provider, "aws") == (account.provider or "aws"),
            Agent.project_id == project_id, Agent.autoscaled.is_(True),
            *([] if since is None else [Agent.created_at > since]))
        .order_by(Agent.id.desc()).limit(50))).scalars()
    failed: list[Agent] = []
    for a in rows:
        if a.last_seen is not None:
            break
        if _launch_failed(a) or (a.retired_reason or "").startswith(
                (LAUNCH_FAILED, NEVER_ENROLLED)):
            failed.append(a)
    if not failed:
        return None
    # A row is retired by the tick after it failed, so that is about when.
    # Not while its instance will not go: each retry must not move the time.
    at = max(a.retired_at or a.created_at for a in failed)
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    why = (failed[0].retired_reason or failed[0].cloud_note
           or "launch failed").removeprefix(LAUNCH_FAILED)
    return at + backoff(len(failed)), why[:200]


# ----------------------------------------------------------- database readings
async def _remaining_by_kind(session: AsyncSession, project_id: int
                             ) -> dict[str, int]:
    rows = await session.execute(
        select(AgentTask.kind, func.count())
        .where(AgentTask.project_id == project_id,
               AgentTask.status.in_(REMAINING),
               # Waiting for a Ghost with IPv6. New ones without it would
               # not take this work, and more would be launched for ever.
               ~((AgentTask.status == "queued") & ipv6.waiting())
               | exists().where(CloudAccount.project_id == project_id,
                                CloudAccount.ghost_ipv6.is_(True)))
        .group_by(AgentTask.kind))
    return {k: int(c) for k, c in rows}


async def _avg_by_kind(session: AsyncSession, project_id: int, now: datetime
                      ) -> dict[str, float]:
    cutoff = now - HISTORY_WINDOW
    rows = await session.execute(
        select(AgentTask.kind,
               func.avg(func.extract(
                   "epoch", AgentTask.finished_at - AgentTask.started_at)),
               func.count())
        .where(AgentTask.project_id == project_id,
               AgentTask.started_at.is_not(None),
               AgentTask.finished_at.is_not(None),
               AgentTask.finished_at >= cutoff)
        .group_by(AgentTask.kind))
    out: dict[str, float] = {}
    for kind, avg, n in rows:
        if n >= MIN_SAMPLES and avg and avg > 0:
            out[kind] = float(avg)
    return out


async def _capacity(session: AsyncSession, project_id: int, now: datetime
                   ) -> int:
    """Parallel task slots across this project's live, non-draining Ghosts."""
    rows = await session.execute(
        select(Agent.capacity).where(
            Agent.project_id == project_id,
            Agent.retired_at.is_(None),
            Agent.drain_requested_at.is_(None),
            Agent.last_seen.is_not(None),
            Agent.last_seen >= now - LIVE_WITHIN))
    return sum(int(c) if c and c > 0 else 1 for (c,) in rows)


async def project_eta_seconds(session: AsyncSession, project_id: int,
                              now: datetime) -> float:
    remaining = await _remaining_by_kind(session, project_id)
    if not remaining:
        return 0.0
    avg = await _avg_by_kind(session, project_id, now)
    cap = await _capacity(session, project_id, now)
    return eta_seconds(remaining, avg, cap)


async def _on_ghost_count(session: AsyncSession, agent_id: int) -> int:
    return int(await session.scalar(
        select(func.count()).select_from(AgentTask).where(
            AgentTask.agent_id == agent_id,
            AgentTask.status.in_(ON_GHOST))) or 0)


async def _active_shells(session: AsyncSession, agent_id: int) -> list[ShellSession]:
    return list((await session.execute(
        select(ShellSession).where(
            ShellSession.agent_id == agent_id,
            ShellSession.state.in_(("pending", "open"))))).scalars())


async def _idle_since(session: AsyncSession, agent: Agent) -> datetime:
    """When this Ghost last had a task finish — or, if it never has, when it was
    created, so a brand-new Ghost is given time to pick work up before it looks
    idle enough to drain."""
    last = await session.scalar(
        select(func.max(AgentTask.finished_at)).where(
            AgentTask.agent_id == agent.id))
    return last or agent.created_at


# ----------------------------------------------------------------- the actions
async def _autoscaled_fleet(session: AsyncSession, account: CloudAccount,
                            project_id: int) -> list[Agent]:
    """The autoscaler's own live Ghosts for this project on this account."""
    return list((await session.execute(
        select(Agent).where(
            Agent.cloud_account_id == account.id,
            Agent.project_id == project_id,
            Agent.autoscaled.is_(True),
            Agent.retired_at.is_(None)))).scalars())


def _allowed_regions(account: CloudAccount) -> list[str] | None:
    """The regions the operator restricted autoscaling to, or None for 'any the
    account has enabled' (the default)."""
    raw = (account.autoscale_regions or "").strip()
    if not raw:
        return None
    return [r.strip() for r in raw.split(",") if r.strip()]


async def _scale_up_one(session: AsyncSession, pr: Project,
                        account: CloudAccount) -> Agent | None:
    """Launch one autoscaled Ghost in the first allowed region that has room.

    Needs a server URL on the account: a background launch has no request to
    infer one from. Skips (and says so) if none is set."""
    if not account.server_url:
        print(f"autoscale: account {account.id} has no server_url set; "
              f"cannot launch unattended")
        return None

    allowed = _allowed_regions(account)
    if allowed is None:
        # "All regions": prefer the home region, then whatever else the
        # account has enabled, so the configured VPC/AMI is used when it can be.
        try:
            info = await cloudaws.account_regions(account)
            names = [r.get("region") for r in info.get("regions", [])
                     if r.get("region")]
        except cloudaws.CloudError:
            names = []
        allowed = [account.region] + [n for n in names if n != account.region]
    else:
        # Keep the home region first among the operator's choices when present.
        allowed = ([account.region] if account.region in allowed else []) + \
                  [r for r in allowed if r != account.region]

    last_err: str | None = None
    for region in allowed:
        try:
            agents = await cloudaws.provision(
                session, pr, account, 1,
                server_url=account.server_url, region=region,
                autoscaled=True)
        except cloudaws.CapacityError as e:
            last_err = str(e)           # region full of EIPs; try the next
            continue
        except cloudaws.CloudError as e:
            # Ceiling reached, or the account cannot launch at all: stop.
            print(f"autoscale: {pr.code}: scale-up refused: {e}")
            return None
        a = agents[0]
        if a.cloud_state == "error":
            print(f"autoscale: {pr.code}: {a.name} did not launch in {region}: "
                  f"{a.cloud_note}")
            return None                 # `launch_hold` spaces the next try
        print(f"autoscale: {pr.code}: launched {a.name} in {region} "
              f"(eta over {account.autoscale_hours}h)")
        return a
    if last_err:
        print(f"autoscale: {pr.code}: no region had room to scale up: {last_err}")
    return None


async def _release(session: AsyncSession, agent: Agent) -> None:
    """Put back what a terminated Ghost was holding. Disabling it takes it out
    of `reap_lost`'s sight, so without this its work stays `running` for good."""
    from .routers.agents import release_held
    await release_held(session, agent,
                       f"{agent.name} was terminated by autoscaling while "
                       "holding this", requeue=True)


async def _terminate_drained(session: AsyncSession, agent: Agent,
                             account: CloudAccount) -> bool:
    """Finish a drained Ghost: deactivate a live terminal first (a tick before
    the box dies, so the operator sees it close), otherwise terminate and
    retire. Returns True only when the instance was actually terminated."""
    shells = await _active_shells(session, agent.id)
    if shells:
        for s in shells:
            s.state = "closed"
        await session.commit()
        print(f"autoscale: closed {len(shells)} terminal(s) on {agent.name} "
              f"before terminating it")
        return False                    # terminate on the next tick
    try:
        await cloudaws.terminate(session, agent, account)
    except cloudaws.CloudError as e:
        print(f"autoscale: terminate {agent.name} failed: {e}")
        return False
    agent.retired_at = datetime.now(UTC)
    # Why it went: a Ghost a minor behind was cordoned to recycle it onto the
    # current image, not because the fleet outgrew the work. Inferred here
    # rather than carried on a column: the version is on the row, so the reason
    # the operator reads is the true one at the moment it is terminated.
    if _is_stale(agent.version):
        agent.retired_reason = (
            f"recycled: version {agent.version} a minor behind {VERSION}")
    else:
        agent.retired_reason = "autoscaled down (fleet larger than the work)"
    if agent.status != "disabled":
        agent.status = "disabled"
    await _release(session, agent)
    await session.commit()
    print(f"autoscale: terminated {agent.name} ({agent.retired_reason})")
    return True


async def _terminate_dead(session: AsyncSession, agent: Agent,
                          account: CloudAccount,
                          reason: str | None = None) -> bool:
    """Terminate a Ghost there is nothing to wind down from -- either dead (gone
    dark past DEAD_AFTER) or never-enrolled (its launch stalled, `reason` set).
    Unlike a drain we do NOT cordon and wait: a dead box is unreachable and a
    never-enrolled one never had a PTY, so close any shell rows it left open
    (housekeeping, so the UI does not show a terminal on a box that is gone) and
    terminate now. The floor/scale-up on the same sweep brings up a replacement,
    so the fleet is cycled. `reason` overrides the retired_reason and the log
    label; the default is the dead-heartbeat reason. Returns True when the
    instance was actually terminated; a cloud error leaves the row un-retired so
    the next tick retries."""
    shells = await _active_shells(session, agent.id)
    if shells:
        for s in shells:
            s.state = "closed"
        await session.commit()
    try:
        await cloudaws.terminate(session, agent, account)
    except cloudaws.CloudError as e:
        print(f"autoscale: terminate dead {agent.name} failed: {e}")
        return False
    agent.retired_at = datetime.now(UTC)
    if reason is None:
        mins = int(DEAD_AFTER.total_seconds() // 60)
        reason = f"dead: no heartbeat for {mins} minutes"
    agent.retired_reason = reason
    if agent.status != "disabled":
        agent.status = "disabled"
    await _release(session, agent)
    await session.commit()
    print(f"autoscale: terminated {agent.name} ({agent.retired_reason})")
    return True


async def _projects_for_account(session: AsyncSession, account: CloudAccount
                               ) -> list[Project]:
    from . import autoscale_policy
    # A project with a policy is sized as one fleet by `fleetscale` instead.
    governed = await autoscale_policy.governed_ids(session)
    if account.project_id is not None:
        pr = await session.get(Project, account.project_id)
        return [pr] if pr and pr.id not in governed else []
    if await autoscale_policy.stored(session, None) is not None:
        return []           # the site default policy replaces this setting
    # Site account: every project that has no account of its own.
    # "Of its own" for THIS provider: a project's DigitalOcean account does
    # not take it off the site's AWS one.
    own = set((await session.execute(
        select(CloudAccount.project_id).where(
            CloudAccount.project_id.is_not(None),
            CloudAccount.provider == account.provider))).scalars())
    projects = (await session.execute(select(Project))).scalars().all()
    return [p for p in projects if p.id not in own and p.id not in governed]


async def _account_tick(session: AsyncSession, account: CloudAccount,
                        now: datetime, summary: dict) -> None:
    min_n = max(1, account.autoscale_min)        # floor is never below 1
    max_n = account.autoscale_max                # None == no limit of its own
    from . import fleetscale
    for pr in await _projects_for_account(session, account):
        eta = await project_eta_seconds(session, pr.id, now)
        # "Try now" skips the wait once. Used up here, needed or not.
        tried = await fleetscale.take_tries(session, pr.id, now,
                                            account.provider or "aws")
        fleet = await _autoscaled_fleet(session, account, pr.id)
        # REAP FAILED LAUNCHES before counting anything. Such a row is not a
        # Ghost: counted as one it would hold the fleet below its floor for
        # ever. Terminated first where an instance may exist; one that will
        # not go is no Ghost either, but still counts against the ceiling.
        leaked = 0
        for a in [a for a in fleet if _launch_failed(a)]:
            fleet.remove(a)
            if await _terminate_dead(
                    session, a, account,
                    reason=(LAUNCH_FAILED + (a.cloud_note or "no reason given")
                            .removeprefix(LAUNCH_FAILED))[:200]):
                summary["terminated"] += bool(a.cloud_instance_id)
            else:
                leaked += 1
        active = [a for a in fleet if a.drain_requested_at is None]

        # REAP DEAD GHOSTS first. A Ghost silent past DEAD_AFTER is gone, not
        # slow: terminate it outright rather than cordon-and-wait, because there
        # is nothing live to drain from an unreachable box and a zombie instance
        # only burns money and holds a fleet slot. Done before the sizing
        # decisions so this tick already counts the dead one as gone -- the
        # floor and the SCALE UP below then bring up a replacement, cycling it.
        for a in _dead(fleet, now):
            if await _terminate_dead(session, a, account):
                summary["terminated"] += 1
                fleet.remove(a)
                if a in active:
                    active.remove(a)

        # REAP STALLED LAUNCHES. A Ghost whose instance came up but whose agent
        # never enrolled (NULL last_seen past ENROLL_DEADLINE) is counted as a
        # live instance and so PINS THE FLOOR: without this the autoscaler sees
        # the floor as met and never launches a real replacement, while the
        # dead-on-arrival box burns an instance and an Elastic IP. `_is_dead`
        # leaves it alone (it never beat); this is the launch timeout it defers
        # to. Reaped here, before the sizing decisions, so it no longer counts;
        # SCALE UP replaces it once `launch_hold` allows another try.
        mins = int(ENROLL_DEADLINE.total_seconds() // 60)
        for a in _launch_stalled(fleet, now):
            if await _terminate_dead(
                    session, a, account,
                    reason=f"{NEVER_ENROLLED}{mins} minutes of launch"):
                summary["terminated"] += 1
                fleet.remove(a)
                if a in active:
                    active.remove(a)

        # ENFORCE THE CEILING (drain down to autoscale_max). The operator can
        # lower `autoscale_max` below the fleet's CURRENT size at any time, e.g.
        # 10 -> 8 while 10 Ghosts are running and all are busy. The ordinary
        # SCALE DOWN below does NOT cover that: it only cordons a Ghost that is
        # idle past the grace or whose project is nearly done, so a fleet that is
        # above the new ceiling but busy on long work (high eta, every Ghost
        # holding tasks) would sit above the ceiling for ever. This pass closes
        # that gap: whenever more than `max_n` Ghosts are active, cordon the
        # excess until exactly `max_n` remain.
        #
        # It drains even a BUSY Ghost, and that is deliberate — the operator
        # asked for a smaller fleet, so a Ghost over the ceiling has to go.
        # Cordoning is graceful and never kills running work: `drain_requested_at`
        # only stops NEW claims (`_may_claim`); the Ghost keeps its current task,
        # finishes it, and is torn down by the drain-finishing block once it is
        # idle. So "drain a busy Ghost" means "stop feeding it and let it wind
        # down", not "interrupt it". IDLE Ghosts (nothing claimed/running) are
        # cordoned FIRST because they cost nothing to drain and free a slot at
        # once; busy ones only if idle ones did not get us under the ceiling.
        #
        # Runs BEFORE the scale-to-min SCALE DOWN, which cordons down to `min_n`
        # on idle/eta grounds; this one only handles the above-max case down to
        # `max_n`, which is always >= min_n (config enforces min <= max).
        if max_n is not None and len(active) > max_n:
            idle, busy = [], []
            for a in active:
                if await _on_ghost_count(session, a.id) == 0:
                    idle.append(a)
                else:
                    busy.append(a)
            for a in idle + busy:
                if len(active) <= max_n:
                    break
                a.drain_requested_at = now
                active.remove(a)
                await session.commit()
                summary["drained"] += 1
                print(f"autoscale: {pr.code}: draining {a.name} "
                      f"(fleet over lowered autoscale_max {max_n})")

        # SCALE DOWN. Only ever cordon an IDLE Ghost — one running a task is
        # never torn down — and never below the floor. Cordon when the whole
        # project is nearly done, or when this one has sat idle past the grace.
        if len(active) > min_n:
            down = wants_scale_down(eta)
            for a in list(active):
                if len(active) <= min_n:
                    break
                if await _on_ghost_count(session, a.id) > 0:
                    continue
                idle_long = (now - await _idle_since(session, a)) > IDLE_GRACE
                if not (idle_long or down):
                    continue
                a.drain_requested_at = now
                active.remove(a)
                await session.commit()
                summary["drained"] += 1
                print(f"autoscale: {pr.code}: draining {a.name} "
                      f"({'idle' if idle_long else 'winding down'})")

        # Finish draining Ghosts: deactivate any live terminal, then terminate
        # once idle. A cordoned Ghost takes no new work (`_may_claim`), so once
        # it holds nothing it is only waiting to be cleaned up.
        for a in fleet:
            if a.drain_requested_at is None:
                continue
            if await _on_ghost_count(session, a.id) == 0 and \
                    await _terminate_drained(session, a, account):
                summary["terminated"] += 1

        # RECYCLE A STALE GHOST onto the current image. A Ghost launched before
        # `ghost_auto_update` existed has no watchtower beside it and never
        # moves off its boot image; one with watchtower may still be a release
        # behind on a slow poll. Either way, once an autoscaled Ghost is a minor
        # behind the server, cordon it — its in-flight work drains, it is torn
        # down above on a later tick, and the SCALE UP below relaunches a
        # replacement on the current image (removing it from `active` here is
        # what makes the floor want one). Only ONE recycle in flight at a time:
        # never cordon another while any Ghost is still draining, so the fleet
        # rolls a Ghost at a time rather than emptying out from under the queue.
        victim = _recycle_victim(active, fleet, account.autoscale_recycle_stale)
        if victim is not None:
            victim.drain_requested_at = now
            active.remove(victim)
            await session.commit()
            summary["drained"] += 1
            print(f"autoscale: {pr.code}: recycling {victim.name} "
                  f"(version {victim.version} a minor behind {VERSION})")

        # SCALE UP, one Ghost per tick. The floor comes first — keep at least
        # `min_n` even with no work — then the workload: launch when clearing
        # the queue would take longer than the threshold. The hard ceiling on
        # the LIVE instance count is min(max_instances, autoscale_max): the
        # account's absolute cap AND, when it is set, the autoscale maximum.
        #
        # The gate is on the LIVE count (`_running_count`, which includes a
        # draining-but-not-yet-terminated victim), not on `active` alone, and
        # that is the whole fix for the recycle overshoot: a cordoned Ghost
        # still bills and still shows as a live instance, so if we only checked
        # `len(active)` against `max_n` we would launch a replacement beside the
        # draining victim and push the fleet to max_n + 1. Gating on `running`
        # makes a recycle drain -> terminate -> relaunch (a brief dip to
        # max_n - 1) instead, and the fleet never exceeds `autoscale_max`.
        need_floor = len(active) < min_n
        over_cap = max_n is not None and len(active) >= max_n
        want_work = wants_scale_up(eta, account.autoscale_hours) and not over_cap
        if need_floor or want_work:
            # Launches that keep failing are spaced out, up to an hour apart.
            hold = await launch_hold(session, account, pr.id)
            if hold is not None and hold[0] > now and not tried:
                print(f"autoscale: {pr.code}: not launching before "
                      f"{hold[0]:%H:%M} UTC, after a failed launch: {hold[1]}")
                continue
            running = await cloudaws._running_count(session, account.id) + leaked
            ceiling = (account.max_instances if max_n is None
                       else min(account.max_instances, max_n))
            if running < ceiling and \
                    await _scale_up_one(session, pr, account):
                summary["up"] += 1


#: How long a sweep waits for its units before returning without them. Under
#: main.py's AUTOSCALE_SWEEP_TIMEOUT, so that never has to cancel a sweep.
SWEEP_WAIT = 150.0
#: Policy units run at once. Each holds a database connection now and then.
SWEEP_PARALLEL = 6
#: A unit's claim on its account outlives any launch it can be in.
ACCOUNT_LEASE = timedelta(minutes=20)

#: Units still running, by key. A unit is never cancelled: cutting off a
#: launch in a worker thread would leave an instance nobody recorded.
_units: dict[tuple[str, int], asyncio.Task] = {}


async def _account_unit(account_id: int, now: datetime) -> dict:
    """One account's own autoscale settings, for projects with no policy."""
    from . import fleetscale
    from .db import SessionLocal
    summary = {"up": 0, "drained": 0, "terminated": 0}
    async with SessionLocal() as session:
        key = f"account:{account_id}"
        token = await fleetscale.take_lease(session, key, ACCOUNT_LEASE)
        if token is None:
            return summary
        try:
            account = await session.get(CloudAccount, account_id)
            if account is not None and account.autoscale_enabled:
                await _account_tick(session, account, now, summary)
        except Exception as e:                           # noqa: BLE001
            print(f"autoscale: account {account_id} failed: {e}")
            await session.rollback()
        finally:
            await fleetscale.drop_lease(session, key, token)
    return summary


async def autoscale_sweep(session: AsyncSession,
                          now: datetime | None = None) -> dict:
    """One pass over everything with autoscaling on. Returns a small summary
    (`up`, `drained`, `terminated`) for the loop's log.

    Each project with a policy, and each account still on its own settings,
    is a unit with its own session. A unit that fails or hangs holds up only
    itself: the sweep returns after SWEEP_WAIT, and the next one leaves a
    unit that is still running alone."""
    from . import autoscale_policy, fleetscale
    now = now or datetime.now(UTC)
    await cloudaws.recover_interrupted_launches(session)
    accounts = (await session.execute(
        select(CloudAccount.id).where(
            CloudAccount.autoscale_enabled.is_(True)))).scalars().all()
    projects = await autoscale_policy.enabled_projects(session)
    await session.commit()          # nothing below uses this connection

    slots = asyncio.Semaphore(SWEEP_PARALLEL)

    async def project_unit(pid: int) -> dict:
        async with slots:
            return await fleetscale.project_unit(pid, now)

    loop = asyncio.get_running_loop()
    started = []
    for key, make in ([(("project", i), project_unit) for i in projects]
                      + [(("account", i), lambda i: _account_unit(i, now))
                         for i in accounts]):
        old = _units.get(key)
        if old is not None and not old.done() and old.get_loop() is loop:
            continue
        _units[key] = task = asyncio.create_task(make(key[1]))
        started.append(task)
    summary = {"up": 0, "drained": 0, "terminated": 0}
    if not started:
        return summary
    done, slow = await asyncio.wait(started, timeout=SWEEP_WAIT)
    for task in done:
        if task.exception() is not None:
            print(f"autoscale: unit failed: {task.exception()}")
            continue
        for k in summary:
            summary[k] += task.result()[k]
    if slow:
        print(f"autoscale: {len(slow)} unit(s) still running after "
              f"{SWEEP_WAIT:g}s; left to finish")
    return summary
