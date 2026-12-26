"""Everything a site admin needs to answer "why is it not working".

One request, because the question is never about one subsystem. "Nobody
got the report" is a question about SMTP, the report runner and the
scheduler at once, and three screens to check is how the one that
matters gets skipped.

**Three states, never two.** Working, broken, and never-used are
different answers. A Slack integration that has never sent a message is
not healthy and is not failing, and reporting it as either is how a page
earns the habit of being ignored.

Site-admin only: it names the database, the mail host and the error text
from every subsystem, which together describe the deployment closely
enough to be worth withholding.
"""
from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import servicehealth, webobscache
from ..db import get_session
from ..models import (
    Agent,
    AgentTask,
    AuditEvent,
    CveRecord,
    Exploit,
    FeedState,
    Project,
    ServiceHealth,
    Target,
    User,
    Vuln,
)
from ..security import require_site_admin
from ..version import IS_DEV, VERSION

router = APIRouter(prefix="/api/health", tags=["health"])

#: When the process came up. A surprising amount of "it started doing
#: this an hour ago" resolves to "it restarted an hour ago".
STARTED_AT = datetime.now(UTC)

#: Matches OFFLINE_AFTER in routers/agents.py. Imported there rather
#: than redefined, so the two cannot drift into disagreeing about what
#: "online" means on two different screens.


def _age(dt: datetime | None) -> float | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return round((datetime.now(UTC) - dt).total_seconds(), 1)


async def _database(session: AsyncSession) -> dict:
    """Reachable, how fast, and how big."""
    out: dict = {"state": "failing"}
    try:
        t0 = time.perf_counter()
        await session.execute(select(1))
        out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        out["state"] = "ok"
        # Kept, so the card can show whether this number is normal.
        # Rate-limited inside `record_latency`: several browsers
        # polling the page must not become several points.
        await servicehealth.record_latency("db", out["latency_ms"])
    except Exception as e:                       # noqa: BLE001
        out["last_error"] = f"{type(e).__name__}: {e}"[:300]
        return out

    from ..db import display_url, engine
    out["url"] = display_url()                   # already masked
    out["dialect"] = engine.dialect.name
    try:
        pool = engine.pool
        out["pool"] = {"checked_out": pool.checkedout(),
                       "in_pool": pool.checkedin()}
    except Exception:                            # noqa: BLE001
        pass

    # Row counts an admin actually asks for, and the ones that explain a
    # slow page.
    try:
        counts = {}
        for label, model in (("projects", Project), ("targets", Target),
                             ("findings", Vuln), ("users", User),
                             ("audit_events", AuditEvent)):
            counts[label] = int((await session.execute(
                select(func.count()).select_from(model))).scalar_one())
        out["rows"] = counts
    except Exception as e:                       # noqa: BLE001
        out["rows_error"] = str(e)[:200]

    try:
        out["size"] = (await session.execute(text(
            "SELECT pg_size_pretty(pg_database_size(current_database()))"
        ))).scalar_one()
    except Exception:                            # noqa: BLE001
        pass
    return out


async def _feed(session: AsyncSession, source: str, label: str) -> dict:
    """One vulnerability feed, as freshness rather than as a boolean.

    `records` comes from the table, not from the feed's own counter: the
    counter is what the last sync believed, and the whole point of this
    page is the case where those two have come apart.
    """
    st = await session.get(FeedState, source)
    model = CveRecord if source == "nvd" else Exploit
    held = int((await session.execute(
        select(func.count()).select_from(model))).scalar_one())

    if st is None or st.last_success_at is None:
        return {"state": "unused", "label": label, "records": held,
                "note": f"{label} has never synced — an empty result from it "
                        f"means 'nothing is recorded here', not 'nothing "
                        f"exists'",
                "last_error": st.error if st else None,
                "running": bool(st.running) if st else False}

    age = _age(st.last_success_at)
    # A day is the promise; two days is late; a week is not current data
    # any more, whatever the row count says.
    state = "ok"
    if age and age > 7 * 86400:
        state = "failing"
    elif age and age > 2 * 86400:
        state = "idle"
    if st.error:
        state = "failing" if state == "ok" else state
    return {"state": state, "label": label,
            "synced": st.last_success_at.isoformat(),
            "age_seconds": age, "records": held,
            "counter_says": st.records,
            "last_error": st.error, "running": bool(st.running),
            "resume_from": st.cursor}


#: How recently a project must have started or finished a task for its
#: old queued work to count as a backlog being worked through rather
#: than stalled. Longer than any heartbeat gap, shorter than an hour.
MOVING_WINDOW = timedelta(minutes=15)

#: Why a project's old queued work is not running, worst first. The first
#: three are faults with different remedies, and the point of naming them
#: is that the remedy differs; `slots` is the fourth, NON-fault answer --
#: able ghosts, all busy -- which a deep queue produces on a healthy
#: fleet. One short phrase each, for the one-line note.
STALL_REASON_PHRASE = {
    "no_ghost": "no online ghost on their project",
    "no_tool": "no online ghost can run the queued kind",
    "geo": "no online ghost in the required region",
    "slots": "ghosts present and able, with no free slot",
}
_STALL_ORDER = {"no_ghost": 0, "no_tool": 1, "geo": 2, "slots": 3}


def _stall_reason(mode: str | None, eligible: list,
                  tasks: list[tuple[str, str | None]]) -> tuple[str, str]:
    """Why a project's old queued work is not running, as (reason, detail).

    `tasks` is each stranded task's (kind, region). Mirrors the
    dispatcher's own filters -- `_eligible_agents` decided `eligible`,
    and `_has_runner`/`_has_tool`/`_regions_of` are the same predicates
    `_can_take` uses -- so this page names the cause the scheduler acts
    on rather than a second guess. Pure given the agent objects, so it is
    tested without a database.

    "queued" and "queued but un-runnable" are different states and only
    one is fine; this is the function that tells them apart.
    """
    from .agents import _has_runner, _has_tool, _regions_of
    if not eligible:
        return ("no_ghost",
                "every ghost on this project is offline or disabled")
    # A kind no online ghost can run -- missing runner or missing tool is
    # the same wait to the operator: the task sits until a build that has
    # it comes online.
    unrunnable = sorted(
        {k for (k, _r) in tasks}
        - {k for (k, _r) in tasks
           if any(_has_runner(a, k) and _has_tool(a, k) for a in eligible)})
    if unrunnable:
        return ("no_tool", "no online ghost can run: " + ", ".join(unrunnable))
    # geo-mode work whose region no online ghost advertises. A named
    # region runs there or not at all (see `_can_take`), so an
    # unadvertised region is a stall, not a fall-through.
    if (mode or "mesh").lower() == "geo":
        advertised: set[str] = set()
        for a in eligible:
            advertised |= _regions_of(a)
        want = sorted({(r or "").strip().lower() for (_k, r) in tasks
                       if (r or "").strip()} - advertised)
        if want:
            return ("geo",
                    "no online ghost advertises region(s): " + ", ".join(want))
    # Ghosts are present and able; the work is simply waiting for a free
    # slot. Not a fault -- a deep queue drains slowly even on a healthy
    # fleet, which is the false alarm MOVING_WINDOW already guards and
    # this names so an operator is not sent hunting for a broken fleet.
    return ("slots", "ghosts are present and able; none has a free slot")


async def _ghosts(session: AsyncSession) -> dict:
    """The fleet, and the work it is or is not getting through."""
    from .agents import OFFLINE_AFTER, _stale

    agents = list((await session.execute(select(Agent))).scalars())
    busy: dict[int, int] = {}
    for aid, n in (await session.execute(
            select(AgentTask.agent_id, func.count())
            .where(AgentTask.status.in_(("claimed", "running")))
            .group_by(AgentTask.agent_id))).all():
        if aid is not None:
            busy[aid] = int(n)

    states: dict[str, int] = {}
    rows = []
    for a in agents:
        st = _stale(a, busy.get(a.id, 0))
        states[st] = states.get(st, 0) + 1
        rows.append({"id": a.id, "name": a.name, "state": st,
                     # Null, not a placeholder string. An agent old
                     # enough to predate version reporting, or one that
                     # has been created but has never registered, has
                     # not told us anything — and "unknown" rendered as
                     # though it were a version is how a fleet summary
                     # grows a bucket that is not a version.
                     "version": a.version or None,
                     "last_seen": a.last_seen.isoformat() if a.last_seen else None,
                     "age_seconds": _age(a.last_seen),
                     "missing_tools": (a.missing_tools or "") or None})

    queue: dict[str, int] = {}
    for status, n in (await session.execute(
            select(AgentTask.status, func.count())
            .group_by(AgentTask.status))).all():
        queue[str(status)] = int(n)

    # Work waiting over an hour, per project. That alone is not a fault:
    # a deep queue of full-port scans takes hours to drain however
    # healthy the fleet is, and calling that "no ghost has taken them"
    # sent an operator hunting for a broken dispatcher while the ghosts
    # were finishing hundreds of tasks an hour. So each project's old
    # work is split by whether that project is MOVING -- any of its
    # tasks started or finished in the last MOVING_WINDOW:
    #   backlog  old work, ghosts are getting through it    (info)
    #   stalled  old work, nothing has moved                (warning)
    now = datetime.now(UTC)
    old_by_project = {pid: int(n) for pid, n in (await session.execute(
        select(AgentTask.project_id, func.count())
        .where(AgentTask.status == "queued",
               AgentTask.created_at < now - timedelta(hours=1))
        .group_by(AgentTask.project_id))).all()}
    moving: set[int] = set()
    if old_by_project:
        since = now - MOVING_WINDOW
        moving = {pid for (pid,) in (await session.execute(
            select(AgentTask.project_id).distinct()
            .where(AgentTask.project_id.in_(list(old_by_project)),
                   (AgentTask.started_at >= since)
                   | (AgentTask.finished_at >= since)))).all()}
    stuck = sum(old_by_project.values())
    stalled = sum(n for pid, n in old_by_project.items() if pid not in moving)
    backlog = stuck - stalled

    # For each STALLED project, say WHY -- "queued" and "queued but
    # un-runnable" are different states, and the remedy differs by reason
    # (no online ghost / geo mismatch / no tool). Reuses the dispatcher's
    # own eligibility so the page names the same cause the scheduler acts
    # on. Only the non-moving projects: a moving one is a backlog that is
    # already accounted for. Stalled projects are few, so a per-project
    # eligibility read is affordable on this admin-only page.
    stalled_projects: list[dict] = []
    stalled_pids = [pid for pid in old_by_project if pid not in moving]
    if stalled_pids:
        from .agents import _eligible_agents
        codes = dict((await session.execute(
            select(Project.id, Project.code)
            .where(Project.id.in_(stalled_pids)))).all())
        modes = dict((await session.execute(
            select(Project.id, Project.ghost_mode)
            .where(Project.id.in_(stalled_pids)))).all())
        by_pid: dict[int, list[tuple[str, str | None]]] = {}
        oldest: dict[int, datetime] = {}
        for pid, kind, region, created in (await session.execute(
                select(AgentTask.project_id, AgentTask.kind,
                       AgentTask.region, AgentTask.created_at)
                .where(AgentTask.project_id.in_(stalled_pids),
                       AgentTask.status == "queued",
                       AgentTask.created_at < now - timedelta(hours=1)))).all():
            by_pid.setdefault(pid, []).append((kind, region))
            if pid not in oldest or created < oldest[pid]:
                oldest[pid] = created
        for pid in stalled_pids:
            elig = await _eligible_agents(session, pid)
            reason, detail = _stall_reason(
                modes.get(pid), elig, by_pid.get(pid, []))
            stalled_projects.append(
                {"project": codes.get(pid), "pooled": old_by_project[pid],
                 "oldest_seconds": _age(oldest.get(pid)),
                 "eligible": len(elig), "reason": reason, "detail": detail})
        stalled_projects.sort(key=lambda s: (_STALL_ORDER.get(s["reason"], 9),
                                             -(s["oldest_seconds"] or 0)))
    # The fault reasons (not `slots`) summarised for the one-line note.
    stall_reasons = sorted({s["reason"] for s in stalled_projects
                            if s["reason"] != "slots"},
                           key=lambda r: _STALL_ORDER.get(r, 9))
    reason_tail = (" — " + "; ".join(STALL_REASON_PHRASE[r]
                                     for r in stall_reasons)
                   if stall_reasons else "")

    done_1h = int((await session.execute(
        select(func.count()).select_from(AgentTask)
        .where(AgentTask.finished_at >= now - timedelta(hours=1)))
    ).scalar_one())

    online = states.get("online", 0) + states.get("busy", 0)
    if not agents:
        state = "unused"
    elif online == 0:
        state = "failing"
    elif stalled:
        state = "idle"
    else:
        state = "ok"
    return {"state": state, "ghosts": rows, "by_state": states,
            # The fleet's versions, summarised from the same list of
            # agents the rows came from rather than from a second
            # query. One read, so the card and the rows under it
            # cannot disagree about which ghosts exist.
            "versions": servicehealth.fleet_versions(
                (a.version for a in agents), server_version=VERSION),
            "queue": queue, "queued_over_an_hour": stuck,
            #: Of those, the ones in a project nothing has moved in.
            #: The only part that is a fault.
            "queued_stalled": stalled,
            #: The rest: old, but the ghosts are working through them.
            "queued_backlog": backlog,
            #: Each stalled project with WHY its old work is not running
            #: -- no online ghost / no tool / geo mismatch / just busy --
            #: so "queued" and "queued but un-runnable" are told apart.
            "stalled_projects": stalled_projects,
            "completed_last_hour": done_1h,
            "offline_after_seconds": int(OFFLINE_AFTER.total_seconds()),
            "note": ("no ghosts are enrolled" if not agents
                     else "no ghost has checked in" if online == 0
                     else (f"{stalled} task(s) queued over an hour and "
                           f"nothing in their project has started or "
                           f"finished in {int(MOVING_WINDOW.total_seconds() // 60)} "
                           f"minutes{reason_tail}") if stalled
                     else (f"{backlog} task(s) waiting over an hour for a "
                           f"free slot; ghosts are working through them "
                           f"({queue.get('running', 0)} running, {done_1h} "
                           f"done in the last hour)") if backlog
                     else None)}


@router.get("/site", response_model=dict)
async def site_health(_: User = Depends(require_site_admin),
                      session: AsyncSession = Depends(get_session)):
    """Every subsystem, in one request."""
    rows = {r.service: r for r in
            (await session.execute(select(ServiceHealth))).scalars()}

    from .. import cloud_loop_health
    from ..events import broker
    from .settings import load_all
    cfg = await load_all(session)

    slack = servicehealth.describe(
        rows.get("slack"),
        never_used="no message has ever been sent from this install")
    slack["configured"] = bool(str(cfg.get("slack.bot_token") or "").strip())
    # Being unconfigured explains an unused row, and saying so here is
    # the difference between "broken" and "you have not set it up".
    if not slack["configured"] and slack["state"] == "unused":
        slack["note"] = "no bot token is set"
    slack["enabled"] = bool(cfg.get("slack.enabled", True))
    if not slack["enabled"]:
        slack["note"] = "Slack is disabled in Settings"

    smtp = servicehealth.describe(
        rows.get("smtp"), never_used="no mail has ever been sent")
    smtp["configured"] = bool(str(cfg.get("smtp.host") or "").strip())
    smtp["host"] = str(cfg.get("smtp.host") or "") or None
    if not smtp["configured"] and smtp["state"] == "unused":
        smtp["note"] = "no SMTP host is set"

    # MaxMind. "Configured" is the key being present; "state" is
    # whether a download has ever worked. The two are separate on
    # purpose -- a key that was set but has never successfully fetched
    # a database is the common misconfiguration, and one boolean
    # cannot show it.
    from .. import geoip
    maxmind = servicehealth.describe(
        rows.get("maxmind"),
        never_used="no database has ever been downloaded")
    maxmind["configured"] = bool(
        str(cfg.get("geoip.account_id") or "").strip()
        and str(cfg.get("geoip.license_key") or "").strip())
    maxmind["enabled"] = bool(cfg.get("geoip.enabled"))
    maxmind["editions"] = geoip.parse_editions(cfg.get("geoip.editions"))
    # Which databases are actually on disk, and when each was built.
    # The age is the thing worth seeing: GeoLite2 is rebuilt twice a
    # week, and a year-old City database answers confidently and wrongly.
    maxmind["databases"] = geoip.installed()
    if not maxmind["configured"] and maxmind["state"] == "unused":
        maxmind["note"] = "no account id and licence key are set"
    elif maxmind["configured"] and not maxmind["databases"]:
        maxmind["note"] = ("configured, but no database has been downloaded "
                           "yet — lookups will return nothing until one is")

    try:
        from ..slack_socket import worker as slack_worker
        socket = {"connected": bool(slack_worker.connected),
                  "last": slack_worker.last}
    except Exception:                            # noqa: BLE001
        socket = {"connected": False, "last": "not running"}

    # The background loops, and what each last did.
    #
    # Both of these fail silently when they fail at all: a crashed
    # asyncio task leaves the app healthy, every endpoint answering,
    # and nothing happening. For standing orders that means an
    # operator believing their estate is being enumerated and scanned
    # when it is not, which is worse than the feature being off,
    # because "off" is visible on the Targets screen and this is not.
    #
    # `last` rather than only `running`: a loop can be alive and doing
    # nothing for a reason worth reading -- no project has a standing
    # order, no agent is online -- and "running: true" alone does not
    # distinguish that from work actually being queued.
    workers = {}
    for name, mod, attr in (("standing_orders", "..automation", "worker"),
                            ("remediation", "..agent.remediate", "worker"),
                            ("cvss", "..agent.cvssworker", "worker")):
        try:
            import importlib
            w = getattr(importlib.import_module(mod, __package__), attr)
            task = getattr(w, "task", None)
            workers[name] = {
                "running": bool(getattr(w, "running", False))
                and task is not None and not task.done(),
                "last": getattr(w, "last", None),
            }
            # A task that finished is a loop that will never run again.
            # Said plainly rather than left as `running: false`, which
            # reads the same as "not started yet".
            if task is not None and task.done():
                exc = task.exception() if not task.cancelled() else None
                workers[name]["stopped"] = (
                    f"{type(exc).__name__}: {exc}" if exc else "exited")
        except Exception as e:                   # noqa: BLE001
            workers[name] = {"running": False, "last": f"unavailable: {e}"}

    audit_newest = (await session.execute(
        select(func.max(AuditEvent.at)))).scalar_one_or_none()

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "server": {
            "state": "ok",
            # Which Oddjob this is. Read from the VERSION file at
            # import (see app/version.py), never a literal here — a
            # second literal is a second answer, and it is always the
            # stale one.
            "version": VERSION,
            # Stated rather than left for the reader to spot the
            # suffix. "0.0.1-dev-1759900000" in a bug report is only
            # useful if whoever reads it knows that means an
            # unreleased build of 0.0.1.
            "dev": IS_DEV,
            "started_at": STARTED_AT.isoformat(),
            "uptime_seconds": _age(STARTED_AT),
            "sse_subscribers": broker.subscriber_count,
        },
        "database": await _database(session),
        "cve_feed": await _feed(session, "nvd", "NVD"),
        "exploit_feed": await _feed(session, "exploitdb", "Exploit-DB"),
        "slack": slack,
        "slack_socket": socket,
        "workers": workers,
        # The single cloud-management loop (main.py _cloud_ip_rotation), which
        # does rotation, autoscaling and the EIP/ENI sweep in one task. A
        # stale `heartbeat` means the loop is wedged on a hung AWS call; an
        # `autoscale.last_error` means that section raised or was bounded by a
        # timeout. A live deployment once sat ~20h with this invisible.
        "cloud_loop": cloud_loop_health.record.snapshot(),
        # The exposure ranking's parsed-exchange cache (#563): held rows
        # against `ODDJOB_WEBOBS_CACHE_ROWS`, and how many projects are too
        # big for it and so are read in full on every exposure rebuild.
        "exposure_web_cache": webobscache.stats(),
        "smtp": smtp,
        "maxmind": maxmind,
        "ghosts": await _ghosts(session),
        # 24 hours of history for the three cards that have any. In
        # the same response as the cards themselves, because a second
        # request would let the number and the line beside it come
        # from two different moments.
        "series": await servicehealth.series(session, ("db", "slack", "smtp")),
        "audit": {
            "state": "ok" if audit_newest else "unused",
            "newest": audit_newest.isoformat() if audit_newest else None,
            "age_seconds": _age(audit_newest),
            "retain_days": cfg.get("audit.retain_days"),
        },
    }


@router.get("/profile", response_model=dict)
async def profile(seconds: float = 30, _: User = Depends(require_site_admin)):
    """Sample this server's own stacks for `seconds` (max 120). Site admins.

    For finding what holds the single server process when the app is
    slow: background loops included, which request timings cannot see.
    Read-only. See app/sampler.py.
    """
    import asyncio

    from fastapi import HTTPException

    from .. import sampler
    try:
        return await asyncio.to_thread(sampler.sample, seconds)
    except RuntimeError as e:
        raise HTTPException(409, str(e)) from e
