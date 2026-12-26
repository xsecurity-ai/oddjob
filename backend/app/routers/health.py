"""Everything a site admin needs to answer "why is it not working".

One request, because the question is never about one subsystem. "Nobody
got the report" is a question about SMTP, the report runner and the
scheduler at once, and three screens to check is how the one that
matters gets skipped.

**Never just two states.** Working, broken, and never-used are different
answers. A Slack integration that has never sent a message is not healthy
and is not failing, and reporting it as either is how a page earns the
habit of being ignored. The states are defined in app/healthchecks.py, and
`verdict` lists only what needs a person, with the reason and what to do.

**The page polls this**, so every check is an index range, a small table or
cached. Rows are only for Ghosts heard from in the last day: a deployment
keeps every Ghost it ever enrolled.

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
from sqlalchemy.orm import load_only

from .. import cloud_loop_health, healthchecks, ipv6, servicehealth, webobscache
from ..db import get_session
from ..models import (
    Agent,
    AgentTask,
    AuditEvent,
    CloudAccount,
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
        out["last_error"] = type(e).__name__
        out["fix"] = "Check that PostgreSQL is running and reachable."
        return out

    from ..db import display_url, engine
    out["url"] = display_url()                   # already masked
    out["dialect"] = engine.dialect.name
    try:
        pool = engine.pool
        use = healthchecks.pool_use(pool.checkedout(), pool.size(),
                                    getattr(pool, "_max_overflow", 0))
        out["pool"] = {"checked_out": pool.checkedout(),
                       "in_pool": pool.checkedin(), "limit": use["limit"]}
        if use["state"] != "ok":
            out |= {k: use[k] for k in ("state", "note", "fix")}
    except Exception:                            # noqa: BLE001
        pass

    # Row counts an admin actually asks for, and the ones that explain a
    # slow page.
    try:
        counts = {}
        for label, model in (("projects", Project), ("targets", Target),
                             ("findings", Vuln), ("users", User),
                             ("audit_events", AuditEvent)):
            counts[label] = await healthchecks.count_rows(session, model)
        out["rows"] = counts
    except Exception as e:                       # noqa: BLE001
        out["rows_error"] = str(e)[:200]

    try:
        async def size() -> str:
            return (await session.execute(text(
                "SELECT pg_size_pretty(pg_database_size(current_database()))"
            ))).scalar_one()
        out["size"] = await healthchecks.cached("db_size", 300, size)
    except Exception:                            # noqa: BLE001
        pass
    return out


async def _feed(session: AsyncSession, source: str, label: str,
                enabled: bool = True) -> dict:
    """One vulnerability feed, as freshness rather than as a boolean.

    `records` comes from the table, not from the feed's own counter: the
    counter is what the last sync believed, and the whole point of this
    page is the case where those two have come apart.
    """
    st = await session.get(FeedState, source)
    model = CveRecord if source == "nvd" else Exploit
    held = await healthchecks.count_rows(session, model)
    error = servicehealth.safe_text(st.error) if st else None

    if st is None or st.last_success_at is None:
        return {"state": "failing" if enabled and error
                else "unused" if enabled else "off",
                "label": label, "records": held, "enabled": enabled,
                "fix": FEED_FIX if enabled and error else None,
                "note": f"{label} has never synced — an empty result from it "
                        f"means 'nothing is recorded here', not 'nothing "
                        f"exists'",
                "last_error": error,
                "running": bool(st.running) if st else False}

    age = _age(st.last_success_at)
    # A day is the promise; two days is late; a week is not current data
    # any more, whatever the row count says.
    state, note = "ok", None
    if not enabled:
        state, note = "off", "switched off; what was downloaded is still used"
    elif age and age > 2 * 86400:
        state = "failing" if age > 7 * 86400 else "attention"
        note = f"last updated {int(age // 86400)} days ago; it should be daily"
    elif error:
        # Yesterday's data is still good, so one failed run is not an outage.
        state, note = "attention", f"the last update failed: {error}"
    return {"state": state, "label": label, "note": note, "enabled": enabled,
            "fix": FEED_FIX if state in healthchecks.RANK else None,
            "synced": st.last_success_at.isoformat(),
            "age_seconds": age, "records": held,
            "counter_says": st.records,
            "last_error": error, "running": bool(st.running),
            "resume_from": st.cursor}


FEED_FIX = ("Check that the server can reach the internet; it tries again "
            "within the hour. Site Config has the switch and the NVD key.")

#: Only Ghosts heard from within this are listed, or say which versions
#: are in use.
ACTIVE_WITHIN = timedelta(hours=24)
#: And no more rows than this, newest first.
MAX_GHOST_ROWS = 200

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
    "no_ipv6": "no online ghost has working IPv6 for targets that need it",
    "geo": "no online ghost in the required region",
    "slots": "ghosts present and able, with no free slot",
}
_STALL_ORDER = {"no_ghost": 0, "no_tool": 1, "no_ipv6": 2, "geo": 3, "slots": 4}


def _stall_reason(mode: str | None, eligible: list,
                  tasks: list[tuple[str, str | None]],
                  need_ipv6: int = 0) -> tuple[str, str]:
    """Why a project's old queued work is not running, as (reason, detail).

    `tasks` is each stranded task's (kind, region), and `need_ipv6` how many
    were passed over for want of IPv6. Mirrors the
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
    if need_ipv6 and not any(a.ipv6_ok for a in eligible):
        return ("no_ipv6", f"{need_ipv6} task(s) wait: {ipv6.WAIT_REASON}")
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

    now = datetime.now(UTC)
    active = Agent.last_seen >= now - ACTIVE_WITHIN
    agents = list((await session.execute(
        select(Agent).where(active, Agent.status != "disabled")
        .options(load_only(Agent.id, Agent.name, Agent.status, Agent.version,
                           Agent.last_seen, Agent.missing_tools))
        .order_by(Agent.last_seen.desc()))).scalars())
    busy: dict[int, int] = {}
    for aid, n in (await session.execute(
            select(AgentTask.agent_id, func.count())
            .where(AgentTask.status.in_(("claimed", "running")))
            .group_by(AgentTask.agent_id))).all():
        if aid is not None:
            busy[aid] = int(n)

    # Everything else is counted, not listed.
    disabled, quiet, never = (int(n or 0) for n in (await session.execute(select(
        func.count().filter(Agent.status == "disabled"),
        func.count().filter(Agent.status != "disabled",
                            Agent.last_seen < now - ACTIVE_WITHIN),
        func.count().filter(Agent.status != "disabled",
                            Agent.last_seen.is_(None))))).one())
    states: dict[str, int] = {"disabled": disabled, "lost": quiet, "offline": never}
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
                     "running": busy.get(a.id, 0),
                     "missing_tools": (a.missing_tools or "") or None})
    states = {k: v for k, v in states.items() if v}

    # A Ghost switched off today did run its version today, so it is counted.
    # It is not a reason to act: only a split among Ghosts still on is.
    seen = list((await session.execute(select(Agent.version).where(active))).scalars())
    versions = servicehealth.fleet_versions(seen, server_version=VERSION)
    if versions["state"] == "attention" and servicehealth.fleet_versions(
            a.version for a in agents)["state"] != "attention":
        versions["state"] = "ok"
    if versions["state"] == "attention":
        versions["fix"] = ("Redeploy the Ghosts on the older version. Ones "
                           "Oddjob scales itself are replaced on their own.")

    queue: dict[str, int] = {"queued": 0, "claimed": 0, "running": 0}
    for status, n in (await session.execute(
            select(AgentTask.status, func.count())
            .where(AgentTask.status.in_(tuple(queue)))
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
        # A project with no Ghost switched on may be meant that way. Its work
        # is listed under `waiting_work`; it says nothing about the fleet.
        staffed = set((await session.execute(
            select(Agent.project_id).distinct()
            .where(Agent.project_id.in_(stalled_pids),
                   Agent.status != "disabled"))).scalars())
        codes = dict((await session.execute(
            select(Project.id, Project.code)
            .where(Project.id.in_(stalled_pids)))).all())
        modes = dict((await session.execute(
            select(Project.id, Project.ghost_mode)
            .where(Project.id.in_(stalled_pids)))).all())
        by_pid: dict[int, list[tuple[str, str | None]]] = {}
        oldest: dict[int, datetime] = {}
        need_ipv6: dict[int, int] = {}
        for pid, kind, region, created, v6 in (await session.execute(
                select(AgentTask.project_id, AgentTask.kind,
                       AgentTask.region, AgentTask.created_at, ipv6.waiting())
                .where(AgentTask.project_id.in_(stalled_pids),
                       AgentTask.status == "queued",
                       AgentTask.created_at < now - timedelta(hours=1)))).all():
            by_pid.setdefault(pid, []).append((kind, region))
            need_ipv6[pid] = need_ipv6.get(pid, 0) + bool(v6)
            if pid not in oldest or created < oldest[pid]:
                oldest[pid] = created
        for pid in stalled_pids:
            elig = await _eligible_agents(session, pid)
            reason, detail = _stall_reason(
                modes.get(pid), elig, by_pid.get(pid, []), need_ipv6.get(pid, 0))
            stalled_projects.append(
                {"project": codes.get(pid), "pooled": old_by_project[pid],
                 "has_ghosts": pid in staffed,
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
    # A full fleet is not a fault, and neither is a project without one.
    faults = [p for p in stalled_projects
              if p["reason"] != "slots" and p["has_ghosts"]]
    fix = None
    if not agents and not quiet:
        state = "unused"
    elif online == 0:
        # Nothing for a day is an engagement that ended; today is an outage.
        state = "failing" if agents else "attention"
        fix = ("Start the Ghosts again, or disable the ones that are finished "
               "with.")
    elif faults:
        state = "attention"
        fix = ("Bring a Ghost that can run the work online on "
               + ", ".join(str(p["project"]) for p in faults[:5])
               + ", or cancel it.")
    else:
        state = "ok"
    return {"state": state, "fix": fix, "ghosts": rows[:MAX_GHOST_ROWS],
            "active": len(agents), "active_within_hours": 24,
            "not_listed": {"disabled": disabled, "silent_over_a_day": quiet,
                           "never_connected": never},
            "by_state": states,
            "versions": versions,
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
            "note": ("no ghost is switched on" if state == "unused"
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
async def site_health(brief: bool = False,
                      _: User = Depends(require_site_admin),
                      session: AsyncSession = Depends(get_session)):
    """Every subsystem, in one request. `brief` leaves out the chart history
    and the per-Ghost rows, for a reader with a context to fill."""
    now = datetime.now(UTC)
    rows = {r.service: r for r in
            (await session.execute(select(ServiceHealth))).scalars()}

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
                  "last": servicehealth.safe_text(slack_worker.last)}
    except Exception:                            # noqa: BLE001
        socket = {"connected": False, "last": "not running"}

    # What each did lately. A total since the install says nothing about now.
    rates = await servicehealth.recent_rates(session, ("slack", "smtp"), now=now)
    for name, block in (("slack", slack), ("smtp", smtp)):
        block |= rates[name]
        if block["state"] == "failing":
            block["fix"] = (f"Open Site Config and test the "
                            f"{'Slack token' if name == 'slack' else 'mail server'}.")
        if not block["configured"]:
            block["state"], block["fix"] = "off", None
        elif (block["state"] == "ok" and block["errors_24h"] >= 3
              and block["errors_24h"] >= 0.1 * block["attempts_24h"]):
            block["state"] = "attention"
            block["note"] = (f"{block['errors_24h']} of {block['attempts_24h']} "
                             f"sends failed in the last day")
            block["fix"] = "The last error is shown under its row in Integrations."
    if not slack["enabled"]:
        slack["state"], slack["fix"] = "off", None
    elif (slack["state"] in ("ok", "unused") and not socket["connected"]
          and cfg.get("slack.answer_questions")
          and str(cfg.get("slack.inbound_mode") or "socket") == "socket"
          and str(cfg.get("slack.app_token") or "").strip()
          and now - STARTED_AT > timedelta(minutes=3)):
        slack |= {"state": "attention",
                  "note": "questions asked in Slack are not reaching Oddjob: "
                          + (socket["last"] or "not connected"),
                  "fix": "Check the app-level token in Site Config."}

    if not (maxmind["configured"] and maxmind["enabled"]):
        maxmind["state"] = "off"
    elif not maxmind["databases"]:
        maxmind["state"] = "failing" if maxmind["state"] == "failing" else "attention"
        maxmind["fix"] = "Press Update databases, and check the license key if it fails."
    else:
        oldest = min(datetime.fromisoformat(d["built"])
                     for d in maxmind["databases"].values())
        maxmind["age_seconds"] = _age(oldest)
        if now - oldest > geoip.STALE_AFTER:
            maxmind["state"] = "attention"
            maxmind["note"] = (f"the databases are {(now - oldest).days} days old, "
                               f"and answer confidently from old data")
            maxmind["fix"] = "Press Update databases. It should happen weekly on its own."
        elif maxmind["state"] == "failing":
            # Last week's file still answers.
            maxmind["state"] = "attention"
            maxmind["note"] = "the last download failed; the current databases still work"
            maxmind["fix"] = "Check the account id and license key in Site Config."

    from .. import workers as loops
    workers = loops.snapshot()
    for w in workers.values():
        if w["state"] in healthchecks.RANK:
            w["fix"] = ("Restart the Oddjob server; this does not restart by itself."
                        if w["state"] == "failing" else
                        "The server log has the error. It keeps retrying.")

    loop = cloud_loop_health.record.snapshot()
    loop["autoscale"]["last_error"] = servicehealth.safe_text(loop["autoscale"]["last_error"])
    cloud_loop = loop | await _cloud(session, workers["cloud"])

    audit_newest = (await session.execute(
        select(func.max(AuditEvent.at)))).scalar_one_or_none()

    from .. import aihealth
    from ..stallwatch import watchdog
    feeds_on = bool(cfg.get("vulnfeed.enabled", False))
    out = {
        "generated_at": now.isoformat(),
        "server": {
            "state": "ok",
            "event_loop": healthchecks.event_loop(watchdog.lag()),
            "disk": healthchecks.disk(),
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
        "cve_feed": await _feed(session, "nvd", "NVD", feeds_on),
        "exploit_feed": await _feed(session, "exploitdb", "Exploit-DB",
                                    feeds_on),
        "slack": slack,
        "slack_socket": socket,
        "workers": workers,
        # The single cloud-management loop (main.py _cloud_ip_rotation), which
        # does rotation, autoscaling and the EIP/ENI sweep in one task. A
        # stale `heartbeat` means the loop is wedged on a hung AWS call; an
        # `autoscale.last_error` means that section raised or was bounded by a
        # timeout. A live deployment once sat ~20h with this invisible.
        "cloud_loop": cloud_loop,
        # The exposure ranking's parsed-exchange cache (#563): held rows
        # against `ODDJOB_WEBOBS_CACHE_ROWS`, and how many projects are too
        # big for it and so are read in full on every exposure rebuild.
        "exposure_web_cache": webobscache.stats(),
        "smtp": smtp,
        "maxmind": maxmind,
        "ghosts": await _ghosts(session),
        # Queued work no Ghost will take, with the task to cancel or unpin.
        "waiting_work": await healthchecks.waiting(session, now),
        "stuck_work": await healthchecks.stuck(session, now),
        "task_failures": await healthchecks.failures(session, now),
        "imports": await healthchecks.imports(session, now),
        "ai": await aihealth.report(session, now),
        "ai_sessions": await healthchecks.sessions(session, now),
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
    out["verdict"] = healthchecks.verdict(_blocks(out))
    if brief:
        del out["series"]
        del out["ghosts"]["ghosts"]
    return out


async def _cloud(session: AsyncSession, loop: dict) -> dict:
    """Whether the cloud loop matters here, and whether it is keeping up."""
    accounts = int((await session.execute(
        select(func.count()).select_from(CloudAccount))).scalar_one())
    snap = cloud_loop_health.record
    if not accounts:
        return {"state": "off", "accounts": 0, "note": "no cloud account is configured"}
    out: dict = {"state": loop["state"], "accounts": accounts,
                 "note": loop.get("note"), "fix": loop.get("fix")}
    err, done = snap.autoscale_last_error_at, snap.autoscale_last_finished
    if loop["state"] == "ok" and err is not None and (done is None or err > done):
        out |= {"state": "attention", "note": "the last autoscaling pass failed: "
                + (servicehealth.safe_text(snap.autoscale_last_error) or "unknown error"),
                "fix": "Check the cloud account's credentials and limits."}
    return out


def _blocks(h: dict) -> list[tuple[str, str, dict]]:
    """Every block the verdict judges, in page order."""
    ai = h["ai"]
    out = [("Core", "Server process", h["server"]["event_loop"]),
           ("Core", "Disk", h["server"]["disk"]),
           ("Core", "Database", h["database"])]
    out += [("AI", f"{c['provider']} ({', '.join(c['used_by'][:3])})", c)
            for c in ai["connections"]]
    if ai["budget_exhausted"]:
        out.append(("AI", "Token budget", {
            "state": "attention",
            "note": "the task budget is spent on " + ", ".join(ai["budget_exhausted"][:10]),
            "fix": "Raise the task budget in Site Config, or leave it to stop "
                   "AI work on those projects."}))
    out += [("AI", "Approvals", h["ai_sessions"]),
            ("Ghosts", "Fleet", h["ghosts"]),
            ("Ghosts", "Versions", h["ghosts"]["versions"]),
            ("Ghosts", "Waiting work", h["waiting_work"]),
            ("Ghosts", "Running work", h["stuck_work"]),
            ("Ghosts", "Failures", h["task_failures"]),
            ("Ghosts", "Imports", h["imports"]),
            ("Cloud", "Cloud management", h["cloud_loop"]),
            ("Integrations", "Slack", h["slack"]),
            ("Integrations", "Email (SMTP)", h["smtp"]),
            ("Integrations", "MaxMind", h["maxmind"]),
            ("Integrations", "CVE feed", h["cve_feed"]),
            ("Integrations", "Exploit feed", h["exploit_feed"])]
    # The cloud loop is already above, and only matters with an account.
    out += [("AI" if w["group"] == "ai" else "Background", w["label"], w)
            for key, w in h["workers"].items() if key != "cloud"]
    return out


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
