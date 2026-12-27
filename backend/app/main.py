"""Oddjob API."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .agentseal import AgentSeal
from .db import DatabaseRefused, init_db
from .gatekeeper import NOT_FOUND_HTML, Gatekeeper, wants_html
from .intel import IntelError
from .resultcap import ResultCap
from .routers import accounts as accountroutes
from .routers import (
    actions,
    agent,
    agents,
    approvals,
    audit,
    auth,
    binaries,
    browser_sessions,
    bulk,
    bulkread,
    c2,
    campaign,
    categories,
    cloud,
    collateral,
    credentials,
    decepticon,
    domains,
    exploration,
    explore,
    exports,
    facts,
    findings,
    google,
    health,
    identity_diff,
    intel,
    llmconnections,
    logbook,
    magic,
    mcpservers,
    meta,
    missions,
    overview,
    planner,
    projects,
    questions,
    reports,
    reports_bulk,
    reports_draft,
    repositories,
    research,
    rest,
    scans,
    services,
    sessions,
    settings,
    skills,
    slack_http,
    software,
    sourcechecks,
    tags,
    targets,
    taskbulk,
    templates,
    timeline,
    toolcatalog,
    trash,
    validation,
    vulnfeeds,
    web,
)
from .routers import enumerate as enumerate_routes
from .routers import index as api_index
from .routers import jobs as jobs_router

# Timeouts for the three AWS-bound sections of the cloud-management loop
# (_cloud_ip_rotation). Each section is a sequence of boto3 calls run via
# asyncio.to_thread, and a boto3 call to an unreachable or misconfigured
# endpoint blocks its thread with no timeout of its own. Because rotation, the
# autoscale sweep and the EIP/ENI sweep share ONE asyncio task, a single hung
# call freezes all three at once. A live deployment ran ~20 hours in exactly
# that state -- autoscaling idle, a fleet stuck at 10 ghosts instead of
# draining to 2, AWS describe errors showing -- and nothing surfaced it,
# because the loop's try/excepts meant it was wedged, not crashed. Wrapping
# each section in asyncio.wait_for caps a hang at a few minutes so the loop
# moves on. These are deliberately generous: a RunInstances launch or a
# multi-region describe finishes well inside them, so NORMAL work never trips
# the timeout -- the goal is to bound a hang, not to interrupt real work.
AUTOSCALE_SWEEP_TIMEOUT = 180   # seconds; one autoscale_sweep pass
CLOUD_ROTATE_TIMEOUT = 180      # seconds; the per-account rotation block
CLOUD_SWEEP_TIMEOUT = 180       # seconds; one account's EIP/ENI sweep


@asynccontextmanager
async def lifespan(app: FastAPI):
    # The stall watchdog, first: it costs a float store four times a
    # second and a sleeping thread, it needs no OTel, and when anything
    # below or after holds the event loop for more than a couple of
    # seconds it logs WHERE (one line, the loop thread's stack). Always
    # on; ODDJOB_STALL_LOG_S=0 turns it off. See app/stallwatch.py.
    from . import workers
    from .stallwatch import watchdog as stall_watchdog
    stall_watchdog.start()
    # GC thresholds, if ODDJOB_GC_THRESHOLD asks (default: the
    # interpreter's own). Early, so startup itself runs under them.
    # See app/gctune.py.
    from . import gctune
    if (thr := gctune.apply_threshold()) is not None:
        print(f"gc thresholds set to {thr} (ODDJOB_GC_THRESHOLD)")
    try:
        await init_db()
    except DatabaseRefused as e:
        # Raised further, this is one sentence under forty lines of
        # traceback. Nothing is running yet, so there is nothing to unwind.
        # 3 is uvicorn's own code for a startup that failed.
        print(f"oddjob: {e}", file=sys.stderr, flush=True)
        os._exit(3)
    # The built-in report packs, cloned into rows so a report can pin a
    # revision of them. Idempotent: a restart appends nothing unless the
    # shipped content actually changed. This replaced the retired report
    # generator's `reap_stale` -- there is no background report work any
    # more, so there is nothing to reap.
    from .db import SessionLocal as _RS
    from .reports.seed import ensure_starters
    async with _RS() as _s_r:
        if (n := await ensure_starters(_s_r)):
            print(f"seeded {n} report pack revision(s)")
        # The report blob key is read by synchronous sealing code, so it
        # is cached once here rather than awaited on every upload.
        from .securestore import refresh as refresh_secure
        await refresh_secure(_s_r)
    # Same for an import: a `running` row nothing will ever finish is
    # worse than an honest failure, because the UI cannot tell them
    # apart and the operator waits forever.
    from .importers.jobs import reap_stale as reap_imports
    if (n := await reap_imports()):
        print(f"marked {n} interrupted import(s) as failed")
    # And the same for a shell session. `open` claims this process
    # holds a tunnel to a live socket, and at startup it holds none
    # -- so every open row is a claim nothing backs. Left alone they
    # read "open, but not connected right now; it should come back"
    # for ever, and it never does: the Ghost closes those sockets
    # when the tunnel drops.
    from .db import SessionLocal as _S
    from .shellwork import adopt_orphans
    async with _S() as s0:
        if (n := await adopt_orphans(s0)):
            print(f"marked {n} shell session(s) lost after a restart")
    # Security headers depend on site.base_url, which lives in the
    # database, so they cannot be computed until it is open.
    from .db import SessionLocal
    async with SessionLocal() as s:
        await _headers.refresh(s)

    # A killed process never runs the `finally` that removes a spooled
    # upload, and a held one outlives its request on purpose. Nothing is
    # held yet at startup, so anything on disk is an orphan.
    from .routers.scans import sweep_orphan_uploads
    if (n := sweep_orphan_uploads()):
        print(f"removed {n} orphaned upload file(s)")

    # One worker, started once. It is inert until an agent is configured.
    from .agent.remediate import worker
    worker.start()

    # CVSS 3.1 vectors for true positives that have none. Inert until a
    # model is configured. See app/agent/cvssworker.py.
    from .agent.cvssworker import worker as cvss_worker
    cvss_worker.start()

    # Standing orders: amass, DNS and nmap follow-up a project can leave
    # running. Inert until a project switches one on -- and each one
    # queues scans against a client, so every candidate is re-gated and
    # the whole thing is paced. See app/automation.py.
    from .automation import worker as standing_orders
    if os.environ.get("ODDJOB_STANDING_ORDERS", "1") != "0":
        standing_orders.start()

    # Reading the JavaScript a client's own pages serve. Unlike the
    # standing orders above this has NO switch and runs for every
    # project, because it is different in kind: the files are ones a
    # client already serves to every visitor, and reading what an
    # application ships is not an escalation of what we are already
    # doing to it. Paced -- a small fetch batch and a smaller scan
    # batch per cycle -- so a backlog drains over minutes rather than
    # in one burst. See app/assetwork.py.
    from .assetwork import worker as asset_worker
    asset_worker.start()

    # Drains scan imports that the result handler shed under load, one at
    # a time, so a fleet of ghosts reporting large crawls at once cannot
    # hold a parsed document per in-flight request in memory and OOM the
    # box. Inert until a result is actually deferred. See app/importwork.py.
    # `ODDJOB_IMPORT_WORKER=0` leaves it unstarted so a suite can drive its
    # `_cycle()` by hand against the same database without the server
    # draining a `pending` task first — importworktest does exactly that.
    if os.environ.get("ODDJOB_IMPORT_WORKER", "1") != "0":
        from .importwork import worker as import_worker
        import_worker.start()

    # Known Software, kept current: Oddjob's fingerprint rules over new
    # exchanges, then the same inventory import the button runs. Driven
    # by the change events every import already publishes, debounced per
    # project, so it never runs inside (or fails) the import that caused
    # it. `ODDJOB_SOFTWARE_REFRESH=0` switches it off. See softwarework.py.
    from .softwarework import worker as software_refresh
    software_refresh.start()
    from .agent.vendorworker import worker as vendors
    vendors.start()

    # Version-signature matches as findings, and their nuclei
    # confirmations (#543). Paced, change-driven, one project at a time.
    # `ODDJOB_VERSION_MATCH=0` leaves it unstarted. See app/versionmatch.py.
    from .versionmatch import worker as version_match
    version_match.start()

    # The inbound half of Slack. Socket Mode, so it needs no public
    # endpoint: inert until an app-level token exists and answering is
    # switched on.
    # Proofs for the findings a project asked to have proved. Inert
    # until `auto_poc` is set on a project AND an agent is configured
    # AND a Ghost is online -- it writes a template with the first
    # and queues a task for the last, so without either there is
    # nothing it can honestly do. See app/agent/pocworker.py.
    from .agent.pocworker import worker as poc_worker
    poc_worker.start()

    # Findings from tools and models are held until a proof has been run
    # (app/holding.py), and the `auto_triage` standing order. Both inert
    # without a model. `ODDJOB_VALIDATION_WORKER=0` / `ODDJOB_AI_TRIAGE=0`.
    from .agent.validator import worker as finding_validator
    finding_validator.start()
    from .agent.triage import worker as ai_triage
    ai_triage.start()

    # Automatic verification of secret findings (#541): every secret whose
    # kind has an allow-listed validator is checked once, serially and
    # paced, on a project Ghost; a live key is triaged true positive in
    # the validator's name unless a person already triaged it. Not gated
    # on `validate_secrets` (owner's decision; see app/secretautoverify.py).
    from .secretautoverify import worker as secret_autoverify
    secret_autoverify.start()

    # Unpacks pulled repositories and scans the copies. See app/repos/work.py.
    from .repos.work import worker as repo_worker
    repo_worker.start()
    # AI source checks, separately: a model is slow and a pull should not wait.
    from .repos.review import worker as review_worker
    review_worker.start()

    # Missions: the agent working a goal an operator gave it. Inert until
    # someone starts one. See app/agent/missions.py.
    if os.environ.get("ODDJOB_MISSION_WORKER", "1") != "0":
        from .agent.missions import worker as mission_worker
        mission_worker.start()

    from .slack_socket import worker as slack_worker
    slack_worker.start()

    # The outbound half that is not event-driven: targets arrive in
    # hundreds, so they are counted on a timer and summarised rather than
    # announced one by one. Started HERE, with the other background
    # loops, so there is one scheduler in the process and not two
    # competing for sessions. Inert until a project has Slack configured,
    # and silent on any five minutes in which nothing happened.
    from .slack import digest as slack_digest
    slack_digest.start()

    # The audit table grows with TRAFFIC, not with the engagement, so it
    # is the one table that needs sweeping rather than keeping. Once at
    # startup, then daily -- a long-lived process would otherwise never
    # sweep at all, and the window would quietly mean nothing.
    from . import audit as _audit
    from .db import SessionLocal as _Sess
    from .db import display_url as _display_url

    async def _audit_retention():
        while True:
            try:
                async with _Sess() as s:
                    days = await _audit.retain_days(s)
                    n = await _audit.prune(s, days)
                    if n:
                        print(f"audit: removed {n} expired entr"
                              f"{'y' if n == 1 else 'ies'}")
                        # Recorded, because a gap in an audit trail that
                        # nothing explains is indistinguishable from one
                        # somebody made. The entry naming the sweep is
                        # written after it, so it survives its own run.
                        await _audit.record(
                            s, "backend", "audit.prune",
                            detail=f"removed {n} entries older than "
                                   f"{days} days", commit=True)

                    # The same sweep, because it is the same kind of
                    # thing and a second daily task to schedule is a
                    # second one to forget. This one is much the
                    # larger: 13 GB of scanner stdout against 262 MB
                    # of audit rows.
                    from .tasking import (
                        output_retain_days,
                        prune_task_output,
                    )
                    out_days = await output_retain_days(s)
                    rows, freed = await prune_task_output(s, out_days)
                    if rows:
                        print(f"tasks: dropped raw bodies from {rows} "
                              f"finished task(s), {freed // 1048576} MB")
                        await _audit.record(
                            s, "backend", "task.output.prune",
                            detail=f"dropped the raw bodies of {rows} "
                                   f"task(s) finished more than "
                                   f"{out_days} days "
                                   f"ago, freeing {freed // 1048576} MB",
                            commit=True)

                    # The opt-in telemetry sweeps: events, ghost debug
                    # logs, per-task resource samples. Each is off until a
                    # window is set in settings (see app/retention.py), so
                    # this does nothing on a default install.
                    from . import retention
                    for key, n in (await retention.sweep(s)).items():
                        table = key.rsplit(".", 1)[0]
                        print(f"retention: pruned {n} row(s) from {table}")
                        await _audit.record(
                            s, "backend", "retention.prune",
                            detail=f"pruned {n} row(s) from {table} past "
                                   "its configured window", commit=True)
                workers.report("retention", "swept")
            except asyncio.CancelledError:
                raise
            except Exception as e:               # noqa: BLE001
                # Never fatal: losing the sweep costs disk, losing the
                # process costs the engagement.
                print(f"audit: retention sweep failed: {e}")
                workers.report("retention", error=type(e).__name__)
            await asyncio.sleep(24 * 60 * 60)

    audit_task = workers.spawn("retention", _audit_retention())

    # The per-request audit line, off the request's critical path. It
    # has to start before anything is served, and it is the LAST thing
    # stopped below, so a shutdown still records what it was doing
    # while it shut down. See app/audit.py for what is and is not
    # batched, and why.
    _audit.spool.start()

    # Exploit and CVE data, kept current so "is anything known about
    # this version" can be answered without asking anybody. Off unless
    # switched on: the first NVD sync is ~290,000 records, and plenty of
    # deployments have no outbound internet at all.
    async def _vulnfeeds():
        from . import vulnfeed
        from .routers.settings import load_all
        # A little after start, so a restart during an engagement does
        # not spend its first minute fetching.
        await asyncio.sleep(90)
        while True:
            # Daily, measured from the last SUCCESS, not from this
            # process starting. A restart used to mean a full resync of
            # every feed ninety seconds later, so a day of deploys was a
            # day of resyncs.
            try:
                async with _Sess() as s:
                    wait = await vulnfeed.seconds_until_due(s)
            except Exception:                        # noqa: BLE001
                wait = 0
            if wait > 0:
                await asyncio.sleep(wait)
                continue
            try:
                async with _Sess() as s:
                    cfg = await load_all(s)
                    if bool(cfg.get("vulnfeed.enabled", False)):
                        key = str(cfg.get("vulnfeed.nvd_api_key") or "").strip()
                        r1 = await vulnfeed.sync_exploitdb(s)
                        r2 = await vulnfeed.sync_nvd(s, key)
                        # After NVD, not before: both of these mark
                        # CVE rows, so they have nothing to mark until
                        # the corpus they annotate is there.
                        r3 = await vulnfeed.sync_kev(s)
                        r4 = await vulnfeed.sync_epss(s)
                        # Which CVEs nuclei can test, for the version-match
                        # confirmations (#543). Optional: its failure is
                        # reported and costs only that knowledge.
                        r5 = await vulnfeed.sync_nuclei_templates(s)
                        for r in (r1, r2, r3, r4, r5):
                            if not r.get("ok"):
                                print(f"vulnfeed: {r['source']} failed: "
                                      f"{r.get('error')}")
                        # A refreshed corpus can add or remove a match
                        # anywhere: rematch now, not at the next tick.
                        from . import versionmatch
                        versionmatch.worker.wake()
                workers.report("vulnfeeds", "checked")
            except asyncio.CancelledError:
                raise
            except Exception as e:                   # noqa: BLE001
                # Never fatal. Losing a feed costs freshness, which is
                # reported; losing the process costs the engagement.
                print(f"vulnfeed: sync loop failed: {e}")
                workers.report("vulnfeeds", error=type(e).__name__)
            # A failed or disabled run is retried in an hour rather than
            # a day; a successful one makes seconds_until_due wait out
            # the rest of its 24 hours.
            await asyncio.sleep(60 * 60)

    vulnfeed_task = workers.spawn("vulnfeeds", _vulnfeeds())

    # The location databases, once they are a week old. See app/geoip.py.
    geoip_task = None
    if os.environ.get("ODDJOB_GEOIP_REFRESH", "1") != "0":
        from .geoip import refresh_loop as geoip_refresh
        geoip_task = workers.spawn("geoip", geoip_refresh())

    # Tasks held by a Ghost that will never report. See app/fleetsweep.py.
    from .fleetsweep import worker as fleet_sweep
    fleet_sweep.start()
    from .trash import worker as trash_worker
    trash_worker.start()

    # Whether each model server answers, without spending tokens. See
    # app/aihealth.py.
    from .aihealth import worker as ai_check
    ai_check.start()

    # The NSE output already in the database. Every `-sV` the fleet
    # runs carries `--script default,safe,vuln,ssl-cert` and the
    # importer has always stored what came back; nothing read it, so
    # the backlog is not an edge case but most of the data. The
    # import path raises findings from here on -- this is the catch-up,
    # and it is idempotent, so running it every start is the design
    # rather than a cost.
    async def _nse_backlog():
        from . import nsefindings
        # After the readiness window, because this touches every
        # service row and a restart should answer requests first.
        await asyncio.sleep(30)
        try:
            async with _Sess() as s:
                seen, new = await nsefindings.sweep(s)
                await s.commit()
            # Said even when it is zero: "no finding" and "did not
            # look" are different answers and a silent sweep is
            # indistinguishable from one that never ran.
            print(f"nse: read {seen} service(s) of stored script output, "
                  f"{new} new finding(s)")
        except asyncio.CancelledError:
            raise
        except Exception as e:                       # noqa: BLE001
            print(f"nse: backlog sweep failed: {e}")

    nse_task = workers.spawn("nse_backlog", _nse_backlog())

    # Scheduled IP rotation for cloud-provisioned Ghosts. A target that
    # fingerprints an address should not get to watch the same one for
    # long, so each running cloud Ghost is handed a fresh public IP every
    # `account.rotate_minutes` (0 = off). Independent of the on-demand
    # cycle a block triggers -- both stamp `cloud_ip_cycled_at`, so a
    # block cycle also resets this clock and the two never double up.
    #
    # The same loop sweeps each account's Elastic IPs every
    # cloudaws.SWEEP_EVERY: addresses a terminate or cycle could not
    # release, and oddjob-tagged ones no Ghost holds (sweep_addresses) --
    # and oddjob-tagged network interfaces left `available`.
    async def _cloud_ip_rotation():
        from datetime import UTC, datetime, timedelta

        from sqlalchemy import select

        from . import autoscale, cloudaws
        from .cloud_loop_health import record as _clh
        from .db import SessionLocal as _Sess
        from .events import broker
        from .models import Agent, CloudAccount, Project

        # When each account's Elastic IPs were last swept. In memory: a
        # restart sweeps everything once, which is harmless.
        last_sweep: dict[int, datetime] = {}

        try:
            async with _Sess() as s0:
                await cloudaws.recover_interrupted_cycles(s0)
        except Exception as e:                       # noqa: BLE001
            print(f"cloud: could not recover interrupted cycles: {e}")

        await asyncio.sleep(120)      # after the readiness window
        while True:
            try:
                # --- Section 1: per-account IP rotation ---------------------
                # The whole rotation block (every cloudaws.cycle_ip is a boto3
                # call) is bounded, so one account hung on an unreachable
                # endpoint cannot freeze rotation AND everything after it. The
                # per-agent CloudError handling inside is unchanged.
                async def _rotation_block() -> tuple[datetime, list[int]]:
                    async with _Sess() as s:
                        # Every row, both scopes: the site account (no
                        # project) carries Ghosts of many projects, and a
                        # project account Ghosts of one. Each Ghost is found
                        # by the row it was LAUNCHED on, never the project's
                        # current effective account.
                        accts = (await s.execute(
                            select(CloudAccount))).scalars().all()
                        now = datetime.now(UTC)
                        pairs = []
                        for acct in accts:
                            if acct.rotate_minutes <= 0:
                                continue
                            interval = timedelta(minutes=acct.rotate_minutes)
                            live = (await s.execute(select(Agent).where(
                                Agent.cloud_account_id == acct.id,
                                Agent.cloud_state == "running",
                                Agent.retired_at.is_(None),
                            ))).scalars().all()
                            # Due an interval after the last cycle -- or, while
                            # cycles are failing, interval x 2^failures after
                            # the last failure (capped): see cloudaws.cycle_due.
                            due = [a for a in live
                                   if cloudaws.cycle_due(a, interval, now)]
                            # Drop any Ghost holding an open C2 listener
                            # before we try to cycle it. `cycle_ip` is the
                            # hard guard and would refuse it anyway, but a
                            # listener can stay open for hours and the
                            # scheduled sweep runs every tick -- pre-skipping
                            # here, in one batched query, keeps it from
                            # logging the same refusal over and over.
                            if due:
                                held = await cloudaws.agents_with_open_listener(
                                    s, [a.id for a in due])
                                due = [a for a in due if a.id not in held]
                            pairs += [(acct, a) for a in due]
                        pairs = cloudaws.oldest_due_first(pairs)
                        # The other clouds take far longer per cycle than EC2,
                        # so each runs on its own, outside this block's budget.
                        for acct, a in pairs:
                            if acct.provider != "aws":
                                cloudaws.start_cycle(a.id, acct.id)
                        for acct, a in pairs:
                            if acct.provider != "aws":
                                continue
                            try:
                                ip = await cloudaws.cycle_ip(s, a, acct)
                                pr = await s.get(Project, a.project_id)
                                await broker.publish(
                                    "agents", action="update",
                                    project=pr.code if pr else None)
                                print(f"cloud: rotated {a.name} -> {ip}")
                            except cloudaws.CloudError as e:
                                print(f"cloud: rotate {a.name} failed: {e}")
                        # Elastic IP sweep: recorded leaks and orphaned
                        # oddjob-tagged addresses. Only for accounts that can
                        # be reached at all; one failing account does not stop
                        # the next.
                        sweep_ids = [
                            a.id for a in accts
                            if cloudaws.has_credentials(a)
                            and now - last_sweep.get(a.id, datetime.min.replace(
                                tzinfo=UTC)) >= cloudaws.SWEEP_EVERY]
                        return now, sweep_ids

                try:
                    now, sweep_ids = await asyncio.wait_for(
                        _rotation_block(), CLOUD_ROTATE_TIMEOUT)
                except TimeoutError:
                    # Bounded, not fatal: a hung AWS call in rotation is
                    # cancelled and the loop carries on. Skip the EIP sweep
                    # this pass (we have no fresh account list) and try again
                    # next minute.
                    now, sweep_ids = datetime.now(UTC), []
                    print(f"cloud: rotation block exceeded {CLOUD_ROTATE_TIMEOUT}s "
                          "and was cancelled -- bounded so a hung AWS call "
                          "cannot freeze the loop; skipping EIP sweep this pass")

                # --- Section 2: autoscaling ---------------------------------
                # Grow and shrink each account's fleet to the work. Its own
                # session so a failure here cannot roll back the rotation
                # above; off by default, so this is a no-op until an operator
                # turns it on for an account. Bounded, and its start/finish/
                # result/error are recorded so a stall is visible in
                # site_health rather than a fleet silently never draining.
                _clh.autoscale_started()
                try:
                    from . import autoscale
                    async with _Sess() as s3:
                        res = await asyncio.wait_for(
                            autoscale.autoscale_sweep(s3),
                            AUTOSCALE_SWEEP_TIMEOUT)
                    _clh.autoscale_finished(res)
                    if res["up"] or res["drained"] or res["terminated"]:
                        print(f"autoscale: +{res['up']} launched, "
                              f"{res['drained']} draining, "
                              f"{res['terminated']} terminated")
                except TimeoutError:
                    msg = (f"autoscale sweep exceeded {AUTOSCALE_SWEEP_TIMEOUT}s "
                           "and was cancelled (bounded; a hung AWS call cannot "
                           "freeze the loop)")
                    print(f"autoscale: {msg}")
                    _clh.autoscale_errored(msg)
                except asyncio.CancelledError:
                    raise
                except Exception as e:                   # noqa: BLE001
                    print(f"autoscale: sweep failed: {e}")
                    _clh.autoscale_errored(f"{type(e).__name__}: {e}")

                # --- Section 3: per-account EIP/ENI sweep -------------------
                for acct_id in sweep_ids:
                    last_sweep[acct_id] = now
                    try:
                        # Its own session, so one account's failure (and
                        # rollback) cannot leave the next one's rows stale. The
                        # sweep_addresses call is bounded for the same reason
                        # the others are.
                        async with _Sess() as s2:
                            acct = await s2.get(CloudAccount, acct_id)
                            if acct is None:
                                continue
                            res = await asyncio.wait_for(
                                cloudaws.sweep_addresses(s2, acct),
                                CLOUD_SWEEP_TIMEOUT)
                        if res["released"] or res["still_leaked"]:
                            print(f"cloud: EIP sweep account {acct_id}: "
                                  f"released {res['released']}, still "
                                  f"leaked {res['still_leaked']}")
                        if res.get("enis_deleted") or res.get("eni_errors"):
                            print(f"cloud: ENI sweep account {acct_id}: "
                                  f"deleted {res.get('enis_deleted')}, "
                                  f"errors {res.get('eni_errors')}")
                    except TimeoutError:
                        print(f"cloud: EIP sweep account {acct_id} exceeded "
                              f"{CLOUD_SWEEP_TIMEOUT}s and was cancelled "
                              "(bounded; a hung AWS call cannot freeze the loop)")
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:               # noqa: BLE001
                        print(f"cloud: EIP sweep account {acct_id} "
                              f"failed: {e}")
            except asyncio.CancelledError:
                raise
            except Exception as e:                       # noqa: BLE001
                print(f"cloud: rotation sweep failed: {e}")
            # One iteration completed (even if a section above was bounded or
            # errored): stamp the heartbeat so a frozen loop shows a stale one
            # in site_health. A true hang never reaches this line.
            _clh.mark_heartbeat()
            workers.report("cloud", "pass finished")
            # Re-check each minute, OR at once when an operator just turned
            # autoscaling on (autoscale.wake). The per-Ghost rotation
            # interval is enforced by the cutoff above, not by this
            # cadence, so a poked early sweep rotates nothing before its
            # time -- it just lets a freshly enabled fleet start moving
            # without a minute's wait. A wake that arrived mid-sweep is
            # still set here, so the next sweep runs at once.
            try:
                await asyncio.wait_for(autoscale.wake_event.wait(), timeout=60)
            except TimeoutError:
                pass
            finally:
                autoscale.wake_event.clear()

    cloud_rotate_task = workers.spawn("cloud", _cloud_ip_rotation())

    # Reap jailed terminals left idle past their window, so a caged shell
    # to a client's host is never left open and unattended.
    from .shellwork import reap_idle_loop
    shell_reaper_task = workers.spawn("shell_reaper", reap_idle_loop())
    from . import toolstats
    async with _Sess() as s:
        await toolstats.refresh(s)
    tool_stats_task = workers.spawn("tool_stats", toolstats.loop())

    # A restart is the explanation for a lot of things an operator will
    # otherwise spend an hour on — a gap in the log, an agent that went
    # quiet, a setting that reverted. One line costs nothing.
    try:
        async with _Sess() as s:
            await _audit.record(s, "backend", "server.start",
                                detail=f"db {_display_url()}",
                                commit=True)
    except Exception as e:                       # noqa: BLE001
        print(f"audit: could not record startup: {e}")
    # The masked DSN: names the database without ever showing the password.
    from .db import display_url
    print(f"Oddjob API ready — db: {display_url()}")
    # The SOCKS listener, if somebody switched it on. Started here
    # rather than as its own process so it shares the hub: a tunnel
    # is a live socket in THIS process, and a listener somewhere else
    # would have no way to reach one.
    #
    # Failure to bind is logged and not fatal. A port already in use
    # should not stop Oddjob serving the UI that would let somebody
    # fix it.
    proxy_srv = None
    proxy_tls_srv = None
    try:
        from . import proxyserver
        from .routers.settings import load_all
        async with SessionLocal() as s:
            cfg = await load_all(s)
        if cfg.get("proxy.enabled"):
            # TLS is optional and additive: with a certificate the
            # same port also answers CONNECT, so a browser can be
            # pointed at the host directly. Without one it is SOCKS
            # alone, which needs a tunnel. A cert that fails to load
            # must NOT take the SOCKS listener down with it -- the
            # tunnel path is what people are already using.
            tls = None
            cert = str(cfg.get("proxy.tls_cert") or "").strip()
            key = str(cfg.get("proxy.tls_key") or "").strip()
            if cert and key:
                from . import proxyhttps
                try:
                    tls = proxyhttps.context(cert, key)
                except Exception as e:               # noqa: BLE001
                    print(f"proxy TLS off, certificate did not load: {e}")
            bind = str(cfg.get("proxy.bind") or "0.0.0.0")
            proxy_srv = await proxyserver.serve(
                bind, int(cfg.get("proxy.port") or 8443), tls)
            if tls is not None:
                # Its own port. A demux has to read a byte to
                # classify the connection and TLS cannot survive
                # that -- see proxyserver.demux.
                proxy_tls_srv = await proxyserver.serve_tls(
                    bind, int(cfg.get("proxy.tls_port") or 8444), tls)
    except Exception as e:                                   # noqa: BLE001
        print(f"socks proxy did not start: {e}")

    # The mounted MCP server (see /mcp, below) carries its own Starlette
    # lifespan, and that lifespan is what starts the session manager its
    # request handler needs — a mounted sub-app does not get lifespan events
    # from the parent, so without this every /mcp request fails with "task
    # group is not initialized". Entered here, around the yield, so it is live
    # for exactly as long as the app is.
    # The event-loop lag probe. Started here because it needs the running
    # loop, and inert unless metrics are enabled (it no-ops otherwise). Its
    # whole job is to notice when something else stops the loop serving
    # requests -- the failure this architecture is most prone to.
    start_runtime_monitors()
    async with _mcp_http.lifespan(_mcp_http.lifespan_arg):
        # Startup is over: every import, route and model is built and the
        # workers are running. If ODDJOB_GC_FREEZE asks, collect once and
        # move what is alive now out of the collector's reach, so a full
        # collection stops walking it (#559). Default off. See gctune.py.
        warm_freeze = None
        if (n := gctune.freeze_after_startup()) is not None:
            print(f"gc.freeze(): {n} startup objects moved to the permanent "
                  f"generation (ODDJOB_GC_FREEZE)")
            # And once more after warm-up, if asked: the caches the first
            # worker cycles build are most of a warm heap.
            if (delay := gctune.warm_freeze_delay()) is not None:
                warm_freeze = asyncio.create_task(gctune.freeze_after(delay))
        yield
        if warm_freeze is not None:
            warm_freeze.cancel()
    await stop_runtime_monitors()
    for srv in (proxy_srv, proxy_tls_srv):
        if srv is not None:
            srv.close()
            with contextlib.suppress(Exception):
                await srv.wait_closed()
    audit_task.cancel()
    vulnfeed_task.cancel()
    if geoip_task is not None:
        geoip_task.cancel()
    await fleet_sweep.stop()
    await trash_worker.stop()
    await ai_check.stop()
    nse_task.cancel()
    cloud_rotate_task.cancel()
    shell_reaper_task.cancel()
    await toolstats.stop(tool_stats_task)
    await software_refresh.stop()
    await vendors.stop()
    await version_match.stop()
    await worker.stop()
    await cvss_worker.stop()
    # The asset sweep's detect-secrets process (#518). It would exit on
    # its own at EOF when this process dies; closing it here is tidier.
    from .dsworker import worker as _ds_worker
    await _ds_worker.close()
    await slack_worker.stop()
    await secret_autoverify.stop()
    await repo_worker.stop()
    await review_worker.stop()
    await slack_digest.stop()
    await finding_validator.stop()
    await ai_triage.stop()
    # Last: everything above can still be audited on its way out, and a
    # queue thrown away at shutdown is a gap in the trail that nothing
    # explains.
    await _audit.spool.stop()
    await stall_watchdog.stop()


app = FastAPI(
    title="Oddjob API",
    version="0.1.0",
    description=(
        "Engagement data store: targets, ports/services, vulns, PoCs.\n\n"
        "Every list endpoint takes `q` (full search), `sort`, `order`, `limit`, "
        "`offset` and returns `{items, total, limit, offset}`.\n\n"
        "`POST /api/bulk` upserts any mix of entities in one transaction. "
        "`GET /api/events` is an SSE stream that fires whenever data changes."
    ),
    lifespan=lifespan,
)

from . import headers as _headers  # noqa: E402
from .audit import AuditTrail  # noqa: E402
from .desktopview import DesktopView  # noqa: E402
from .livedrive import LiveDrive  # noqa: E402
from .metrics import (  # noqa: E402
    setup_metrics,
    start_runtime_monitors,
    stop_runtime_monitors,
)
from .stallwatch import RouteTag  # noqa: E402
from .tracing import redact_intel_urls, setup_tracing  # noqa: E402

# ORDER. `add_middleware` prepends, so the LAST one added is the
# outermost and therefore the last to touch a response on the way out.
# Desired, outside in:
#
#   SecurityHeaders   stamps everything, including responses the layers
#                     below short-circuit — a gate refusal needs the same
#                     headers as a 200, and an earlier arrangement had it
#                     innermost, so the 401 went out bare.
#   CORS              a refusal still needs CORS headers, or the browser
#                     reports an opaque network error instead of the 401
#                     the SPA is waiting for.
#   Gatekeeper        authentication.
#   AgentSeal         decrypts an agent's request body and encrypts the
#                     reply. Innermost on purpose: the route should see
#                     plaintext and know nothing about sealing, because
#                     a route that has to remember is a route that one
#                     day forgets and sends a scan result in the clear.
#
# So they are added in the reverse of that.
# Innermost of all: parks the request's ASGI scope in a contextvar so the
# stall watchdog can name the ROUTE TEMPLATE a blocked request was serving
# (#559). Innermost because the router writes the matched route into the
# very scope dict it is handed, and an outer middleware may copy the scope
# (ApiSlash does). One contextvar set per request. See app/stallwatch.py.
app.add_middleware(RouteTag)
app.add_middleware(Gatekeeper)
app.add_middleware(AgentSeal)
# Outside AgentSeal, so an oversized ghost result is cut off before
# anything buffers, unseals or parses it (#470). See app/resultcap.py.
app.add_middleware(ResultCap)
app.add_middleware(exports.BodyCap)

# The Vite dev server runs on another origin; in production the built SPA is
# served from this same app and CORS is irrelevant.
# Same-origin in production — the SPA is served from this app, so CORS is
# not involved at all. The list exists for the Vite dev server on another
# port, plus whatever `site.extra_origins` names. allow_credentials means
# every entry here can make authenticated requests, so it stays short.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o for o in os.environ.get(
        "ODDJOB_CORS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ApiSlash:
    """Route `/api/foo/` as `/api/foo`. A rewrite, NOT a redirect.

    `/api/ghosts/?project=X` used to answer "no such endpoint" while
    `/api/ghosts` worked, because the SPA catch-all matched first and
    swallowed the redirect FastAPI would otherwise have issued.

    Redirecting was the obvious fix and it was wrong. What produced the
    slashed URL in the first place was a reverse proxy emitting a 301 —
    and a 301 is PERMANENT, so browsers cache it and keep replaying it
    long after the proxy is corrected. Answering it with a redirect
    back to the unslashed form gives the browser two redirects pointing
    at each other: ERR_TOO_MANY_REDIRECTS, which surfaces to a fetch()
    as the uniquely unhelpful "Failed to fetch".

    Rewriting the path leaves nothing to loop against. The slashed URL
    is simply served, whatever any client has cached.

    Outermost, so Gatekeeper sees the normalised path as well — its
    allowlist matches exact strings, and a slashed public path would
    otherwise be refused before routing.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path", "")
            if path.startswith("/api/") and path.endswith("/") and len(path) > 5:
                trimmed = path.rstrip("/")
                scope = dict(scope)
                scope["path"] = trimmed
                if scope.get("raw_path"):
                    # Kept in step, or anything reading raw_path (and
                    # Starlette does, for routing) sees the old one.
                    q = scope["raw_path"].split(b"?", 1)
                    scope["raw_path"] = trimmed.encode() + (
                        b"?" + q[1] if len(q) > 1 else b"")
        await self.app(scope, receive, send)


# Added last, so it is outermost and nothing escapes without it.
app.add_middleware(_headers.SecurityHeaders)
app.add_middleware(ApiSlash)

# Outside Gatekeeper on purpose, so a REFUSED request is recorded as
# well: a run of 401s from an address nobody recognises is the entry
# most worth having, and a middleware inside the gate never sees one.
# It is inside SecurityHeaders only because it must not be the thing
# that stops a response being stamped.
app.add_middleware(AuditTrail)

# A WebSocket rather than HTTP, so the middleware chain above does not
# reach it: the operator route authenticates in the endpoint instead.
# Added BEFORE SecurityHeaders so that one stays outermost and every
# HTTP response keeps its headers. See app/livedrive.py for why a live
# browser cannot travel as an ordinary request.
#
# TWO sockets, because they carry different kinds of thing: the control
# socket (`LiveDrive`) takes the operator's JSON commands, the desktop
# viewer (`DesktopView`) takes raw RFB bytes for noVNC. Both authenticate
# the cookie AND the job's one-time owner token in their first frame, and
# neither names a Ghost or an endpoint. Added in this order so LiveDrive
# is the inner one and answers first for its own path.
app.add_middleware(DesktopView)
app.add_middleware(LiveDrive)
# Metrics BEFORE tracing: FastAPIInstrumentor (attached by setup_tracing)
# reads the global meter provider when it runs, so the http.server.* metrics
# only flow if the provider is already set -- and setup_tracing attaches that
# instrumentor for metrics' sake even when OTEL_TRACES_EXPORTER=none, which
# is why it is told whether metrics are on. Both no-op unless
# OTEL_EXPORTER_OTLP_ENDPOINT is set -- see metrics.py / tracing.py.
_metrics_on = setup_metrics(app)
# Last, so it is OUTERMOST: a span should cover the whole request, including
# the ones SecurityHeaders and Gatekeeper short-circuit. A trace that stops
# at the gate cannot tell you why the gate refused. No-op unless
# OTEL_EXPORTER_OTLP_ENDPOINT is set -- see tracing.py.
redact_intel_urls()
setup_tracing(app, metrics_enabled=_metrics_on)

for r in (auth.router, google.router, magic.router, projects.router, targets.router,
          services.router, findings.router, credentials.router, software.router,
          repositories.router, binaries.router, binaries.worker,
          sourcechecks.router,
          explore.router, exploration.router, planner.router, actions.router,
          settings.router, trash.router, skills.router, facts.router, overview.router,
              toolcatalog.router, mcpservers.router,
          campaign.router, bulk.router, bulkread.router,
          scans.router, web.router, identity_diff.router, domains.router, agent.router,
          rest.router, api_index.router,
          # Before `agents`, whose `/tasks/{task_id}` would take "failures".
          taskbulk.router, agents.router, enumerate_routes.router,
          approvals.router, questions.router, missions.router, sessions.router,
          jobs_router.router, llmconnections.router,
          browser_sessions.router,
          c2.router,
          cloud.router, cloud.site_router,
          collateral.router,
          reports_bulk.router, reports_draft.router, reports.router,
          audit.router,
          vulnfeeds.router,
          exports.router,
          health.router, intel.router,
          logbook.router,
          validation.router,
          decepticon.router,
          tags.router,
          categories.router,
          templates.router,
          timeline.router,
          research.router,
          meta.router,
          accountroutes.router, accountroutes.task_router,
          slack_http.router):
    app.include_router(r)


@app.exception_handler(IntelError)
async def intel_error(_request: Request, exc: IntelError):
    return JSONResponse(status_code=exc.status, content={"detail": exc.detail})

# The MCP server, served from this app so a client needs no local checkout:
# `claude mcp add --transport http oddjob https://HOST/mcp --header
# "Authorization: Bearer msk_..."`. It is the same thin REST client the stdio
# oddjob_mcp.py is, served here with per-request bearer auth — see
# oddjob_mcp.http_app for how the key and the loopback target are carried in,
# and how it stays inside the caller's ACL. Its session manager is started by
# the lifespan above. `import oddjob_mcp` resolves because backend/ (its
# directory) is on the path in every way this runs: cwd for a dev server,
# PYTHONPATH=/app/backend in the image.
#
# Two explicit routes, NOT app.mount("/mcp", ...). A Starlette Mount matches
# only /mcp/ and /mcp/<sub> — a bare /mcp (which is how a client names the
# server, with no trailing slash) does not match it, falls through to the SPA
# catch-all below, which serves GET only, and comes back 405. Two Routes at the
# exact paths answer both forms with no redirect to depend on, and the handler
# ignores the path anyway. Added here, BEFORE the SPA catch-all, so they win.
from starlette.routing import Route as _Route  # noqa: E402

import oddjob_mcp  # noqa: E402


def _plain_root_logging() -> None:
    """Swap the Rich console handler the MCP server installs for a plain one.

    `MCPServer(...)` in oddjob_mcp calls `logging.basicConfig` with a
    `RichHandler(rich_tracebacks=True)` on the ROOT logger, so every
    record any module propagates to the root -- every background
    worker's `log.exception` included -- was rendered by Rich, on the
    event loop. Rich lays a message out cell by cell (control-code
    stripping, wrapping at the console width, which is 80 with no TTY)
    and renders a traceback with source and highlighting. One large
    record from a worker loop held the loop for 6.4 s in
    `rich/text.py strip_control_codes` (#534), and the wrapping is what
    #518 had already worked around for the stall watchdog alone.

    A plain StreamHandler formats in linear time and writes one record
    as one record. Only handlers from the `rich` package are replaced,
    and only on the root, so an operator's own logging config is left
    alone; the stdio `oddjob_mcp.py` process (not this app) keeps its
    Rich output, where a human is reading a terminal.
    """
    root = logging.getLogger()
    rich = [h for h in root.handlers
            if type(h).__module__.split(".")[0] == "rich"]
    if not rich:
        return
    for h in rich:
        root.removeHandler(h)
    if not root.handlers:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(h)


_plain_root_logging()

_mcp_http = oddjob_mcp.http_app()
_mcp_methods = ["GET", "POST", "DELETE"]
app.router.routes.append(_Route("/mcp", _mcp_http, methods=_mcp_methods))
app.router.routes.append(_Route("/mcp/", _mcp_http, methods=_mcp_methods))

# Serve the built SPA when it exists, so one process runs the whole app.
_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _DIST.is_dir():
    app.mount("/assets", StaticFiles(directory=_DIST / "assets"), name="assets")

    #: `_DIST` with every symlink resolved, so containment can be tested
    #: against a canonical path rather than the string that was typed.
    _DIST_REAL = _DIST.resolve()

    def dist_file(full_path: str) -> Path | None:
        """A real file inside the built SPA, or None.

        `_DIST / full_path` is NOT safe by itself, which is how this was
        written first. Two ways out of the directory:

          "/etc/passwd"        an absolute right-hand side replaces the
                               base entirely — pathlib documents this
          "../../backend/..."  climbs out a segment at a time

        Browsers collapse `..` before sending, so this never shows up in
        normal use; `curl --path-as-is` and anything speaking raw HTTP do
        not. Verified reachable as a signed-in user: it returned
        app/main.py and the whole 91 MB SQLite database, which holds the
        password hashes, stored credentials and API keys. Resolve first,
        then require the result to still be under the dist directory.
        """
        if not full_path:
            return None
        candidate = (_DIST / full_path).resolve()
        if candidate != _DIST_REAL and _DIST_REAL not in candidate.parents:
            return None
        return candidate if candidate.is_file() else None

    #: Paths the single-page app owns. A browser asking for one gets the
    #: app; anything else gets redirected to the JSON underneath it, so the
    #: same URL works whether you paste it into a tab or into curl.
    #:
    #: This MUST match GLOBAL ∪ SCOPED in frontend/src/lib/route.ts. It is
    #: a second copy of a list that lives there, and it drifted: `ghost`
    #: and `settings` were added to the app and not here, so every deep
    #: link and every refresh on those pages answered 404 while the page
    #: worked perfectly if you navigated to it. `webtest.py` reads the
    #: TypeScript and fails when the two disagree, because the next view
    #: added will be added in one place again.
    # The third copy of the view list. The other two -- route.ts and
    # App's view map -- are coupled by the `View` type and cannot
    # drift from each other; this one is Python and cannot join them,
    # so webtest asserts it against route.ts instead. `ghost-debug`
    # is here because that test is what caught it missing.
    #: What a project code can look like in the `/ACME/vulns` alias.
    #: Kept as loose as route.ts's CODE_OK; the app decides whether the
    #: project exists. Letters, digits, `_` and `-` only, so the redirect
    #: target can never become `//host` or carry a scheme.
    _CODE_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
    SPA_ROUTES = ("projects", "targets", "services", "web", "vulns",
                  "coverage", "lineage", "credentials", "reports", "import",
                  "config", "users", "profile", "ghosts", "ghost-debug",
                  "settings", "health", "agent", "c2", "timeline", "trash", "software", "intel",
                  "repositories",
                  "skills", "overview", "tools", "aitasks", "sessions", "approvals",
                  "approval-rules")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa(request: Request, full_path: str):
        # An unknown /api/... path must answer as JSON, not fall through to
        # index.html — a client getting HTML back from a typo'd endpoint is a
        # genuinely confusing way to debug.
        if full_path.startswith("api/"):
            # Slashed paths never arrive here: ApiSlash (below) has
            # already rewritten them. Anything left really is unknown.
            raise HTTPException(404, f"no such endpoint: /{full_path}")
        if (asset := dist_file(full_path)) is not None:
            return FileResponse(asset)
        head = full_path.strip("/").split("/", 1)[0]
        if head in SPA_ROUTES:
            # One URL, two readers. A browser gets the app, which routes
            # on the same path; a program gets the resource it named.
            if wants_html(request):
                return FileResponse(_DIST / "index.html")
            target = "/api/" + full_path.strip("/")
            if request.url.query:
                target += f"?{request.url.query}"
            return RedirectResponse(target, status_code=307)

        # `/ACME/vulns/1234`: a project code where `projects/ACME` goes.
        # Not a form the app writes, but one people and agents type into
        # chat, and it was answering 404. A browser is sent to the scoped
        # path it plainly meant (the app reads `vulns/<id>` there as the
        # finding and rewrites the bar to `?finding=`). Browsers only: a
        # program asking for this gets the honest 404 below, not a guess.
        # frontend/src/lib/route.ts reads the same alias for the sign-in
        # `next=` detour, which never reaches this handler.
        bits = full_path.strip("/").split("/")
        if (len(bits) >= 2 and bits[1] in SPA_ROUTES and bits[1] != "projects"
                and _CODE_ALIAS.fullmatch(bits[0]) and wants_html(request)):
            target = "/projects/" + "/".join(quote(b, safe="") for b in bits)
            if request.url.query:
                target += f"?{request.url.query}"
            return RedirectResponse(target, status_code=302)

        # Reaching here means the gate let it through, so the caller is
        # authenticated and an honest 404 costs nothing — there is no
        # longer anything to withhold by pretending every path is
        # forbidden. An unauthenticated caller never gets this far; the
        # gate redirects them to sign in.
        if full_path:
            if wants_html(request):
                return HTMLResponse(NOT_FOUND_HTML, status_code=404)
            raise HTTPException(404, f"no such path: /{full_path}")

        # The root. A browser gets the app, which routes "/" to the
        # project list; a program gets the API index, for the same reason
        # the nested paths redirect — one URL, two readers.
        if not wants_html(request):
            return RedirectResponse("/api", status_code=307)
        return FileResponse(_DIST / "index.html")
