#!/usr/bin/env python3
"""Run every suite, each against its own server and its own fresh database.

The suites assert on first-run behaviour (no users yet, settings at their
defaults), so they cannot share state and cannot be re-run against a dirty
database. Giving each one a private port and a private database is what
makes them repeatable; anything else passes once and then lies.

**Where the Postgres comes from.** `ODDJOB_TEST_PG`, if set, is an admin
URL for a server to create the suites' databases on (CI sets it to its
service container). Otherwise this starts a throwaway `postgres` container
itself and removes it at the end. The migrations run once, into a template
database; each suite then gets `CREATE DATABASE oddjob_test_<suite>_<pid>
TEMPLATE ...`, a server if it uses one, its run, and `DROP DATABASE`.

**Suites run side by side** (`-j N`), because each has its own database,
port and directories. The ones in SERIAL measure time or loop stalls, so
they run afterwards, one at a time, with nothing else on the machine.

**It can never reach production.** ODDJOB_DATABASE_URL is deleted from
this process's environment before anything else happens, so nothing
started from here can inherit it. The only value it is ever given again
is a URL returned by `_pg.create_database`, which runs a plain CREATE
DATABASE -- it fails if the name exists, so the database a suite is
handed was always created empty by this run, moments earlier.
"""
from __future__ import annotations

import atexit
import concurrent.futures
import contextlib
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent

# First, before anything can read it or a child can inherit it. A shell
# that has sourced pg.env to run the app has the PRODUCTION DSN exported,
# and it happened: eleven suites ran against production and only stopped
# because /api/auth/setup refuses once a user exists. See the docstring.
os.environ.pop("ODDJOB_DATABASE_URL", None)

sys.path.insert(0, str(HERE / "tests"))
import _pg  # noqa: E402

#: How long one suite may take before it is called hung. Generous, so
#: a slow runner is not mistaken for a deadlock.
SUITE_TIMEOUT = int(os.environ.get("ODDJOB_SUITE_TIMEOUT", "420"))

#: This run's own directory, gone when it ends. The names inside carry a port,
#: and in a shared /tmp a later run given the same port found the files an
#: earlier one left there.
TMP = pathlib.Path(tempfile.mkdtemp(prefix="oddjob-suites-"))
atexit.register(shutil.rmtree, TMP, ignore_errors=True)

#: The throwaway server's image when ODDJOB_TEST_PG is not set. The
#: major production runs; see the `db` service in docker-compose.yml.
PG_IMAGE = os.environ.get("ODDJOB_TEST_PG_IMAGE", "postgres:18-alpine")

# The suites take their base URL from ODDJOB_TEST_BASE, so the port is
# chosen here. A hard-coded port silently hands the suite to whatever else is
# already listening — a dev server, say — and the run then reports failures
# that belong to a different database entirely.
SUITES = [
    "tests/taskmasktest.py",
    # The Ghost's own checks: what they are run against, the token
    # hand-over, their importer and their standing orders.
    "tests/webscanstest.py",
    # Browser scripts: who may run one, where, and what is kept.
    "tests/browsetest.py",
    "tests/apitest.py",
    # A real server and MCP: the desktop recorder over HTTP and the three
    # recording tools, including finish+save as the dialog sends them.
    "tests/desktoprecorderhttp.py",
    "tests/authtest.py",
    "tests/featuretest.py",
    "tests/settingstest.py",
    "tests/retentiontest.py",
    "tests/magictest.py",
    # No server and no database: it calls `app.hosts` directly, because
    # the harness sets ODDJOB_ALLOW_LOOPBACK_TARGETS and this is what
    # the predicate does without it.
    "tests/hosttest.py",
    # Also no server: the credential-to-arguments folding, asserted
    # against the function itself.
    "tests/credauthtest.py",
    # Also no server: what a recorded browser flow is and what it may do
    # (`app.credsession`), and that a sealed value opens only where it
    # was sealed (`app.credseal`).
    "tests/credsessiontest.py",
    # Also no server: the agent's two test-account tools, enumerated from
    # `build` and called for the empty and unknown-account answers.
    "tests/accounttoolstest.py",
    "tests/recordertransactiontest.py",
    # Also no server: the trace the desktop recorder's browser observed --
    # bounded, sealed, and derived into a flow only under the rules
    # (`app/recordertrace`, `app/deriveflow`), plus the RFB relay and the
    # per-origin TLS setting against a real database.
    "tests/recordertracetest.py",
    "tests/metricstest.py",
    # Also no server: the stall watchdog against a loop blocked on purpose.
    "tests/stallwatchtest.py",
    # The background passes that held the event loop (issue #511), each
    # run beside a lag ticker over a large synthetic estate.
    "tests/loopblocktest.py",
    # Also no server: detect-secrets runs in a worker process, not on the
    # loop (issue #518) -- lag ticker, parity, timeout, worker reuse.
    "tests/dsworkertest.py",
    # No server: the planners' web reads (discoverable, crawl_seeds) agree
    # with the old full reads and stay bounded on a large estate (#516).
    "tests/planscantest.py",
    # Also no server: roots.known_hosts and the Known Software import's web
    # read agree with the old full reads and stay bounded (#520).
    "tests/inventoryscantest.py",
    # Also no server: the exposure ranking's per-project cache -- parity
    # across every filter, invalidation per change kind, a repeat read that
    # runs no full web pass, single flight on concurrent misses (#538).
    "tests/exposurecachetest.py",
    # Also no server: the catalog and deployment lists parse each dossier
    # once, in a worker thread, kept by revision -- parity with the old
    # inline parse, a lag ticker on a cold call, one re-parse per edit (#540).
    "tests/dossiercachetest.py",
    "tests/versionmatchtest.py",
    # Also no server: the exposure web pass kept parsed per project and read
    # incrementally, `has_detection` == WEB_DETECTS_SQL on every write, and
    # parity with the full read across adds, edits, deletes, moves and
    # shares (#555).
    "tests/webobscachetest.py",
    # Also no server: the fingerprint / header-index sweep finds its work
    # through a partial index and a per-project rules revision, bounded
    # once caught up, with SKIP LOCKED claiming intact (#527).
    "tests/fpsweeptest.py",
    # Also no server (its own in-process FastAPI app): the lean metrics
    # profile's series budget, label hygiene and the traces-off switch,
    # measured through an InMemoryMetricReader. Needs the tracing extra.
    "tests/otelleantest.py",
    "tests/credreviewtest.py",
    # No server either, but it needs Go: the server's derived flow is run
    # through the player's own predicates (`ghost/internal/livedriver`).
    "tests/deriveflowwirtest.py",
    # Also no server: katana's task defaults and argument refusals.
    "tests/katanaargstest.py",
    # Also no server: a port scan's `ports`, merged and checked.
    "tests/portargstest.py",
    # Also no server: an nmap task's NSE `scripts` mode and its refusals.
    "tests/nmapscriptstest.py",
    "tests/useragenttest.py",
    # Also no server: a pure function over a message list.
    "tests/budgettest.py",
    # Also no server: a function over a Poc and a payload.
    "tests/poctest.py",
    "tests/pocbuildtest.py",
    "tests/pocscripttest.py",
    # No server: `retestwork` is a function over a Poc and a JSON
    # payload -- which verdict survives which exit code, and that the
    # original evidence is never overwritten.
    "tests/retesttest.py",
    "tests/cttest.py",
    # No server and no network: the web-search provider against a
    # MockTransport, like cttest.
    "tests/websearchtest.py",
    # No server and no network: the Anthropic agent loop's request shape
    # (prompt caching of the tools+system prefix), against a MockTransport.
    "tests/providertest.py",
    # No server and no database: the skill loader/validator and the shipped
    # skill tree (usage guides + technique skills), a pure parser over text.
    "tests/skillstest.py",
    # No server: the naming rule for every shipped skill and every tool.
    "tests/labelstest.py",
    # No server and no database: the skill index + fingerprint ranking, pure.
    "tests/skillindextest.py",
    # No server and no database: proof-method selection, pure.
    "tests/proofselecttest.py",
    # No server and no database: the per-skill RoE tier gate, pure.
    "tests/roeskilltest.py",
    # No server and no database: the fan-out concurrency budget, pure.
    "tests/concurrencytest.py",
    # No server and no database: the eval-harness scoring, pure.
    "tests/evalscoretest.py",
    # No server and no database: the eval-harness snapshot replay, pure.
    "tests/evalreplaytest.py",
    # No server and no database: per-task model routing, pure.
    "tests/modelroutetest.py",
    "tests/projecttest.py",
    "tests/timelinetest.py",
    "tests/edittest.py",
    "tests/waftest.py",
    "tests/profiletest.py",
    "tests/dnstest.py",
    "tests/scantest.py",
    "tests/importtest.py",
    "tests/webtest.py",
    "tests/sockstest.py",
    "tests/reporttest.py",
    "tests/reportbulktest.py",
    "tests/reportpackdeletetest.py",
    "tests/skillsapitest.py",
    "tests/facttest.py",
    "tests/dossiertest.py",
    "tests/orchestratortest.py",
    "tests/skillspagetest.py",
    "tests/slacktest.py",
    "tests/slackchattest.py",
    # Server + DB: the /oddjob slash command's handlers (confined reads,
    # per-project verbosity) and the pure verbosity-filter matrix.
    "tests/slackcmdtest.py",
    "tests/agenttest.py",
    # Server + DB: task paging past 5,000 rows, date windows and counts.
    "tests/taskpagingtest.py",
    # Server + DB: many tasks a request, failures by reason, and the example
    # collector.
    "tests/taskbulktest.py",
    # Server + DB: many records a request, and one change to many of them.
    "tests/recordbulktest.py",
    # Server + DB: the Ghost egress-IP interval log, driven both through
    # record_rotation directly and through the real register path.
    "tests/ghostiptest.py",
    # No server and no database: the approval-gate matcher, a pure
    # function, asserted directly (argv-prefix exactness, compound
    # commands rejected, malformed rules inert).
    "tests/gatetest.py",
    # Server: the approval gate end to end -- rules over HTTP, and the
    # enforcement/turbo/provenance through the tool chokepoint.
    "tests/approvaltest.py",
    # Server + DB: the create/edit/delete tools on both surfaces, delete
    # confirmation, Require Approval and every switch that skips it.
    "tests/toolcrudtest.py",
    "tests/toolstatstest.py",
    "tests/listpagingtest.py",
    # Server + DB: unattended missions, with the model faked in-process and
    # the server's own mission worker off so the suite drives it.
    "tests/missionstest.py",
    # Server + DB: the AI work queue (limits, sleep and wake, leases, goals,
    # named model connections); model faked in-process, worker off.
    "tests/queuetest.py",
    # Server + DB: agentic testing sessions, the approvals queue and the
    # Ghost slot held for AI work; workers off, model faked in-process.
    "tests/agenticsessiontest.py",
    # Server + DB: hostile text in what the agent reads, with a fake model that
    # obeys all of it; every writing tool must be classified there.
    "tests/aisafetytest.py",
    # Server + DB: a task's questions to a person, and the exchanges linked to
    # a finding, with the same fake model.
    "tests/asktest.py",
    # Server + DB: what a session's turns cost, its budgets, retries, queue
    # and off/on; the provider is faked below the HTTP client.
    "tests/sessionbudgettest.py",
    # feat-10: the scope-aware egress guard -- destinations() as a pure
    # function, and the ruling driven in-process against a real project's
    # scope and through the tool chokepoint (in/out/fail-closed/warn).
    "tests/egresstest.py",
    "tests/usagetest.py",
    "tests/llmcontenttest.py",
    "tests/historyscrubtest.py",
    # feat-02: per-task LLM budgets (enforced against the usage above)
    # and the per-project noise governor profile.
    "tests/taskbudgettest.py",
    "tests/claimracetest.py",
    # Server + DB: two transactions find-or-creating one address row;
    # the loser must reuse the winner's row, not 500 the Ghost result.
    "tests/addressracetest.py",
    "tests/enumeratetest.py",
    "tests/scopetest.py",
    "tests/collateraltest.py",
    "tests/mergetest.py",
    # In this process, on the suite's database: what a delete takes along,
    # that no table keeps any of it, and what a restore brings back.
    "tests/trashtest.py",
    # #495: no `targets` row lock held across an import, and automatic
    # merges that give up on a busy row instead of queueing behind it.
    # Postgres locks, asserted against Postgres.
    "tests/rowlocktest.py",
    # #470: a crawl import's memory scales with the crawl, not with
    # every asset body the engagement holds. tracemalloc, real Postgres.
    "tests/ingestmemtest.py",
    "tests/sharetest.py",
    "tests/ipv6test.py",
    "tests/ipv6routetest.py",
    "tests/colortest.py",
    "tests/weborigintest.py",
    # feat-05: the identity-diff authz analyzer — pure normalization and
    # bucketing, then the endpoint over two replay-produced identities.
    "tests/identitydifftest.py",
    "tests/logbooktest.py",
    "tests/inteltest.py",
    "tests/explorationtest.py",
    # feat-06: the autonomous planner -- the pure ranking over a frontier,
    # then propose/step over HTTP (budget ceiling, deny gate, autonomy-off,
    # missing-half reporting, one bounded cycle that records and re-reads).
    "tests/plannertest.py",
    "tests/tagtest.py",
    # feat-12: engagement templates + project categories (first slice).
    "tests/templatetest.py",
    "tests/pocrequesttest.py",
    # Server + DB: findings held until validated, and AI triage.
    "tests/validationtest.py",
    # The read-only classifier for proof scripts; no server, no database.
    "tests/pocsafetytest.py",
    # Server + DB: the remediation and PoC workers hold no transaction
    # across a model call (#522) -- pg_stat_activity during a slow fake model.
    "tests/workertxtest.py",
    # Server + DB: the request/handler paths that ask a model -- credential
    # review, the web chat loop, report drafting, the Slack reply -- hold no
    # transaction across it either (#524).
    "tests/requesttxtest.py",
    # Server + DB: on-demand validation of one secret finding (#444) --
    # the ROE/confirmation gate, the release to the Ghost, the verdict,
    # the re-score and the filter.
    "tests/secretvalidatetest.py",
    "tests/secretautoverifytest.py",
    "tests/repotest.py",
    "tests/repoaitest.py",
    "tests/repochecktest.py",
    # Programs, and the Ghidra worker's three calls.
    "tests/binariestest.py",
    "tests/trapstest.py",
    "tests/vulnlifecycletest.py",
    "tests/vulndedupetest.py",
    # No server: query-shape decisions, asserted directly.
    "tests/dbperftest.py",
    # No server: the asset worker's backlog counts -- parity with the old
    # numbers, and an index-only count that reads no heap tuples (#529).
    "tests/backlogtest.py",
    "tests/audittest.py",
    # feat-13: encryption at rest for finding credentials -- the inert
    # default (no key => unchanged), seal/reveal round-trip, read fallback,
    # clean failure on an unopenable row, and the backfill script in dry run
    # and apply against the suite's own database.
    "tests/secretcryptotest.py",
    # feat-13 follow-up: encryption at rest for captured web-exchange bodies --
    # the inert default (no key => unchanged, reusing feat-13's key+switch),
    # seal/reveal round-trip, read fallback, namespace separation from finding
    # credentials, clean failure on an unopenable body, and the DRY_RUN backfill
    # script in dry run and apply against the suite's own database.
    "tests/trafficcryptotest.py",
    "tests/vulnfeedtest.py",
    "tests/nsetest.py",
    # #526: an operator-set severity survives re-import, on every path.
    "tests/severitysourcetest.py",
    # #533: a triage note is stored on the finding and returned.
    "tests/triagenotetest.py",
    "tests/roetest.py",
    "tests/browsersessiontest.py",
    "tests/lifecycletest.py",
    "tests/mcptest.py",
    "tests/mcphttptest.py",
    "tests/eventstest.py",
    "tests/automationtest.py",
    "tests/portcoveragetest.py",
    "tests/webdiscoverytest.py",
    "tests/geoiptest.py",
    "tests/countrytest.py",
    "tests/assettest.py",
    "tests/c2test.py",
    "tests/terminalsizetest.py",
    "tests/softwaretest.py",
    "tests/exporttest.py",
    "tests/fingerprinttest.py",
    # Response headers per exchange and across the estate (#431).
    "tests/webheaderstest.py",
    "tests/skillhintstest.py",
    # Drives `app.cloudaws` in-process against a fake fleet: no boto3,
    # no AWS account, no network.
    "tests/cloudtest.py",
    # The DigitalOcean, Google Cloud and Azure fleets over fake HTTP APIs.
    # One autoscaled fleet over several clouds, on fake fleets.
    "tests/fleetscaletest.py",
    "tests/multicloudtest.py",
    # The deferred-import lock and worker: drives both in-process against
    # the server's database, with the server's own import worker off.
    "tests/importworktest.py",
]


# `tests/test_*.py` are pytest modules. Discovered rather than listed: a
# hand-kept list left eleven of them written, merged and never run.
SUITES += sorted(f"tests/{p.name}" for p in (HERE / "tests").glob("test_*.py"))


#: Server environment a suite needs beyond the defaults below. Kept to
#: the suites that test the thing being switched.
SUITE_ENV = {
    # This suite drives the standing-orders cycles itself against the
    # server's database. A second scheduler can observe the same gap and
    # queue it before either transaction sees the other's task. Other
    # suites (including the worker health check) keep the normal startup.
    "tests/automationtest.py": {"ODDJOB_STANDING_ORDERS": "0"},
    "tests/webscanstest.py": {"ODDJOB_STANDING_ORDERS": "0"},
    # Drives the standing-orders cycle itself and times it; the server's
    # own cycle over the same seeded project would race it for the loop's
    # CPU and for the queue.
    "tests/loopblocktest.py": {"ODDJOB_STANDING_ORDERS": "0"},
    # One second of quiet, so the suite can watch an import reach Known
    # Software on its own without waiting out the production default.
    "tests/fingerprinttest.py": {"ODDJOB_SOFTWARE_REFRESH": "1"},
    # A recording refuses to start without the report blob key, which is
    # correct: a value that cannot be sealed is not stored in the clear.
    # 32 bytes of a fixed key, for this suite's throwaway database only.
    "tests/desktoprecorderhttp.py": {"ODDJOB_REPORT_KEY": "6b" * 32},
    # This suite drives the import worker's `_cycle()` itself against the
    # server's database. The server's own import worker would race it to
    # drain the `pending` task, so it is left unstarted here.
    "tests/importworktest.py": {"ODDJOB_IMPORT_WORKER": "0"},
    # The suite runs the passes itself.
    "tests/trashtest.py": {"ODDJOB_TRASH_WORKER": "0"},
    # It reads what a bulk false positive wrote, before the trash takes it.
    "tests/recordbulktest.py": {"ODDJOB_TRASH_WORKER": "0"},
    "tests/missionstest.py": {"ODDJOB_MISSION_WORKER": "0"},
    "tests/queuetest.py": {"ODDJOB_MISSION_WORKER": "0"},
    "tests/agenticsessiontest.py": {"ODDJOB_MISSION_WORKER": "0",
                                    "ODDJOB_STANDING_ORDERS": "0"},
    "tests/aisafetytest.py": {"ODDJOB_MISSION_WORKER": "0",
                              "ODDJOB_STANDING_ORDERS": "0"},
    "tests/asktest.py": {"ODDJOB_MISSION_WORKER": "0", "ODDJOB_TRASH_WORKER": "0",
                         "ODDJOB_STANDING_ORDERS": "0"},
    "tests/sessionbudgettest.py": {"ODDJOB_MISSION_WORKER": "0",
                                   "ODDJOB_STANDING_ORDERS": "0"},
    "tests/repochecktest.py": {"ODDJOB_MISSION_WORKER": "0",
                              "ODDJOB_STANDING_ORDERS": "0"},
    "tests/repoaitest.py": {"ODDJOB_MISSION_WORKER": "0",
                            "ODDJOB_STANDING_ORDERS": "0"},
    "tests/binariestest.py": {"ODDJOB_GHIDRA_SECRET": "7e" * 32},
    # A 1 MiB result limit, so the suite can send results over it without
    # pushing hundreds of MB through the test server (#470).
    "tests/ingestmemtest.py": {"ODDJOB_MAX_RESULT_BYTES": str(1024 * 1024)},
}


#: Suites that assert on elapsed time, loop lag or memory. A neighbor
#: competing for the CPU would fail them for a reason that is not theirs.
SERIAL = {
    "tests/dossiercachetest.py", "tests/dsworkertest.py", "tests/eventstest.py",
    "tests/exposurecachetest.py", "tests/fpsweeptest.py", "tests/gatetest.py",
    "tests/ingestmemtest.py", "tests/inventoryscantest.py", "tests/loopblocktest.py",
    "tests/metricstest.py", "tests/planscantest.py", "tests/portcoveragetest.py",
    "tests/rowlocktest.py", "tests/stallwatchtest.py",
    "tests/test_report_lint_hostile.py", "tests/trapstest.py",
    "tests/vulnfeedtest.py", "tests/webobscachetest.py",
}

#: Seconds a slow suite takes on a CI runner, for balancing the shards.
#: Rough is fine, and so is out of date: a wrong figure costs balance, never
#: coverage. Anything not listed counts as DEFAULT_SECONDS.
SECONDS = {
    "tests/fleetscaletest.py": 209, "tests/aisafetytest.py": 139,
    "tests/loopblocktest.py": 119, "tests/fingerprinttest.py": 109,
    "tests/sessionbudgettest.py": 94, "tests/slacktest.py": 82,
    "tests/webtest.py": 68, "tests/importtest.py": 59,
    "tests/agenticsessiontest.py": 54, "tests/repotest.py": 50,
    "tests/agenttest.py": 50, "tests/ingestmemtest.py": 49,
    "tests/test_report_lint_hostile.py": 48, "tests/trashtest.py": 45,
    "tests/test_mcp_servers.py": 42, "tests/validationtest.py": 40,
    "tests/test_report_revise.py": 40, "tests/mcptest.py": 39,
    "tests/exposurecachetest.py": 39, "tests/toolcrudtest.py": 36,
    "tests/requesttxtest.py": 35, "tests/dossiercachetest.py": 34,
    "tests/portcoveragetest.py": 31, "tests/fpsweeptest.py": 31,
    "tests/test_cvss.py": 30, "tests/asktest.py": 29,
    "tests/cloudtest.py": 27, "tests/workertxtest.py": 26,
    "tests/slackchattest.py": 26, "tests/deriveflowwirtest.py": 26,
    "tests/taskbulktest.py": 25, "tests/repochecktest.py": 25,
}
DEFAULT_SECONDS = 9

_ports: set[int] = set()
_ports_lock = threading.Lock()


def free_port() -> int:
    """A port nothing is listening on, and never the same one twice: two
    suites starting together must not both be told it is theirs."""
    with _ports_lock:
        while True:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            if port not in _ports:
                _ports.add(port)
                return port


def needs_server(suite: str) -> bool:
    """Whether a suite talks to the server started for it.

    Read off the suite: the address reaches it only through these
    variables, so one that names none of them cannot be using a server.
    """
    text = (HERE / suite).read_text(encoding="utf-8")
    return any(v in text for v in ("ODDJOB_TEST_BASE", "ODDJOB_TEST_SMTP_PORT",
                                   "ODDJOB_TEST_SLACK_PORT", "import aisafetytest"))


#: What is running now, so an interrupted run can stop it.
_children: set[subprocess.Popen] = set()


def _run(cmd: list[str], env: dict, timeout: float) -> subprocess.CompletedProcess:
    """`subprocess.run`, for a child `stop_children` can reach."""
    with subprocess.Popen(cmd, cwd=HERE, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as proc:
        _children.add(proc)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            raise subprocess.TimeoutExpired(cmd, timeout, out, err) from None
        finally:
            _children.discard(proc)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def stop_children() -> None:
    for proc in list(_children):
        proc.terminate()


def wait_up(port: int, proc: subprocess.Popen, timeout: float = 60.0) -> bool:
    """Poll until the server answers, or it dies first."""
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
        except OSError:
            time.sleep(0.2)
            continue
        # Bound is not the same as serving, and no single route can be used as
        # a probe any more now that the gate refuses unauthenticated callers.
        # Any HTTP answer at all — including a 403 — means routing is live.
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).read()
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.2)
    return False


# ------------------------------------------------------------ the server
@contextlib.contextmanager
def postgres():
    """-> an admin URL for a server the suites may create databases on.

    ODDJOB_TEST_PG if set; otherwise a container started here and
    removed on the way out, however the run ends.
    """
    given = os.environ.get("ODDJOB_TEST_PG", "").strip()
    if given:
        yield _pg.sync_url(given)
        return

    name = f"oddjob-test-pg-{os.getpid()}"
    try:
        subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", name,
             "-e", "POSTGRES_USER=oddjob", "-e", "POSTGRES_PASSWORD=oddjob",
             "-p", "127.0.0.1::5432", PG_IMAGE,
             # Throwaway data: durability buys nothing and costs minutes.
             "-c", "fsync=off", "-c", "synchronous_commit=off",
             "-c", "full_page_writes=off", "-c", "max_connections=300"],
            check=True, capture_output=True, text=True)
    except FileNotFoundError:
        raise SystemExit("runtests: no ODDJOB_TEST_PG and no `docker` to start "
                         "a Postgres with. Set ODDJOB_TEST_PG to an admin URL, "
                         "e.g. postgresql://oddjob:oddjob@127.0.0.1:5432/postgres") from None
    except subprocess.CalledProcessError as e:
        raise SystemExit(f"runtests: could not start {PG_IMAGE}: "
                         f"{e.stderr.strip()}") from None
    try:
        port = subprocess.run(["docker", "port", name, "5432/tcp"], check=True,
                              capture_output=True, text=True
                              ).stdout.split()[0].rsplit(":", 1)[1]
        url = f"postgresql://oddjob:oddjob@127.0.0.1:{port}/postgres"
        # Over TCP, not pg_isready in the container: the image's init
        # runs a temporary server on the unix socket only, then restarts.
        # A TCP answer is the real one.
        end = time.time() + 60
        while True:
            try:
                _pg.connect(url).close()
                break
            except Exception:
                if time.time() > end:
                    raise SystemExit(f"runtests: {PG_IMAGE} never accepted "
                                     f"connections") from None
                time.sleep(0.5)
        print(f"  postgres: throwaway {PG_IMAGE} on 127.0.0.1:{port}")
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def db_name(suite: str) -> str:
    stem = suite.rsplit("/", 1)[-1].removesuffix(".py")
    return f"oddjob_test_{re.sub(r'[^a-z0-9]', '_', stem.lower())}_{os.getpid()}"


def migrate(url: str) -> str | None:
    """`alembic upgrade head` on a suite's database. -> the error, if any."""
    env = {**os.environ, "ODDJOB_DATABASE_URL": url, "ODDJOB_QUIET_ALEMBIC": "1"}
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       cwd=HERE, env=env, capture_output=True, text=True,
                       timeout=300)
    return None if r.returncode == 0 else (r.stdout + r.stderr)[-1500:]


@contextlib.contextmanager
def template(admin: str):
    """-> the name of a migrated database for the suites' own to be copied from.

    Copying takes a fraction of a second and `alembic upgrade head` takes
    five, which every suite used to pay for the same result.
    """
    name = f"oddjob_test_template_{os.getpid()}"
    _pg.drop_database(admin, name)
    try:
        err = migrate(_pg.create_database(admin, name))
        if err:
            raise SystemExit(f"runtests: alembic upgrade head failed\n{err}")
        yield name
    finally:
        _pg.drop_database(admin, name)


def run(suite: str, admin: str, tmpl: str) -> tuple[int, int, str]:
    name = db_name(suite)
    # A run killed part-way leaves its database behind, and the pid in
    # the name can come round again.
    _pg.drop_database(admin, name)
    url = _pg.create_database(admin, name, template=tmpl)
    try:
        return _serve_and_run(suite, url)
    finally:
        _pg.drop_database(admin, name)


@contextlib.contextmanager
def _server(suite: str, port: int, env: dict):
    """The suite's server, if it uses one. -> why it did not start, or None."""
    if not needs_server(suite):
        yield None
        return
    # To a file, not a pipe: nothing reads a pipe while the suite runs, and a
    # server that fills one stops dead in the middle of a request.
    with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as log:
        srv = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--port", str(port), "--log-level", "warning"],
            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT, text=True)
        _children.add(srv)
        try:
            if wait_up(port, srv):
                yield None
            else:
                log.seek(0)
                yield f"server for {suite} never came up\n{log.read()[-1500:]}"
        finally:
            srv.send_signal(signal.SIGINT)
            try:
                srv.wait(timeout=10)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()
            _children.discard(srv)


def _serve_and_run(suite: str, url: str) -> tuple[int, int, str]:
    port = free_port()
    env = {**os.environ,
           # The database this run created for this suite; see the
           # module docstring for why nothing else can end up here.
           "ODDJOB_DATABASE_URL": url,
           "ODDJOB_SECRET": "test-secret-not-for-use",
           "ODDJOB_TEST_BASE": f"http://127.0.0.1:{port}",
           "ODDJOB_TEST_SMTP_PORT": str(free_port()),
           # The suite's own API lives on 127.0.0.1, and webtest replays
           # a request over a real TCP socket to it — the bytes really
           # going out and really coming back is what those assertions
           # are for. A loopback TARGET is refused in a deployment (see
           # hosts.address_refusal: it names a different machine for
           # every reader), so the harness says so explicitly here.
           # Loopback only; nothing relaxes 0.0.0.0, broadcast,
           # multicast, link-local or the reserved ranges.
           "ODDJOB_ALLOW_LOOPBACK_TARGETS": "1",
           # The five-minute target digest, off in the server under test.
           # slacktest drives `slack.digest.tick()` by hand against the
           # same database file, and a loop ticking inside the server
           # would consume the very window the suite just set up — a race
           # that would fail perhaps one run in five and look like a bug
           # in the digest rather than in the test. `start()`/`stop()` and
           # every tick are still exercised; only the timer is silenced.
           "ODDJOB_SLACK_DIGEST": "0",
           # The lost-agent sweep is throttled per project in production
           # (agents.REAP_EVERY). Suites beat twice in a row and expect
           # the second beat to sweep, so the throttle is off here.
           "ODDJOB_REAP_EVERY": "0",
           # The Known Software refresh, off for the same reason as the
           # digest: it rewrites dossiers a few seconds after any import,
           # and a suite asserting "this import created one row" would
           # race it. fingerprinttest turns it on; see SUITE_ENV.
           "ODDJOB_SOFTWARE_REFRESH": "0",
           # Writes to dossiers on its own schedule; suites drive it directly.
           "ODDJOB_VENDOR_LOOKUP": "0",
           # The version-match worker writes findings on its own timer; a
           # suite that counts findings must not race it. versionmatchtest
           # drives the pass directly.
           "ODDJOB_VERSION_MATCH": "0",
           # Automatic secret verification (#541), off for the same reason:
           # it would mark or queue the secrets a suite just planted and
           # race its assertions about their state. secretautoverifytest
           # drives the worker's `project_tick` by hand instead.
           "ODDJOB_SECRET_AUTOVERIFY": "0",
           # Pulled repositories: unpacked by the suite's own worker, into a
           # directory of this run's.
           "ODDJOB_REPO_WORKER": "0",
           "ODDJOB_REPO_DIR": str(TMP / f"ms-repos-{port}"),
           # The finding validator and AI triage: validationtest drives
           # `project_cycle` and `triage.one` by hand.
           "ODDJOB_VALIDATION_WORKER": "0",
           "ODDJOB_AI_TRIAGE": "0",
           # Three loops a suite drives by hand rather than races: settling
           # abandoned tasks, downloading MaxMind databases, and asking model
           # servers whether they answer. test_health_refresh.py covers them.
           "ODDJOB_FLEET_SWEEP": "0",
           "ODDJOB_GEOIP_REFRESH": "0",
           "ODDJOB_AI_CHECK": "0",
           # Per-suite, and NOT the default /var/lib/oddjob/geoip: a
           # suite that places a database file here must not be able to
           # write into a real installation's, and the server under
           # test must look at the same directory the suite wrote to.
           # Geolocation is off by default so most suites never touch
           # it; geoiptest uses this to prove the enabled path.
           "ODDJOB_GEOIP_DIR": str(TMP / f"ms-geoip-{port}")}
    env.update(SUITE_ENV.get(suite, {}))
    # A fake Slack, so the suite can prove the events are WIRED rather
    # than just that the strings are formatted correctly.
    slack_port = free_port()
    env["ODDJOB_TEST_SLACK_PORT"] = str(slack_port)
    env["ODDJOB_SLACK_API"] = f"http://127.0.0.1:{slack_port}"
    with _server(suite, port, env) as problem:
        if problem is not None:
            return 0, 1, problem
        try:
            # The suite process only, never the server: several suites
            # drive `app` in-process with one asyncio.run() per section,
            # and a pooled asyncpg connection cannot cross loops.
            cmd = [sys.executable, suite]
            if is_pytest(suite):
                cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", suite]
            r = _run(cmd, {**env, "ODDJOB_DB_NULLPOOL": "1"}, SUITE_TIMEOUT)
        except subprocess.TimeoutExpired as e:
            # A hung suite used to take the whole runner down: this
            # exception propagated, every other suite's result was lost,
            # and CI showed a 15-minute red job with nothing in it to
            # read. One suite hanging is one suite failing, and its
            # partial output is the only clue to why.
            partial = ((e.stdout or "") if isinstance(e.stdout, str)
                       else (e.stdout or b"").decode("utf-8", "replace"))
            tail = partial.strip().splitlines()[-25:]
            return 0, 1, (f"{suite} produced no result within "
                          f"{SUITE_TIMEOUT}s — treated as hung.\n"
                          + "\n".join(tail))

    body = r.stdout + r.stderr
    if os.environ.get("ODDJOB_INTEL_BENCHMARK") == "1" and suite == "tests/inteltest.py":
        for line in body.splitlines():
            if line.startswith("INTEL_BENCHMARK "):
                print(line, flush=True)
    if is_pytest(suite):
        return pytest_counts(r.returncode, r.stdout)
    m = re.findall(r"(\d+) passed, (\d+) failed", body)
    if not m:
        return 0, 1, body[-2500:]
    p, f = int(m[-1][0]), int(m[-1][1])
    detail = "\n".join(ln for ln in body.splitlines() if "FAIL" in ln)
    return p, f, detail


def is_pytest(suite: str) -> bool:
    return suite.rsplit("/", 1)[-1].startswith("test_")


def pytest_counts(code: int, body: str) -> tuple[int, int, str]:
    """pytest's summary as (passed, failed, detail). A skip is a failure here:
    the database these modules skip without is always provided."""
    tail = body.strip().splitlines()[-1:] or [""]
    n = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|errors?|skipped)", tail[0])}
    passed = n.get("passed", 0)
    failed = sum(v for k, v in n.items() if k != "passed")
    if code or not passed:
        failed = failed or 1
    return passed, failed, body[-4000:] if failed else ""


def shard_of(i: int, n: int, jobs: int) -> list[str]:
    """Shard `i` of `n` (1-based): the suites whose turn it is.

    Longest first, each to the shard with the least to do so far. The order
    depends only on SUITES and SECONDS, so every runner computes the same
    split and each suite lands in exactly one shard. A serial suite counts in
    full and the others by their share of `jobs`, since that is what they cost
    on the clock.
    """
    def cost(suite: str) -> float:
        seconds = SECONDS.get(suite, DEFAULT_SECONDS)
        return seconds if suite in SERIAL else seconds / jobs

    load = [0.0] * n
    mine: list[str] = []
    for suite in sorted(SUITES, key=lambda x: (-cost(x), x)):
        k = load.index(min(load))
        load[k] += cost(suite)
        if k == i - 1:
            mine.append(suite)
    return mine


def _option(args: list[str], flag: str) -> tuple[list[str], str | None]:
    """Take `flag VALUE` or `flag=VALUE` out of the args."""
    rest: list[str] = []
    value: str | None = None
    it = iter(args)
    for a in it:
        if a == flag:
            value = next(it, "")
        elif a.startswith(flag + "="):
            value = a.split("=", 1)[1]
        else:
            rest.append(a)
    return rest, value


def _jobs(args: list[str]) -> tuple[list[str], int]:
    """`-j N`: how many suites at once. Each is a server and a client, so the
    default leaves half the cores for them and Postgres."""
    rest, given = _option(args, "-j")
    if given is None:
        return rest, max(1, min(6, (os.cpu_count() or 2) // 2))
    if not given.isdigit() or int(given) < 1:
        print(f"-j wants a number from 1, got {given!r}")
        raise SystemExit(2)
    return rest, int(given)


def _shard(args: list[str], jobs: int) -> tuple[list[str], int | None]:
    """Turn `--shard I/N` into the names of that shard's suites. CI runs the
    shards as a matrix; locally it is how you reproduce one."""
    rest, spec = _option(args, "--shard")
    if spec is None:
        return rest, None
    try:
        i_s, n_s = spec.split("/")
        i, n = int(i_s), int(n_s)
    except ValueError:
        print(f"--shard wants I/N (e.g. 1/4), got {spec!r}")
        raise SystemExit(2) from None
    if not (n >= 1 and 1 <= i <= n):
        print(f"--shard {i}/{n}: need 1 <= I <= N and N >= 1")
        raise SystemExit(2)
    names = [s.rsplit("/", 1)[-1].removesuffix(".py") for s in shard_of(i, n, jobs)]
    # migrationtest is a prerequisite check, not a member of SUITES, so it
    # is not in the split. Run it once, on the first shard only, rather
    # than N times -- it validates the migration chain, which does not
    # change between shards.
    if i == 1:
        names.append("migrationtest")
    print(f"shard {i}/{n}: {len(names)} suite(s): {', '.join(names)}")
    return rest + names, i


def main() -> int:
    args, jobs = _jobs(sys.argv[1:])
    only, shard = _shard(args, jobs)

    # A filter that matches nothing used to print "0 passed, 0 failed"
    # and exit 0, so a mistyped suite name was indistinguishable from a
    # clean run — including in CI, where nobody reads the zero. Not for a
    # shard: it builds its own names, and a shard that legitimately holds
    # no suite (more shards than suites) is not an error.
    if only and shard is None:
        known = {"migrationtest", "migrationtest.py"}
        for suite in SUITES:
            n = suite.rsplit("/", 1)[-1]
            known |= {n, n.removesuffix(".py")}
        unknown = [a for a in only if a not in known]
        if unknown:
            print(f"no such suite: {', '.join(unknown)}")
            print("available: " + ", ".join(
                sorted(s.rsplit('/', 1)[-1].removesuffix('.py')
                       for s in SUITES) + ["migrationtest"]))
            return 2

    # An empty shard (more shards than suites) has nothing to do and must
    # NOT fall through to `_main`, where an empty `only` means "run every
    # suite". It is a clean pass, not a full run.
    if shard is not None and not only:
        print(f"shard {shard}: no suites in this shard")
        return 0

    # SIGTERM (CI cancelling, `timeout`) would otherwise kill this
    # process without unwinding, and the throwaway container with it
    # would be left running.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with postgres() as admin:
        return _main(only, admin, jobs)


def _results(suites: list[str], admin: str, jobs: int):
    """Run the suites, yielding each result as it arrives."""
    def timed(suite: str, tmpl: str):
        t0 = time.time()
        try:
            p, f, detail = run(suite, admin, tmpl)
        except Exception as e:
            # One suite the runner could not run is one failure, not the
            # end of the others.
            p, f, detail = 0, 1, f"runtests could not run it: {type(e).__name__}: {e}"
        return suite, p, f, detail, time.time() - t0

    if not suites:
        return
    # Longest first, so the last one to finish is a short one.
    beside = sorted((x for x in suites if x not in SERIAL),
                    key=lambda x: -SECONDS.get(x, DEFAULT_SECONDS))
    with template(admin) as tmpl:
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            running = [pool.submit(timed, x, tmpl) for x in beside]
            try:
                for done in concurrent.futures.as_completed(running):
                    yield done.result()
            except BaseException:
                # Interrupted: without this the pool waits for every suite
                # still queued before the container can be removed.
                pool.shutdown(wait=False, cancel_futures=True)
                stop_children()
                raise
        for suite in suites:
            if suite in SERIAL:
                yield timed(suite, tmpl)


def _main(only: list[str], admin: str, jobs: int) -> int:
    tp = tf = 0
    bad: list[str] = []

    # Runs first and without a server: if the migrations do not build the
    # models, every suite below is testing a schema no deployment will have.
    if not only or "migrationtest" in only or "migrationtest.py" in only:
        # It makes its own databases on the same server, so it gets the
        # admin URL rather than one database.
        mig_env = {**os.environ, "ODDJOB_TEST_PG": admin}
        r = subprocess.run([sys.executable, "tests/migrationtest.py"], cwd=HERE,
                           env=mig_env, capture_output=True, text=True, timeout=600)
        out = r.stdout + r.stderr
        m = re.findall(r"(\d+) passed, (\d+) failed", out)
        p, f = (int(m[-1][0]), int(m[-1][1])) if m else (0, 1)
        tp += p
        tf += f
        print(f"  {'ok  ' if not f else 'FAIL'} {'migrationtest.py':<16} "
              f"{p:>3} passed, {f} failed")
        if f:
            bad.append("--- migrationtest.py ---\n"
                       + ("\n".join(ln for ln in out.splitlines() if "FAIL" in ln)
                          or out[-1500:]))
    chosen = [x for x in SUITES if not only
              or {x.rsplit("/", 1)[-1], x.rsplit("/", 1)[-1].removesuffix(".py")} & set(only)]
    for suite, p, f, detail, el in _results(chosen, admin, jobs):
        name = suite.rsplit("/", 1)[-1]
        tp += p
        tf += f
        mark = "ok  " if f == 0 else "FAIL"
        print(f"  {mark} {name:<16} {p:>3} passed, {f} failed  ({el:.0f}s)",
              flush=True)
        if f and detail:
            bad.append(f"--- {name} ---\n{detail}")
    for b in bad:
        print("\n" + b)
    print(f"\n{'='*56}\n  TOTAL {tp} passed, {tf} failed\n{'='*56}")
    return 1 if tf else 0


if __name__ == "__main__":
    raise SystemExit(main())
