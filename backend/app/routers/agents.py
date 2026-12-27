"""Ghost agents: enrollment, the task queue, and results coming home.

**The agent dials out.** Ghost opens a websocket to the server and keeps
it open; the server never has to reach it. That is what makes it work
from a client's network, behind NAT, with nothing listening. The
reverse path — the server calling into the agent — exists for waking
it promptly, and is a convenience rather than the channel the system
depends on.

**Two keys, two directions.** The agent proves itself with a callback
key on every connection. The server proves itself with a separate
call-in key when it reaches in. Only hashes are stored: a dump of the
agents table must not let anyone impersonate either side. Each
plaintext is shown exactly once, at enrollment.

**Results come back as the tool's own output.** An nmap task returns
nmap XML, a masscan task returns masscan XML, and the server hands it
to the importer that already reads that format. A scan run remotely
therefore lands exactly as one run locally — same upserts, same scope
policy, same timeline — instead of through a second, subtly different
path that drifts.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import AliasChoices, BaseModel, Field, field_validator, model_validator
from sqlalchemy import and_, case, delete, func, or_, select, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer
from sqlalchemy.orm.attributes import set_committed_value

from .. import (
    agentcrypto,
    amassargs,
    audit,
    browserkinds,
    bulkops,
    cloudaws,
    cloudblock,
    clouds,
    countrygate,
    decoy,
    geoip,
    ghostip,
    heap,
    holding,
    httpxargs,
    ipv6,
    katanaargs,
    listeners,
    livebrowser,
    loginguess,
    lookuphistory,
    nmapscripts,
    nmaptimeout,
    pocapproval,
    pocscript,
    portargs,
    proxyauth,
    proxycapture,
    proxyhub,
    proxypolicy,
    proxytunnel,
    redact,
    roe,
    scopegate,
    secretcrypto,
    secretdetector,
    secretvalidate,
    shellhub,
    shellwork,
    slack,
    taskqueue,
    useragents,
    webscans,
)
from ..agent import missionctx, writeback
from ..automation import CRED_TASK_KINDS
from ..db import get_session
from ..events import broker
from ..hosts import validate_host
from ..importers.policy import Decision
from ..lookups import LOOKUP_KINDS
from ..models import (
    MISSION_ORIGIN,
    ROLE_ORDER,
    Agent,
    AgentDebugLog,
    AgentTask,
    AuditEvent,
    BrowserJob,
    CloudAccount,
    FindingSecret,
    GhostBlock,
    Poc,
    Project,
    ProxyConnection,
    ProxyGrant,
    Repository,
    RepositoryPull,
    Setting,
    ShellSession,
    Target,
    TaskResourceSample,
    User,
    Vuln,
    WebAsset,
)
from ..query import parse_when
from ..repos import creds as repo_creds
from ..repos import paths as repo_paths
from ..repos import service as repo_service
from ..repos import urls as repo_urls
from ..repos.work import worker as repo_worker
from ..scopegate import as_host, check_task_targets, index_for, refuse, task_hosts
from ..security import (
    effective_role,
    get_current_user,
    new_agent_key,
    require_project,
    require_site_admin,
    verify_key,
)
from ..targetshare import in_project
from ..tasking import (
    NOT_TESTED,
    finished_as,
    has_findings,
    outstanding_subjects,
    tasked_subjects,
)
from ..taskqueue import (
    PRIORITY_HIGH,
    PRIORITY_LAUNCH,
    PRIORITY_NORMAL,
    level_name,
    parse_priority,
)
from ..timeline import record
from ..webtargets import WEB_TASK_KINDS
from .enumerate import apply_coalesced
from .scans import HostDecision

router = APIRouter(prefix="/api/ghosts", tags=["ghosts"])

# The abandoned-task release below logs what it released, and the name it
# logged through was never bound in this module -- so the one path that
# reports a lost task was itself raising NameError.
log = logging.getLogger("oddjob.agents")

#: An agent that has not checked in for this long is called offline.
#: Ten minutes rather than three missed heartbeats: ghosts beat every
#: 15 seconds, so a single slow network moment or a briefly congested
#: link should not light up the console with a false "offline".
OFFLINE_AFTER = timedelta(minutes=10)

#: How stale `last_seen` may get before a heartbeat writes it.
#:
#: A Ghost beats every 15 seconds and the beat is usually a no-op: no
#: work to hand out, no listeners to reconcile, nothing to say. The
#: only thing that changed was the timestamp, so the row was rewritten
#: every 15 seconds per agent for ever -- 673,510 UPDATEs and 1.75
#: hours of database time over three weeks on the reference instance,
#: to record a fact nothing reads at that resolution.
#:
#: SQLAlchemy emits only columns whose value actually changed, so
#: leaving `last_seen` alone on a quiet beat means NO UPDATE AT ALL
#: rather than a smaller one.
#:
#: **Derived from `OFFLINE_AFTER` rather than chosen separately**,
#: because the two are one decision: an agent can now look alive for
#: up to this long after it dies, so "offline after 90s" becomes
#: "offline after 90 to 120s". A fraction, so moving the offline
#: window moves this with it instead of quietly widening the gap.
HEARTBEAT_WRITE_EVERY = OFFLINE_AFTER / 3

#: Silent this long and the agent is called `lost` rather than offline.
#:
#: Offline is "we have not heard from it lately", which is a thing that
#: happens to healthy agents on bad links. Lost is "it is not coming
#: back", and the difference matters because of what a held task does
#: in each case. An agent holding work reads as `busy` for as long as
#: it holds it -- deliberately, so that a long scan does not make a
#: working agent look dead -- and `busy` counts as live for routing.
#: Put those together and an agent that died mid-scan stayed `busy` and
#: stayed eligible for ever, while the tasks it was holding sat in
#: `claimed` with nothing able to reap them: the one path that releases
#: them runs on the holding agent's own heartbeat, and it has none.
#: One host was found this way five and a half hours after it died,
#: still counted in the fleet, still holding two crawls.
#:
#: Must be longer than OFFLINE_AFTER so that "offline" is reachable as
#: a state: an agent goes online -> offline -> lost, never skipping
#: the middle step. Twenty minutes is four times the offline window and
#: long enough that a ghost on a degraded link has had ample time to
#: recover before we conclude it is gone for good -- and posting a
#: result sets `last_seen` too, so an agent that is silent except for
#: its results is never read as lost.
LOST_AFTER = timedelta(minutes=20)

#: How long a task an agent is no longer working on stays claimed
#: before it goes back in the queue.
#:
#: Generous on purpose. The only thing that must not happen is racing a
#: result that is still in flight into a second run of the same scan
#: against the client's estate, and ten minutes is far longer than any
#: result POST while being far shorter than an engagement. A task
#: stranded in `claimed` is otherwise stranded for good: nothing else
#: reaps them.
ABANDON_AFTER = timedelta(minutes=10)

#: How long a ghost has to hear about a cancellation before the server
#: stops waiting for it.
#:
#: A cancel reaches a running task on its holder's next heartbeat, which
#: answers `cancel: [ids]`, and the ghost acks it on the beat after (or
#: by posting the task's `cancelled` result first). Two beats is thirty
#: seconds at the default fifteen; the rest is the ten seconds a child
#: scanner is given between SIGTERM and SIGKILL, and slack for a slow
#: result POST. Past this, the task is closed out as `cancelled` by the
#: server alone -- the ghost is too old to know the word, or offline,
#: or it heard and then never said the task had stopped -- and anything
#: it reports for the task afterwards is discarded rather than imported.
#: An operator who pressed Cancel did not want those findings filed
#: silently a day later.
CANCEL_ACK_GRACE = timedelta(seconds=float(
    os.environ.get("ODDJOB_CANCEL_ACK_GRACE", "90")))

#: What a task closed out by the server alone says. "older build?" is
#: the likely reason and is said as a guess, because it is one: an
#: offline ghost produces the same silence.
CANCEL_UNACKED = ("cancel requested; ghost did not acknowledge (older "
                  "build?) — its result will be discarded")
CANCEL_UNREPORTED = ("cancel requested and acknowledged by the ghost, but "
                     "it never reported the task stopped; closed out by the "
                     "server — a late result will be kept as partial output "
                     "only, never imported")

#: Where a task is in its life. `claimed`/`running` with a cancel
#: request against it is still on the ghost.
_IN_FLIGHT = ("claimed", "running")


def cancelling(t: AgentTask) -> bool:
    """A running task an operator has asked to stop, not stopped yet."""
    return t.status in _IN_FLIGHT and t.cancel_requested_at is not None


async def expire_cancels(
    session: AsyncSession, tasks, now: datetime | None = None,
) -> list[AgentTask]:
    """Close out every cancel in `tasks` that has waited past the grace.

    Takes loaded rows rather than querying, because both callers --
    the holder's heartbeat and the project reaper -- have just loaded
    exactly the in-flight set, and a second query per beat to re-read
    it would be paid on every beat of every ghost to find, almost
    always, nothing.

    The task keeps its `agent_id`, `claimed_at` and `started_at`: it ran
    on that ghost, and `tasking.was_sent` reads `claimed_at` to know
    the client saw traffic from it.
    """
    now = now or datetime.now(UTC)
    out = []
    for t in sorted(tasks, key=lambda task: task.id):
        if not cancelling(t):
            continue
        asked = _aware(t.cancel_requested_at)
        if asked is None or now - asked < CANCEL_ACK_GRACE:
            continue
        if _timing_out(t):
            if await _lock_if_free(session, t) and cancelling(t) and _timing_out(t):
                t.cancel_requested_at = t.cancel_acked_at = None
                # Whatever is on the row is an earlier attempt's, and would
                # pass for this one's report when that arrives late.
                t.output = None
                await _requeue_rest(session, t, set(), now, "no report from the ghost")
                out.append(t)
            continue
        if _staged_signin(t):
            await session.refresh(t, with_for_update=True)
            if not cancelling(t):
                continue
            await _discard_signin(session, t)
        t.status = "cancelled"
        t.finished_at = now
        t.error = CANCEL_UNREPORTED if t.cancel_acked_at else CANCEL_UNACKED
        out.append(t)
    if out:
        log.warning("closed out %d cancelled task(s) whose ghost did not "
                    "report them stopped: %s", len(out),
                    ", ".join(str(t.id) for t in out))
    return out

#: Opens the error of a task whose unfinished part has been queued again, so a
#: late report from its ghost does not queue it twice.
SPLIT_MARK = "ran out of time"
#: Opens the error of a running task the sweep has asked its ghost to stop for
#: running too long. Its report, or the cancel grace, queues the rest.
TIMING_OUT = "past its time limit"


async def _lock_if_free(session: AsyncSession, t: AgentTask) -> bool:
    """Lock and re-read `t`, never waiting: a sweep that waited on a row while
    holding others could deadlock. Whoever holds it is dealing with it; the next
    beat looks again."""
    return await session.scalar(
        select(AgentTask).where(AgentTask.id == t.id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)) is not None


def _timing_out(t: AgentTask) -> bool:
    return t.cancel_requested_at is not None and (t.error or "").startswith(TIMING_OUT)


def _timed_out(t: AgentTask, error: str, resource: dict | None) -> bool:
    """An nmap run stopped by its limit. The text is the ghost's; its measured
    duration covers builds that report a warning from stderr in its place.

    Never the time the report arrived: a ghost spools a result through an
    outage, and a two-second failure would then read as a timeout."""
    if t.kind != "nmap":
        return False
    ran = (resource or {}).get("duration_seconds")
    return nmaptimeout.TIMED_OUT in (error or "") or (
        isinstance(ran, (int, float))
        # Measured over the whole task: each family's run has its own limit.
        and ran >= nmaptimeout.limit(_task_args(t)) * nmaptimeout.legs(_task_args(t)))


async def _requeue_rest(session: AsyncSession, t: AgentTask, done: set[str],
                        now: datetime, ran: str) -> None:
    """Close a timed-out nmap task and queue what it did not get to."""
    rest = nmaptimeout.narrow(_task_args(t), done)
    # A scan somebody addressed to one ghost stays on it: the hosts may only be
    # reachable from there.
    pinned = _task_args(t).get("addressed_to")
    holder = await session.get(Agent, pinned) if isinstance(pinned, int) else None
    if holder is not None and holder.project_id != t.project_id:
        holder = None                   # args are a caller's; never cross projects
    for args in rest:
        session.add(AgentTask(
            agent_id=holder.id if holder else None, project_id=t.project_id,
            requested_by=t.requested_by, mission_id=t.mission_id,
            kind=t.kind, args=json.dumps(args), region=t.region,
            import_as=t.import_as, priority=t.priority, status="queued"))
    t.status = "failed"
    t.finished_at = now
    then = (f"queued {len(rest)} task(s) for what is left" if rest
            else "nothing smaller to queue")
    t.error = f"{SPLIT_MARK} ({ran}); {"kept the finished hosts, " if done else ""}{then}"[:4000]


def _staged_signin(t: AgentTask) -> bool:
    return t.kind == "browser_replay" and _task_args(t).get("candidate") is True


async def _discard_signin(session: AsyncSession, t: AgentTask) -> None:
    if _staged_signin(t):
        from .. import credaccounts
        await credaccounts.discard_task_candidate(session, t)


async def _stop_abandoned_signin(session: AsyncSession, t: AgentTask, now: datetime) -> bool:
    """A sign-in may already have been submitted; never silently try it again."""
    if not _staged_signin(t):
        return False
    await session.refresh(t, with_for_update=True)
    if t.status in _IN_FLIGHT and t.cancel_requested_at is None:
        t.status = "failed"
        t.finished_at = now
        t.error = "sign-in test did not complete on its assigned Ghost; queue a new test if needed"
        await _discard_signin(session, t)
    return True


#: What an agent may be asked to install. An open-ended "install this
#: package" instruction from the server is remote code execution with
#: extra steps, and the agent runs privileged. The server can authorise
#: anything on this list and nothing else.
#: amass is deliberately absent: it is linked into the agent, so there
#: is nothing to install, and offering it would queue an install task
#: the Ghost now refuses — it is out of that agent's `Known` map too.
#: `gobuster`, `gospider` and amass are deliberately absent: all
#: three are linked into the agent, so a task needs no binary and
#: installing one would put a second, slower implementation on the
#: host that nothing calls. The agent keeps its own copy of this
#: list and refuses anything outside it; this is the first gate.
#: subfinder, ffuf, whatweb and naabu were on this list and are gone:
#: none of them had a runner on the agent, so authorising one installed
#: a binary that nothing could then execute. See the note in the agent's
#: `Known` map. dnsx now HAS a runner, but it is linked into the agent as
#: a library (github.com/projectdiscovery/dnsx/libs/dnsx), so like amass,
#: gobuster and katana it needs no binary and stays off this list.
#: httpx went the same way: the agent links projectdiscovery/httpx
#: (ghost/internal/tasks/httpx.go), so there is no binary to install and
#: offering one would install a second copy nothing calls.
INSTALLABLE = ("nmap", "masscan", "nuclei")

#: How long an unused enrollment token stays good. Short, because a
#: token sitting in a terminal history or a chat message is a way onto
#: the engagement, and the operator is normally pasting it immediately.
ENROLL_TTL = timedelta(hours=2)

#: `Project.ghost_max_parallel` value meaning "no project ceiling": each
#: Ghost runs what its own host can stand (cores, memory, what masscan
#: can emit), which it measures for itself every minute. The default.
UNLIMITED = 0

#: What "no ceiling" is as a number for `min()`. Far above anything a
#: host reports, so the agent's own assessment is always the binding one.
NO_CEILING = 10_000


def _project_ceiling(pr) -> int:
    """The engagement's own limit, defaulted in ONE place.

    Written out because a default scattered across call sites is how
    the default and the column's default drift apart. 0 (or NULL) is
    unlimited: the project imposes nothing and the agent decides.
    """
    v = getattr(pr, "ghost_max_parallel", UNLIMITED)
    return NO_CEILING if not v or int(v) <= 0 else int(v)


#: Task kinds that cost far more than a slot.
#:
#: The capacity model budgets 128 MB a task, which is right for nmap
#: and the lookups. amass is not in that class: measured resident at
#: 438 MB on one of our own agents, and now linked INTO the agent
#: rather than forked, so several at once share one process and one
#: memory limit. An agent sized at six slots that was handed six amass
#: tasks is the arithmetic that put a 1 GB box into the OOM killer.
#:
#: The cap exists to protect small hosts, not to throttle throughput
#: on ones with room. `heavy_allowance` below scales with the agent's
#: effective parallelism, so a six-slot host gets two and a thirty-slot
#: host gets ten -- the arithmetic that keeps a 1 GB box out of the OOM
#: killer without making a 4 GB box crawl through a backlog one at a time.
HEAVY_KINDS = frozenset({"amass"})


def heavy_allowance(allowed: int) -> int:
    """How many heavy tasks one agent may hold at once.

    Half of its slots, never fewer than one, never more than the slots
    themselves. Proportional rather than fixed because `allowed` is
    already derived from the host's memory: a box that can carry six
    light tasks can carry three amass, and one that can carry thirty
    can carry fifteen. A flat number would be wrong at both ends.

    The old rule was a third, which on a typical six-slot droplet meant
    two concurrent enumerations. With passive amass taking five to
    fifteen minutes per zone, a twelve-thousand-task backlog drained in
    fourteen hours and the fleet looked idle because every agent was
    stuck behind its own heavy cap with slots still free. Halving the
    divisor doubles throughput on every host while still leaving half
    the slots for light work -- the OOM arithmetic that motivated the
    cap (six amass on a 1 GB box) is unchanged at four, well under the
    six that killed it.

    Never zero. An agent that may run tasks but never a heavy one
    would leave amass work queued for ever with nothing to say why.
    """
    return max(1, min(allowed // 2, allowed))


def effective_parallel(a, ceiling: int) -> int:
    """How many tasks this agent may actually run at once.

    Three numbers, resolved in one place because three places would
    eventually disagree and the symptom is a setting that appears to
    do nothing:

      the operator's per-ghost override   what somebody decided about
                                          THIS host
      the agent's own assessment          cores, memory, what masscan
                                          managed to emit
      the project ceiling                 what this ENGAGEMENT should
                                          do to the client

    The override is a CAP, not a floor: it may hold an agent at or
    below its own assessment, never above it. An operator who sets 8
    and sees 2 with no explanation concludes the control is broken --
    so the number goes up to the higher of the two. It used to replace
    the assessment outright, and that was how one engagement came to
    sit with seven ghosts, all of them overridden, most of them idle:
    the agent adopts the pushed-down `max_parallel` as its own
    capacity (see `adoptServerParallel` on the Go side), so after one
    round trip the stored `capacity` IS the override, and from then on
    "the host measured six" and "an operator said six" are the same
    number. A box that could carry more would never be offered more --
    the setting was meant to talk a fleet DOWN for a fragile estate,
    not to freeze every host at whatever it happened to say the first
    time somebody touched the control. The project ceiling still
    applies on top of both, because it is a statement about the client's
    estate rather than about the box, and no per-ghost number should be
    able to talk its way past it.
    """
    want = max(int(a.capacity or 1), int(a.parallel_override or 0))
    return max(1, min(ceiling, want))


#: Task kinds the agent knows how to run, and the importer that reads
#: each one's output. None means the result is not a scan import.
TASK_KINDS: dict[str, str | None] = {
    "nmap": "nmap",
    "masscan": "masscan",
    #: Port discovery with no binary, in the agent's own process. A
    #: CONNECT scan, so not a replacement for masscan's SYN sweep —
    #: it completes the handshake and shows up in the target's
    #: application logs. Imported as masscan output because that is
    #: the shape it produces, and a port that answered is a port that
    #: answered whoever observed it.
    "portscan": "masscan",
    "amass": None,
    #: Content discovery, in the agent's own process via libgobuster
    #: with an embedded wordlist. No binary, and no wordlist on the
    #: host, are needed.
    #:
    #: Imported as `gobuster`. This was `None` -- the same silent
    #: discard `katana` had, found the same way and a month later:
    #: 1,128 completed runs, 36,540 paths found at a client, and
    #: `sources ILIKE '%gobuster%'` matching nothing at all.
    #:
    #: A `None` in this table means THE TOOL'S FINDINGS ARE THROWN
    #: AWAY. It is the right answer for `install` and `shell`, which
    #: produce nothing to file. For anything pointed at a client it
    #: is a bug that costs requests and reports nothing.
    "gobuster": "gobuster",
    #: Content discovery's sibling, asking one address what SERVERS
    #: it has rather than what paths. Its own importer because its
    #: hits are hostnames, not paths: filing them through
    #: `gobuster` would put `intranet.acme.example` in the URL
    #: column as though it were a path on the host.
    "vhost": "vhost",
    #: Crawling, likewise in-process. The `gospider` alias katana
    #: replaced is gone: it was kept so tasks queued under the old
    #: name would not be stranded mid-swap, and not one was ever
    #: queued.
    #:
    #: Imported as `crawl`. Both were `None` here, which meant an
    #: agent could crawl a client's site, post several thousand URLs
    #: back, and have the server file them nowhere -- the Web view
    #: reads `web_addresses` and nothing wrote there. It failed
    #: silently because nothing was asked to do anything.
    "katana": "crawl",
    #: A picture of the page, taken by chromium on the ghost.
    #:
    #: Imported as `screenshot`, which is the only importer that
    #: writes bytes rather than text: the agent sends base64 and the
    #: importer decodes it once. A `None` here would mean the images
    #: were carried across the network and then thrown away, which is
    #: the exact failure `katana` and `gobuster` had above.
    "screenshot": "screenshot",
    "nuclei": "nuclei",
    #: The same binary and the same importer, as its own kind.
    #:
    #: NOT an argument on `nuclei`, because "has this URL been done
    #: already" is keyed on (kind, subject): one kind would mean the
    #: vulnerability run marked the URL done and the technology run
    #: was never queued for it at all. Two kinds dedupe
    #: independently, which is what `auto_nuclei: both` needs.
    "nuclei_tech": "nuclei",
    #: nuclei again, with `-id` naming only the CVEs the local corpus
    #: already matched to a service on that host. Its own kind for the
    #: same reason `nuclei_tech` is: dedupe is per (kind, subject), so
    #: sharing one would mean a confirmation run marked the URL done
    #: and the discovery run never happened.
    "nuclei_confirm": "nuclei",
    #: nuclei in DAST / fuzzing mode (`-dast`): the fuzzing templates,
    #: which mutate parameters and send attack payloads against URLs. Its
    #: own kind (like nuclei_tech / nuclei_confirm) so dedupe is per
    #: (kind, subject); findings import as `nuclei` — the same JSONL, the
    #: same importer. ROE classes it ACTIVE/injection (state_changing).
    "nuclei_dast": "nuclei",
    "httpx": "httpx",
    #: Bulk DNS through the dnsx library: A/AAAA/CNAME/PTR/NS/TXT with
    #: CNAME-chain following and wildcard filtering. `None` because it is
    #: not a scan FILE — it emits the same per-query JSON `nslookup` does,
    #: so the forward-lookup review adds its addresses to existing in-scope
    #: targets (never out of scope) and `app/dnsrecords` stores its records.
    #: See LOOKUP_KINDS and the nslookup DNS-record path in submit_result.
    "dnsx": None,
    #: TLS/SSL posture, probed natively in the agent with crypto/tls (no
    #: binary): weak protocols, ciphers and certificates. Each weak thing
    #: becomes a Vuln through its own importer. read-only in ROE — it only
    #: negotiates TLS and reads the certificate, sending no payload.
    "testssl": "testssl",
    #: The Ghost's own checks: hidden parameters, script injection
    #: confirmed in a browser, JSON Web Tokens (read, and replayed unsigned
    #: to where they were seen), GraphQL endpoints, and Windows file shares
    #: open to a null session. One document format, one importer.
    "params": "ghostcheck",
    "xss": "ghostcheck",
    "jwt": "ghostcheck",
    "jwt_active": "ghostcheck",
    "graphql": "ghostcheck",
    "smb_shares": "ghostcheck",
    #: Source code analysis: SAST (semgrep), secret scanning (trufflehog),
    #: and SCA (osv-scanner). All output SARIF or native JSON that the
    #: corresponding importers parse into findings with file:line.
    "semgrep": "sarif",
    "trufflehog": "trufflehog",
    "osv": "sarif",
    "nslookup": None,
    "reverse_ip": None,
    #: One edited HTTP request, sent verbatim from inside the client's
    #: estate. `None` here does NOT mean the output is discarded --
    #: the warning above about that still stands. It means the result
    #: is not a scan FILE: there is no nmap XML or nuclei JSONL to
    #: hand an importer, only one exchange, which `routers/web.py`
    #: files as a web_addresses row of its own. See `apply_replay`.
    #: A proof of concept: one nuclei template at one host,
    #: answering "does this still reproduce". `None` because
    #: there is no scan file -- the verdict is filed onto the
    #: `Poc` row by `pocwork.apply_result` in `submit_result`,
    #: which is the same shape `replay` uses.
    "poc": None,
    "replay": None,
    #: One script of steps in a browser. Filed by `web.apply_browse`.
    "browse": None,
    #: A recorded sign-in, replayed in a fresh browser on the ghost
    #: (ghost/internal/tasks/browser.go). `None` because there is no scan
    #: FILE: the verdict is `credsession.judge`'s and it is filed onto the
    #: account by `credaccounts.record_result`. Both browser kinds are
    #: declared once in `app/browserkinds.py`, which is also where their
    #: ROE impact comes from -- a kind missing from IMPACT is a kind the
    #: ceiling cannot refuse, so the two maps are kept in step there.
    "browser_record": None,
    "browser_replay": None,
    #: One secret finding's credential, checked against its issuer by the
    #: allow-listed GET-only validator (app/secretvalidate.py). `None`:
    #: no scan file, the verdict is filed onto `finding_secrets` by
    #: `secretvalidate.apply_result` in `submit_result`. Queued ONLY by
    #: `POST /api/vulns/{id}/secret/validate` -- see OWN_ROUTE_KINDS.
    "secret_validate": None,
    #: Fetch a repository's objects and send them home (app/repos/). Queued
    #: ONLY from the repository -- see OWN_ROUTE_KINDS.
    "repo_pull": None,
    "install": None,
    "shell": None,
}


# --------------------------------------------------------------- shapes
class AgentOut(BaseModel):
    id: int
    project_code: str
    name: str
    status: str
    platform: str | None = None
    arch: str | None = None
    version: str | None = None
    hostname: str | None = None
    privileged: bool = False
    #: Whether this Ghost will carry proxied streams. Off unless
    #: somebody turned it on; see docs/ghost-proxy.md.
    proxy_enabled: bool = False
    #: Whether its tunnel is up RIGHT NOW, in this process. Not
    #: stored anywhere -- a tunnel is only true while its socket is.
    proxy_connected: bool = False
    #: The Ghost's own switch (`--proxy` / `GHOST_PROXY`), as it last
    #: reported it. None: it has never said -- a build older than the
    #: tunnel client, which will not dial whatever Oddjob says. This is
    #: what explains a `proxy_connected` that stays false.
    proxy_allowed: bool | None = None
    tools: dict = {}
    #: Reported by the agent about itself, not observed here.
    outbound_ip: str | None = None
    #: Where that address is, looked up against local MaxMind
    #: databases. None when geolocation is off, no database is
    #: installed, or the address is private — all ordinary.
    geo: dict | None = None
    #: And how it found it, because a container's private address and
    #: a real egress address are the same shape.
    outbound_ip_source: str | None = None
    outbound_ip_note: str | None = None
    #: Whether its IPv6 works, proven by a connection. None: the build is
    #: too old to say, and it gets no IPv6-only work.
    ipv6_ok: bool | None = None
    outbound_ipv6: str | None = None
    ipv6_note: str | None = None
    #: What `outbound_ip` is CALLED, from a PUBLIC resolver -- the
    #: agent asks 8.8.8.8, not its own, because its own answers about
    #: its own network and this server's answers about a third one.
    public_name: str | None = None
    #: Why there is none: no PTR, not a public address, or the
    #: resolver was unreachable. The last is not the first.
    public_name_note: str | None = None
    #: Whether this host can hold a port below 1024, and whether the
    #: agent could find out. Both, because "no" and "could not tell"
    #: are different and only one of them is worth warning about.
    #: False when the ghost says it cannot bind below 1024. NULL
    #: means it has not told us, which is not the same -- warning on
    #: NULL would warn about ghosts that are fine.
    can_bind_privileged: bool | None = None
    bind_note: str | None = None
    #: Whether this Ghost will open an interactive login shell on its
    #: own box. NULL means it has not said (a build older than the
    #: feature); the UI offers the terminal only on True, so a Ghost
    #: that cannot serve one is not offered one that never connects.
    host_shell: bool | None = None
    interfaces: list[str] = []
    #: The OS of the machine underneath, where it differs from
    #: `platform`. Null when undetermined — never defaulted to the
    #: binary's own platform, which is the bug this answers.
    host_platform: str | None = None
    host_platform_source: str | None = None
    container: str | None = None
    call_in_url: str | None = None
    last_seen: datetime | None = None
    last_ip: str | None = None
    queued_tasks: int = 0
    #: Tasks actually in flight, as distinct from waiting. An operator
    #: watching a scan wants to know something is happening, and
    #: "queued" does not say that.
    running_tasks: int = 0
    #: Finished successfully.
    completed_tasks: int = 0
    #: Finished and did not. Reported alongside, because an agent that
    #: has completed nothing and failed forty is broken, and a column
    #: showing only successes would render it as merely idle.
    failed_tasks: int = 0
    #: What this agent decided its host can run at once, and why.
    #: None until it has told us.
    capacity: int | None = None
    #: Set only once the ghost has CONFIRMED it stopped. A killed ghost
    #: whose host was off never confirms, and the difference between
    #: "killed" and "killed and gone" is the difference between an
    #: engagement that is finished and one with a privileged process
    #: still sitting on somebody's machine.
    retired_at: datetime | None = None
    retired_reason: str | None = None
    #: {removed, kept, failed}. `failed` is cleanup still owed by hand.
    retired_cleanup: dict | None = None
    #: Process starts, by the ghost's per-process boot id. A ghost in
    #: an OOM crash loop re-registers within seconds and otherwise
    #: looks merely online; a climbing count is what gives it away.
    boot_count: int = 0
    last_boot_at: datetime | None = None
    #: Starts that followed an unclean stop, and the ghost's own account
    #: of the latest one (memory, limit, what was in flight). None when
    #: the last start followed a clean stop, or from a build too old to
    #: say -- which is not "it is fine".
    unclean_exits: int = 0
    last_exit: str | None = None
    #: Tasks it reported as interrupted by its own stop. Requeued
    #: without spending an attempt; see MAX_INTERRUPTIONS.
    interrupted_tasks: int = 0
    last_interrupted_at: datetime | None = None
    capacity_reason: str | None = None
    #: Live pressure fractions in [0,1]. -1 means unmeasurable.
    cpu_idle: float | None = None
    mem_free: float | None = None
    disk_free: float | None = None
    #: Recent readings for charts: [{"t":..., "cpu":..., "mem":..., "disk":...}]
    pressure_history: list[dict] = []
    #: The last heartbeat's dispatch decision: what the agent said
    #: (`ready`, `slots_free`, `unaffordable`), how many slots the
    #: server read that as, how many tasks it handed over, and the
    #: pooled candidates it passed over by reason. `why_idle` is set
    #: when it handed over nothing. None until the agent next beats.
    last_dispatch: dict | None = None
    #: {tool: why} for everything this agent tried to install and could
    #: not. Work needing one of these is not sent here.
    missing_tools: dict[str, str] = {}
    #: Task kinds this agent cannot run, derived from the above. The
    #: useful form: an operator cares that it cannot do `nuclei`, not
    #: that it lacks a binary of that name. Also lists kinds its build
    #: has no runner for -- see `runner_kinds`.
    cannot_run: list[str] = []
    #: The kinds this ghost's build says it has a runner for. None from
    #: a build too old to say, which is "unknown", not "none".
    runner_kinds: list[str] | None = None
    #: The effective limit: the operator's per-ghost override if there
    #: is one, otherwise the agent's own assessment, then the project's
    #: ceiling on top of either. What the dispatcher will honour.
    max_parallel: int = 1
    #: The operator's number for this one ghost, or null when the agent
    #: is deciding. Reported separately from `max_parallel` so the UI
    #: can show the control's state rather than the result -- those
    #: differ whenever the project ceiling is the binding one, and a
    #: box showing 5 when somebody typed 8 is how a control stops
    #: being trusted.
    parallel_override: int | None = None
    #: What is executing right now, so the fleet table can show the
    #: work rather than only a count of it.
    running: list[dict] = []
    connection_mode: str = "callback"
    target_os: str | None = None
    #: Whether the agent has completed the identity exchange. Until it
    #: has, it is enrolled but has never connected.
    priority: int = 100
    regions: list[str] = []
    #: Empty means this ghost takes work anywhere, which is default.
    scan_countries: list[str] = []
    has_identity: bool = False
    #: Whether its payload is encrypted end to end. False means results
    #: reach us protected only by whatever TLS is in between — an agent
    #: enrolled before sealing existed. Surfaced because an operator
    #: cannot otherwise tell, and "this one reports a client's findings
    #: in the clear" is not a thing to leave invisible.
    sealed: bool = False
    enrolled_pending: bool = False
    #: Whether this ghost is shipping its log back right now.
    debug: bool = False
    created_at: datetime | None = None
    #: Set only for a Ghost Oddjob provisioned in the cloud; a
    #: hand-deployed one has no account and every cloud_* is null.
    cloud_account_id: int | None = None
    #: True for a Ghost the autoscaler launched, false for one provisioned by
    #: hand (the "Deploy with AWS" button) or enrolled manually. Lets the fleet
    #: tell "AWS Autoscale" from a plain "AWS" deploy, so a fleet that is part
    #: hand-seeded and part autoscaled reads correctly rather than looking like
    #: it blew past the autoscale ceiling.
    autoscaled: bool = False
    cloud_instance_id: str | None = None
    cloud_region: str | None = None
    #: aws, digitalocean, gcp or azure; null for a hand-deployed Ghost.
    cloud_provider: str | None = None
    #: provisioning | running | cycling | error | terminating | terminated
    cloud_state: str | None = None
    cloud_note: str | None = None
    #: Elastic IP allocation ids EC2 would not release; the sweep retries.
    cloud_eip_leaked: list[str] = []
    cloud_ip_cycled_at: datetime | None = None
    cloud_ip_cycles: int = 0
    #: Whether an Elastic IP is bound. False on a live cloud Ghost means it
    #: is on its instance's auto-assigned public IP (the region's quota was
    #: full) and rotation will try to allocate one; null off the cloud.
    cloud_has_eip: bool | None = None
    #: Scheduled IP cycles failed in a row (rotation backs off on them),
    #: and when the last one failed.
    cloud_cycle_failures: int = 0
    cloud_cycle_failed_at: datetime | None = None
    #: Set on a cloud Ghost still awaiting first contact well after launch
    #: (cloudaws.NEVER_CONNECTED_AFTER): it is almost certainly never going
    #: to connect, and says what to check. Null otherwise.
    cloud_hint: str | None = None
    #: Whether an operator has told this Ghost to stop accepting work.
    #: True means it stays online and finishes what it holds but is
    #: handed nothing new until resumed. Separate from `status`, which
    #: still reads `online`: a paused Ghost is reachable and healthy, it
    #: is just parked, and flattening the two would hide one in the other.
    paused: bool = False
    #: When it was paused, for a "paused 10m ago" tooltip. Null unless
    #: `paused` is true.
    paused_at: datetime | None = None
    #: The decoy "Welcome to Oddjob" page: whether this Ghost serves it,
    #: and on which port. On by default at 9443 so a subdomain takeover of
    #: a freshly-acquired address can be proved the moment it happens.
    welcome_enabled: bool = True
    welcome_port: int = 9443
    #: Whether this Ghost's egress IP is ON HOLD — forbidden from rotating.
    #: Set automatically when a subdomain takeover is confirmed so the
    #: evidence is not moved out from under the finding; cleared only by an
    #: operator. `ip_hold_reason` says why, for the tooltip and the banner.
    ip_hold: bool = False
    ip_hold_at: datetime | None = None
    ip_hold_reason: str | None = None
    #: Hosts currently refusing this Ghost (open, within the cooldown):
    #: [{host, waf, status, evidence, hits, first_seen, last_seen}].
    #: Only filled on the fleet list, which loads them in one query.
    active_blocks: list[dict] = []


class AgentEnrolled(BaseModel):
    """Returned once, at enrollment. None of this is recoverable later."""
    agent: AgentOut
    callback_key: str = Field(description="Give this to Ghost. It authenticates "
                                          "the agent to the server.")
    call_in_key: str = Field(description="Ghost requires this on inbound calls, "
                                         "so the agent can tell the server from "
                                         "anyone else who finds the port.")
    enroll_token: str = Field(
        description="One-time. The agent exchanges it for an identity on "
                    "first run and it is burned.")
    enroll_expires_at: datetime = Field(
        description="After this the token is refused and the agent must be "
                    "enrolled again.")
    server_public_key: str = Field(
        description="This Oddjob's Ed25519 public key. The agent pins it, so "
                    "it will only ever take tasking from this instance.")


class EnrollIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    notes: str | None = None
    connection_mode: str = Field(
        "callback",
        description="callback (the agent dials out; works from inside a "
                    "client network with nothing exposed) or call_in (the "
                    "server reaches the agent)")
    target_os: str | None = Field(
        None, description="linux | darwin | windows — which binary and "
                          "install snippet to hand the operator")


class IPv6In(BaseModel):
    """What a Ghost found out about its own IPv6. All None from a build
    too old to look. Cut to fit, not refused: a refusal would lose the beat."""
    ipv6_ok: bool | None = None
    outbound_ipv6: str | None = None
    ipv6_note: str | None = None

    def store(self, a: Agent) -> None:
        """Only what changed: a quiet beat writes nothing."""
        for k in ("ipv6_ok", "outbound_ipv6", "ipv6_note"):
            v = getattr(self, k)
            if isinstance(v, str):
                v = v[:45 if k == "outbound_ipv6" else 600] or None
            if getattr(a, k) != v:
                setattr(a, k, v)


class RegisterIn(IPv6In):
    """What Ghost reports about itself when it connects."""
    platform: str | None = None
    arch: str | None = None
    version: str | None = None
    hostname: str | None = None
    privileged: bool = False
    tools: dict[str, str] = {}
    #: Tools this host could not get, and why. Used to stop sending it
    #: work that needs them.
    missing_tools: dict[str, str] = {}
    #: The task kinds this build has a runner for. None from a ghost
    #: too old to send it -- stored as NULL, read as "unknown".
    runner_kinds: list[str] | None = None
    outbound_ip: str | None = None
    #: How the agent arrived at `outbound_ip`. Not validated against a
    #: list here: a newer Ghost that learns a seventh way of finding
    #: its address should be able to say so, and a label this server
    #: does not recognise is still more use than silence.
    outbound_ip_source: str | None = Field(None, max_length=32)
    outbound_ip_note: str | None = None
    #: What `outbound_ip` is CALLED, from a PUBLIC resolver -- the
    #: agent asks 8.8.8.8, not its own, because its own answers about
    #: its own network and this server's answers about a third one.
    public_name: str | None = Field(None, max_length=253)
    #: Why there is none: no PTR, not a public address, or the
    #: resolver was unreachable. The last is not the first.
    public_name_note: str | None = Field(None, max_length=300)
    #: Whether this host can hold a port below 1024, and whether the
    #: agent could find out. Both, because "no" and "could not tell"
    #: are different and only one is worth warning about.
    can_bind_privileged: bool | None = None
    can_bind_privileged_known: bool | None = None
    bind_note: str | None = Field(None, max_length=300)
    interfaces: list[str] = []
    #: The OS underneath, where it differs from `platform`. Omitted by
    #: an older Ghost and by a newer one that could not tell.
    host_platform: str | None = Field(None, max_length=32)
    host_platform_source: str | None = None
    container: str | None = Field(None, max_length=32)
    call_in_url: str | None = None
    #: A random id per ghost PROCESS. A change is a restart; the same id
    #: again is the second registration of one start. None from a build
    #: too old to send it, which counts nothing.
    boot_id: str | None = Field(None, max_length=64)
    #: How the previous process ended, in the ghost's words; empty when
    #: it stopped cleanly.
    last_exit: str | None = Field(None, max_length=2000)


class AgentPatch(BaseModel):
    name: str | None = None
    #: What this one ghost may run at once, overriding its own
    #: assessment. 0 clears the override and hands the decision back to
    #: the agent -- an explicit value, because `null` in a PATCH body
    #: already means "not supplied" and there would otherwise be no way
    #: to undo this from the UI.
    parallel_override: int | None = Field(None, ge=0, le=64)
    #: Lower runs first when the project is in primary mode.
    priority: int | None = Field(None, ge=0, le=10000)
    #: Comma-separated region labels, for geo routing.
    regions: str | None = None
    #: ISO 3166-1 alpha-2 codes whose targets this ghost will accept.
    #: `[]` clears the restriction and means "anywhere", which is the
    #: default; None leaves it unchanged.
    #:
    #: Not `regions` above. Those are operator-declared labels matched
    #: as strings; this is checked against the country MaxMind
    #: resolved the target's address to.
    scan_countries: list[str] | None = None
    notes: str | None = None
    #: Turn the agent's own log on or off. It takes effect on the
    #: ghost's next heartbeat rather than immediately, which is
    #: seconds, not minutes.
    debug: bool | None = None
    #: Ports this ghost should hold open for callbacks.
    #:
    #: DECLARATIVE: the list is the configuration, so saving `[80]`
    #: after `[80, 443]` stops 443. `None` is "no opinion" and leaves
    #: that protocol alone -- which is what an older client sending
    #: neither field means, and the difference matters: reading a
    #: missing field as `[]` would have every existing client close
    #: every listener on the next name change.
    listen_tcp: list[int] | None = None
    listen_udp: list[int] | None = None
    #: The decoy "Welcome to Oddjob" page. On by default; turn it off per
    #: Ghost, or move it off 9443 where that port is already in use. Takes
    #: effect on the Ghost's next register (seconds). None leaves each
    #: unchanged, so an older client sending neither keeps what it has.
    welcome_enabled: bool | None = None
    welcome_port: int | None = Field(None, ge=1, le=65535)


class RoutingIn(BaseModel):
    mode: str | None = Field(None, description="mesh | primary | geo")
    #: Per-kind ceilings, PER GHOST, merged into what is set: {kind: n}
    #: sets one, {kind: 0} removes it, kinds not named are left alone.
    #: Merged rather than replaced so that setting one kind's limit
    #: does not need the others restated (and cannot race them away).
    kind_limits: dict[str, int] | None = Field(
        None, description="{kind: max running at once on one ghost}; "
                          "0 removes that kind's limit")
    #: How many tasks one agent may run at once on this engagement.
    #: A ceiling: the agent's own assessment of its host still applies
    #: and the lower of the two wins.
    #: 0 is unlimited -- the agent's own assessment of its host decides.
    max_parallel: int | None = Field(None, ge=0, le=64)
    #: ISO 3166-1 alpha-2 codes this engagement may test. `[]` clears
    #: the restriction; None leaves it alone. The two are different
    #: and a PATCH-shaped body has to tell them apart -- "send no
    #: countries" must not be the same request as "allow nowhere".
    scan_countries: list[str] | None = None


class RoutingOut(BaseModel):
    mode: str
    #: Empty means everywhere, which is the default.
    scan_countries: list[str] = []
    #: Whether the country gate can work at all. False when
    #: geolocation is off or no GeoLite2 database is on disk -- the UI
    #: disables the control rather than offering one that silently
    #: does nothing. See app/countrygate.py.
    geoip_available: bool = False
    #: In primary mode, who is actually serving right now. Derived from
    #: live heartbeats, so this is an observation and not a setting.
    current_primary: int | None = None
    current_primary_name: str | None = None
    eligible: int = 0
    unassigned_tasks: int = 0
    #: What the fleet is actually getting through, and what it is
    #: doing right now.
    #:
    #: A queue depth on its own cannot answer "is anything happening".
    #: 416 queued beside 8 running reads as stalled -- and on a fleet
    #: finishing 377 tasks an hour, with a median task of 25 seconds,
    #: the rows churn too fast to see. An operator watching that
    #: reasonably concluded no ghost was taking work. These two
    #: numbers are the difference between a number and a direction.
    running_tasks: int = 0
    completed_last_hour: int = 0
    #: The engagement's ceiling on simultaneous tasks per agent.
    max_parallel: int = 5
    #: Per-kind ceilings per ghost, {kind: n}. Empty is none.
    kind_limits: dict[str, int] = {}


class TaskIn(BaseModel):
    kind: str
    args: dict = {}
    #: Override the importer. Normally derived from `kind`.
    import_as: str | None = None
    #: For a project routing by region: where this work must run from.
    region: str | None = None
    #: Where this task sits in its project's queue: critical, high,
    #: normal or low. None means normal. The assistant queues at
    #: PRIORITY_INTERACTIVE (high) so a request an operator is sitting
    #: and waiting on overtakes the scan backlog — the same jump a
    #: replay gets, and it still only reorders within one project's own
    #: queue, past every gate at dispatch. See `taskqueue.parse_priority`
    #: for why an integer is still accepted.
    priority: str | int | None = Field(
        None, description="critical | high | normal | low (default normal)")

    @field_validator("priority")
    @classmethod
    def _band(cls, v):
        return parse_priority(v)


class TaskOut(BaseModel):
    id: int
    #: Null while the task is in the project pool waiting for the
    #: routing policy to pick an agent.
    agent_id: int | None
    project_code: str
    kind: str
    args: dict = {}
    status: str
    summary: str | None = None
    exit_code: int | None = None
    error: str | None = None
    region: str | None = None
    import_as: str | None = None
    import_result: dict | None = None
    #: Its output is withheld from read-only users and models (app/redact.py).
    sensitive: bool = False
    #: Stated on its own so it survives when `import_result` is withheld.
    needs_decision: bool = False

    @model_validator(mode="after")
    def _awaits_decision(self):
        if self.import_result:
            self.needs_decision = bool(self.import_result.get("needs_decision"))
        return self
    #: Where it sits in the queue, as stored: 200 critical, 100 high
    #: (interactive), 0 normal, -100 low. Kept a number because the MCP
    #: server and the suites read it as one; `priority_level` is the
    #: name.
    priority: int = 0
    priority_level: str = "normal"
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    #: Set at queue time when no ghost that could take this task can
    #: run its kind -- queued anyway, but nothing will take it yet.
    warning: str | None = None
    #: When an operator asked for this running task to be stopped, and
    #: when its ghost said it had heard. See CANCEL_ACK_GRACE.
    cancel_requested_at: datetime | None = None
    cancel_acked_at: datetime | None = None


class ResultIn(BaseModel):
    #: `cancelled` is a ghost reporting that it stopped this task because
    #: an operator asked it to (the heartbeat's `cancel` list). Its
    #: partial output is kept and NOT imported, and nothing about it is
    #: retried or counted against the task or the ghost.
    status: str = Field(description="done | failed | cancelled")
    output: str | None = None
    stderr: str | None = None
    summary: str | None = None
    exit_code: int | None = None
    error: str | None = None
    #: How much of the ghost this run used. Optional and new: an agent
    #: that predates reporting it sends nothing, and a result must never
    #: be rejected over a missing measurement. Stored on its own table,
    #: not on the task, because it describes the fleet's machinery rather
    #: than the client's estate.
    resource: dict | None = Field(
        default=None,
        description="How much of the ghost this run used: cpu_seconds, "
                    "mem_peak_bytes, net_bytes, duration_seconds")
    #: A child scanner that ended on a signal rather than exiting: its
    #: number, and whether the ghost's cgroup counted an OOM kill during
    #: the run (or it was a SIGKILL with no counter to say otherwise).
    #: Both optional and new; an older ghost sends neither and is
    #: treated exactly as before. An `oom` failure is requeued without
    #: spending an attempt -- see MAX_OOM_KILLS.
    killed_signal: int | None = None
    oom: bool | None = None


def _tools(raw: str | None) -> dict:
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def _jdict(raw: str | None) -> dict[str, str]:
    """A stored JSON object, or an empty one."""
    try:
        v = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    return {str(k): str(x) for k, x in v.items()} if isinstance(v, dict) else {}


def _jlist(raw: str | None) -> list[str]:
    """A stored JSON list, or an empty one. Separate from `_tools`
    because that falls back to a dict, and handing a dict to a field
    typed as a list fails somewhere less obvious than here."""
    try:
        v = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [str(x) for x in v] if isinstance(v, list) else []


def _json_or_none(raw: str | None) -> dict | None:
    """Stored JSON, or None. A malformed blob reads as absent rather
    than failing the whole agent list — one bad row must not take out
    the page an operator is using to find it."""
    if not raw:
        return None
    try:
        v = json.loads(raw)
        return v if isinstance(v, dict) else None
    except ValueError:
        return None


def _agent_out(a: Agent, code: str, queued: int = 0,
               running: int = 0, completed: int = 0,
               failed: int = 0, ceiling: int | None = None,
               running_rows: list[AgentTask] | None = None,
               blocks: list[dict] | None = None,
               listener_held: bool = False) -> AgentOut:
    """One agent, as the API reports it.

    `ceiling` is the project's limit. It used to default to 5, which is
    the same number `Project.ghost_max_parallel` defaults to and so
    looked harmless -- but four callers never passed it, and on a
    project that had changed its ceiling those responses reported an
    effective limit computed against a number the engagement does not
    use. None now means "not supplied", and the callers that have the
    project to hand pass it.
    """
    return AgentOut(
        id=a.id, project_code=code, name=a.name, status=a.status,
        platform=a.platform, arch=a.arch, version=a.version,
        hostname=a.hostname, privileged=a.privileged, tools=_tools(a.tools),
        proxy_enabled=bool(a.proxy_enabled),
        proxy_connected=proxyhub.hub.get(a.id) is not None,
        proxy_allowed=a.proxy_allowed,
        call_in_url=a.call_in_url, last_seen=a.last_seen, last_ip=a.last_ip,
        retired_at=a.retired_at, retired_reason=a.retired_reason,
        retired_cleanup=_json_or_none(a.retired_cleanup),
        boot_count=a.boot_count or 0, last_boot_at=a.last_boot_at,
        unclean_exits=a.unclean_exits or 0, last_exit=a.last_exit,
        interrupted_tasks=a.interrupted_tasks or 0,
        last_interrupted_at=a.last_interrupted_at,
        outbound_ip=a.outbound_ip, geo=_geo(a.outbound_ip),
        interfaces=_jlist(a.interfaces),
        outbound_ip_source=a.outbound_ip_source,
        outbound_ip_note=a.outbound_ip_note,
        ipv6_ok=a.ipv6_ok, outbound_ipv6=a.outbound_ipv6, ipv6_note=a.ipv6_note,
        public_name=a.public_name, public_name_note=a.public_name_note,
        can_bind_privileged=a.can_bind_privileged, bind_note=a.bind_note,
        host_shell=a.host_shell,
        host_platform=a.host_platform,
        host_platform_source=a.host_platform_source,
        container=a.container,
        queued_tasks=queued, running_tasks=running,
        completed_tasks=completed, failed_tasks=failed,
        capacity=a.capacity, capacity_reason=a.capacity_reason,
        cpu_idle=a.cpu_idle, mem_free=a.mem_free, disk_free=a.disk_free,
        pressure_history=(json.loads(a.pressure_history)
                          if a.pressure_history else []),
        last_dispatch=_json_or_none(a.last_dispatch),
        missing_tools=_jdict(a.missing_tools),
        # Both reasons: no tool on the host, or no runner in the
        # build. The second used to be invisible here, so a fleet of
        # old ghosts showed nothing wrong while failing every task of
        # a newer kind.
        #
        # `shell` is excluded from the runner test: it is a TASK_KINDS
        # member (for kind validation and import_as), but a Ghost does
        # NOT serve it through the task-runner registry -- an
        # interactive/jailed terminal is the host_shell subsystem
        # (ReconcileHostShells / ReconcileJailShells), so a Ghost never
        # lists `shell` in `runner_kinds`. Leaving it in the test marked
        # every Ghost new enough to report its runners as "cannot run
        # shell" while one too old to report (runner_kinds NULL, read as
        # yes) looked fine -- backwards. Shell capability is host_shell:
        # in cannot_run only when the Ghost has explicitly turned it off
        # (GHOST_HOST_SHELL=0). None (not yet reported) is left out, as
        # the old-ghost path already did.
        cannot_run=sorted({k for k in KIND_TOOL if not _has_tool(a, k)}
                          | {k for k in TASK_KINDS
                             if k != "shell" and not _has_runner(a, k)}
                          | ({"shell"} if a.host_shell is False else set())),
        runner_kinds=(_jlist(a.runner_kinds)
                      if a.runner_kinds is not None else None),
        # The lower of the two, which is what the dispatcher honours.
        # Shown rather than left to be worked out from two numbers in
        # different places.
        max_parallel=effective_parallel(a, ceiling if ceiling else NO_CEILING),
        parallel_override=a.parallel_override,
        running=[{"id": t.id, "kind": t.kind,
                  "subject": _listed_subject(t),
                  "started_at": t.started_at.isoformat() if t.started_at else None}
                 for t in (running_rows or [])],
        connection_mode=a.connection_mode, target_os=a.target_os,
        priority=a.priority, regions=sorted(_regions_of(a)),
        scan_countries=sorted(countrygate.parse(a.scan_countries)),
        has_identity=bool(a.public_key),
        sealed=bool(a.kex_public_key),
        # Enrolled, token still good, never connected. Distinct from
        # "offline", which means it connected once and then stopped.
        enrolled_pending=bool(a.enroll_token_hash) and not a.public_key,
        debug=bool(a.debug),
        created_at=a.created_at,
        cloud_account_id=a.cloud_account_id,
        autoscaled=bool(a.autoscaled),
        cloud_instance_id=a.cloud_instance_id,
        cloud_region=a.cloud_region, cloud_state=a.cloud_state,
        cloud_provider=(a.cloud_provider or "aws") if a.cloud_account_id else None,
        cloud_note="; ".join(filter(None, [a.cloud_note, a.cloud_setup_note])) or None,
        cloud_eip_leaked=[x for x in (a.cloud_eip_leaked or "").split(",") if x],
        cloud_ip_cycled_at=a.cloud_ip_cycled_at,
        cloud_ip_cycles=a.cloud_ip_cycles or 0,
        cloud_has_eip=(bool(a.cloud_eip_alloc_id)
                       if a.cloud_account_id is not None else None),
        cloud_cycle_failures=a.cloud_cycle_failures or 0,
        cloud_cycle_failed_at=a.cloud_cycle_failed_at,
        cloud_hint=cloudaws.cloud_hint(a),
        paused=a.paused_at is not None, paused_at=a.paused_at,
        welcome_enabled=bool(a.welcome_enabled),
        welcome_port=a.welcome_port or 9443,
        # The hold is true for EITHER a persistent hold written to the row
        # (manual, or a confirmed subdomain takeover) OR a live C2 listener
        # computed by the caller. A manual/takeover reason wins the tooltip
        # when both are in play; a listener-only hold says so. The listener
        # half is never written, so it lifts the moment the listener closes
        # and clearing the manual hold cannot touch it.
        ip_hold=a.ip_hold_at is not None or listener_held,
        ip_hold_at=a.ip_hold_at,
        ip_hold_reason=(a.ip_hold_reason if a.ip_hold_at is not None
                        else "C2 listener open" if listener_held else None),
        active_blocks=blocks or [])


async def _operator(session: AsyncSession, user: User, pr: Project) -> bool:
    """Whether this caller may read what a signed-in task said."""
    role = await effective_role(session, user, pr.id)
    return role is not None and ROLE_ORDER[role] >= ROLE_ORDER["user"]


def _served[Row: BaseModel](row: Row, operator: bool) -> Row:
    """The one way a task row leaves this module: a caller who is not an
    operator gets nothing that a task sent with credentials said."""
    if operator or not row.sensitive:
        return row
    return type(row)(**redact.hide(row.model_dump()))


def _task_out(t: AgentTask, code: str, operator: bool = True) -> TaskOut:
    def j(v):
        try:
            return json.loads(v) if v else None
        except ValueError:
            return None
    replay = t.kind == browserkinds.REPLAY
    # Said while it waits too; a finished one has it in its summary.
    waiting = (loginguess.left_out(t.kind, j(t.args))
               if t.kind == "nmap" and not (t.summary or t.error) else None)
    return _served(TaskOut(
        id=t.id, agent_id=t.agent_id, project_code=code, kind=t.kind,
        args=redact.args(browserkinds.task_args(t.kind, j(t.args) or {})),
        status=t.status,
        summary=(browserkinds.task_note(t.status, t.summary) if replay
                 else t.summary or waiting),
        exit_code=t.exit_code,
        error=(browserkinds.task_note(t.status, t.error) if replay
               else t.error),
        region=t.region,
        import_as=t.import_as, priority=t.priority,
        priority_level=level_name(t.priority),
        import_result=j(t.import_result),
        sensitive=redact.sensitive(t.kind, t.args), created_at=t.created_at,
        started_at=t.started_at, finished_at=t.finished_at,
        cancel_requested_at=t.cancel_requested_at,
        cancel_acked_at=t.cancel_acked_at), operator)


def _stale(a: Agent, in_flight: int = 0) -> str:
    """Offline is an observation, disabled is a decision, busy is neither.

    `busy` is "connected and working". Agents now beat throughout a
    scan, so this is observed rather than inferred — but the inference
    is kept as the fallback, because it is also what covers an agent
    whose beats are being dropped mid-scan. Before either existed, a
    scan lasting longer than OFFLINE_AFTER made a perfectly healthy
    agent read as offline: wrong on the screen, and worse in `primary`
    routing, where it looked like the primary had died and handed the
    engagement to a standby in the middle of its scan.

    A task claimed by this agent is itself evidence it is alive: it
    asked for it, and nothing else could have.

    That last sentence is true for ten minutes and a lie after an hour,
    which is what `lost` is for. The claim is evidence the agent WAS
    alive when it asked. Past LOST_AFTER with no beat since, the task
    it is holding stops being evidence of a working agent and becomes
    the wreckage of one, so `lost` is checked before `busy` rather than
    after it -- an agent that cannot be reached is not busy, whatever
    it is still holding.
    """
    if a.status == "disabled":
        return "disabled"
    seen = _aware(a.last_seen)
    if seen and (datetime.now(UTC) - seen) < OFFLINE_AFTER:
        return "online"
    # Only ever concluded from a beat that actually happened. An agent
    # enrolled and never started has no `last_seen` and is not lost --
    # it has not arrived yet, holds nothing, and there is nothing to
    # reap. Calling that one lost would light up the console for every
    # token an operator generated and had not yet used.
    if seen and (datetime.now(UTC) - seen) >= LOST_AFTER:
        return "lost"
    if in_flight > 0:
        return "busy"
    return "offline"


#: Statuses that mean the ghost is answering. `busy` is one of them:
#: it is "connected and working", not a degraded state.
_HEALTHY = ("online", "busy")
#: ...and the ones that mean it has stopped.
_DOWN = ("offline", "lost")


def announces_offline(was: str, now: str) -> bool:
    """Whether a status change is a ghost dying, worth saying once.

    Only on the way DOWN from a healthy state. `online -> offline ->
    lost` is one ghost dying, not two events: the second transition
    starts from `offline`, which is not healthy, so it says nothing.

    A ghost enrolled and never started is `offline` from birth and was
    never healthy, so it never announces -- otherwise every token an
    operator generated and did not use would report a death. The same
    rule keeps `disabled` quiet: somebody chose that, and a deliberate
    kill is announced by the retirement line instead.
    """
    return was in _HEALTHY and now in _DOWN


def announces_online(was: str, now: str) -> bool:
    """Whether a status change is a ghost answering again.

    The mirror of `announces_offline`, and it has to be a transition
    for the same reason: `a.status` is set to "online" on EVERY
    heartbeat, so anything keyed on the new value alone would post a
    line every thirty seconds for every healthy ghost in the fleet.

    `disabled` is not a down state here. A ghost that was killed and
    comes back is told to shut down, not welcomed back -- see the
    `register` handler, which answers it with `shutdown: True` before
    status is touched at all.
    """
    return was in _DOWN and now in _HEALTHY


REAP_EVERY = float(os.environ.get("ODDJOB_REAP_EVERY", "20"))  # seconds, per project
_reaped_at: dict[int, float] = {}


def _reap_due(project_id: int) -> bool:
    """Is it time to look for lost agents in this project again?"""
    now = time.monotonic()
    if now - _reaped_at.get(project_id, 0.0) < REAP_EVERY:
        return False
    _reaped_at[project_id] = now
    return True


async def reap_lost(session: AsyncSession, project_id: int,
                    except_agent: int | None = None) -> int:
    """Record what each agent now is, and put back the work of the dead.

    Both halves exist because of the same gap: an agent that has
    stopped answering cannot be the thing that notices it has stopped
    answering. `status` is a stored column, and the only two things
    that ever wrote a fresh value to it were the agent's own heartbeat
    and whoever last loaded the fleet table — so a dead agent's row
    kept whatever it said when it was last alive. Anything reading the
    database rather than the API saw `online` on a host six hours
    gone. This runs on every other agent's beat, so the fleet keeps
    its own records straight without anything scheduled.

    The other release path, in the heartbeat, only ever runs on the
    beat of the agent doing the holding. That is the right place to
    notice a task the agent itself has forgotten, and it is no place
    at all to notice a dead one: the condition for running it is a
    heartbeat, and the condition being handled is that there are no
    more heartbeats. Work held by a host that died was therefore held
    for good.

    So this one is driven by *other* agents' beats. It is cheap, it
    needs nothing scheduled, and it only fires in projects that still
    have something alive to do the work -- which is also the only case
    where requeueing achieves anything.

    Two clocks have to agree before anything moves:

    * the holder has been silent for LOST_AFTER, so it is not merely
      between beats, and
    * the task has been held for ABANDON_AFTER, which is the existing
      grace window and far longer than any result POST in flight.

    The second is the one that matters. Re-running a scan against a
    client's estate because a result was still on the wire is a real
    cost, and the ten minutes is there to make that impossible; a dead
    holder is not a reason to spend it. Posting a result sets
    `last_seen` too, so an agent that is quiet except for its results
    is never read as lost in the first place.
    """
    now = datetime.now(UTC)
    freed = 0
    # Walked from the agents, not from the held tasks. Going the other
    # way only ever reaches agents that happen to be holding something,
    # and `status` is exactly as wrong on a lost agent that is holding
    # nothing -- it is the agent the fleet table is lying about with no
    # work in flight to hint otherwise.
    agents = (await session.execute(
        select(Agent).where(Agent.project_id == project_id))).scalars().all()
    held: dict[int | None, list[AgentTask]] = {}
    for t in (await session.execute(
            select(AgentTask).where(
                AgentTask.project_id == project_id,
                AgentTask.status.in_(("claimed", "running"))))).scalars():
        held.setdefault(t.agent_id, []).append(t)

    # Cancels nobody acted on, closed out first and dropped from what
    # the loops below may requeue. This is the path for a ghost that is
    # OFFLINE with a cancel against its work: the holder's own beat is
    # the other path, and an offline holder does not beat. A task an
    # operator asked to stop must never be "rescued" back into the queue
    # by the dead-holder logic below -- it would run again.
    # A ghost's row before any of its tasks, the order its result handler
    # takes them in, and never waiting. One locked elsewhere is left alone for
    # this beat: its tasks, and its status.
    due = {
        t.agent_id for ts in held.values() for t in ts
        if t.kind == "nmap" and t.agent_id is not None and (
            _timing_out(t) or (
                (since := _aware(t.started_at)) is not None
                and (now - since).total_seconds()
                > 2 * nmaptimeout.limit(_task_args(t)) + 600))}
    busy: set[int] = set()
    if due:
        busy = due - set((await session.execute(
            select(Agent.id).where(Agent.id.in_(due))
            .with_for_update(key_share=True, skip_locked=True))).scalars())
        for agent_id in busy:
            held.pop(agent_id, None)

    await expire_cancels(session, [t for ts in held.values() for t in ts], now)

    # An nmap run far past its limit: an older ghost that was never told one, or
    # one that lost the task. Twice the limit, because a dual-stack task runs two.
    for ts in held.values():
        for t in list(ts):
            started = _aware(t.started_at)
            if (t.kind != "nmap" or t.status not in _IN_FLIGHT or started is None
                    or t.cancel_requested_at is not None):
                continue
            allowed = 2 * nmaptimeout.limit(_task_args(t)) + 600
            if (now - started).total_seconds() <= allowed:
                continue
            if not await _lock_if_free(session, t):
                continue
            # Read again under the lock: it may have been released and started
            # afresh since the list was loaded.
            started = _aware(t.started_at)
            if started is None or (now - started).total_seconds() <= (
                    2 * nmaptimeout.limit(_task_args(t)) + 600):
                continue
            if t.status in _IN_FLIGHT and t.cancel_requested_at is None:
                # Stopped first: a replacement beside a live scan doubles the
                # traffic. What it had comes back with the report.
                t.cancel_requested_at = now
                t.cancel_acked_at = None
                t.error = f"{TIMING_OUT}; stopping it on the ghost"
                freed += 1

    # A claim with no holder at all. The two release paths are both
    # driven by a heartbeat -- this one by another agent's, the
    # abandonment one in the handler by the HOLDER's -- so a claim
    # whose holder is gone before it can beat again (a crash between
    # claiming and starting, or a worker killed mid-request) is held
    # for good: no heartbeat ever comes to release it. One engagement
    # sat on exactly this shape for nineteen hours with four agents
    # beating every thirty seconds around it, because the query above
    # used to skip `agent_id IS NULL` and neither path could see it.
    #
    # Held here rather than in the loop below: there is no agent row
    # to walk out to, so "lost" does not apply -- the clock alone is
    # enough, with the same ABANDON_AFTER grace that keeps an in-flight
    # result POST from being raced into a duplicate run.
    for t in held.get(None, []):
        if t.cancel_requested_at is not None:
            continue        # see expire_cancels above: never requeued
        since = _aware(t.claimed_at or t.started_at)
        if since is None or (now - since) < ABANDON_AFTER:
            continue
        if await _stop_abandoned_signin(session, t, now):
            continue
        quiet = int((now - since).total_seconds() // 60)
        t.status = "queued"
        t.agent_id = None
        t.claimed_at = t.started_at = None
        t.error = (f"requeued after {quiet} minutes with no holder: the "
                   "claim was made but no agent is on record for it, so "
                   "nothing could finish it or release it")
        freed += 1

    #: Collected rather than announced inline: posting to Slack inside
    #: the loop would put a network round trip per agent in the middle
    #: of a heartbeat, and this runs on every beat of every agent.
    going_down: list[Agent] = []
    for a in agents:
        if a.id == except_agent or a.id in busy:
            continue
        # Without anything expire_cancels just closed out: it is not in
        # flight any more, and counting it would call the agent busy.
        mine = [t for t in held.get(a.id, []) if t.status in _IN_FLIGHT]
        state = _stale(a, len(mine))
        # Written down, not merely computed. `status` is a column that
        # something has to set, and the only thing that ever set it to
        # a fresh value was the agent's own heartbeat and whoever
        # happened to load the fleet table. An agent that stops beating
        # does neither, so the one row that should have changed was the
        # one row nothing would change: a host six hours dead still
        # read `online` to anything reading the database directly.
        if a.status != state:
            # Announced only on the way DOWN from a healthy state, and
            # only once. `online -> offline -> lost` is one ghost dying,
            # not two events: the second transition starts from
            # `offline`, which is not healthy, so it says nothing. An
            # agent enrolled and never started has no `last_seen` and
            # never was healthy, so it does not announce either --
            # otherwise every unused token would report a death.
            if announces_offline(a.status, state):
                going_down.append(a)
            a.status = state
        if state != "lost":
            continue
        for t in mine:
            if t.cancel_requested_at is not None:
                continue    # see expire_cancels above: never requeued
            since = _aware(t.started_at or t.claimed_at)
            if since is None or (now - since) < ABANDON_AFTER:
                continue
            if await _stop_abandoned_signin(session, t, now):
                continue
            seen = _aware(a.last_seen)
            quiet = int((now - seen).total_seconds() // 60) if seen else 0
            t.status = "queued"
            t.agent_id = None
            t.claimed_at = t.started_at = None
            t.error = (f"requeued: {a.name} stopped answering {quiet} "
                       f"minutes ago and was still holding this. It was not "
                       f"run to completion and nothing was imported from it.")
            freed += 1
    if freed:
        log.warning("requeued %d task(s) from lost agent(s) in project %d",
                    freed, project_id)
    # After the loop, and the Project is loaded only when there is
    # something to say -- this runs on every heartbeat of every agent,
    # and a row fetched per beat to usually announce nothing is a cost
    # paid for no reason.
    if going_down:
        pr = await session.get(Project, project_id)
        if pr is not None:
            now_ = datetime.now(UTC)
            for a in going_down:
                seen = _aware(a.last_seen)
                quiet = int((now_ - seen).total_seconds() // 60) if seen else None
                await slack.announce_ghost(
                    session, pr, slack.ghost_offline,
                    name=a.name, ip=a.outbound_ip, quiet_for=quiet or None)
    return freed


async def release_held(session: AsyncSession, a: Agent, why: str, *,
                       requeue: bool, now: datetime | None = None) -> dict[str, int]:
    """Settle the work a disabled Ghost is still holding. Does not commit.

    `reap_lost` never does this: a disabled Ghost is `disabled`, not `lost`,
    whatever its last beat says. So every path that disables one has to say
    what becomes of its work, and the sweep in `app/fleetsweep.py` catches
    what a path forgot.

    `requeue` is for a Ghost that died or was scaled away: nobody chose to
    stop its work, so it is put back exactly as a lost Ghost's is. False is
    for one a person stopped. Either way a cancelled task stays cancelled, a
    sign-in is never tried again by itself, and a replay never moves to
    another address. Only claimed and running work: a queued task a person
    addressed to this Ghost is theirs to cancel or unpin.
    """
    now = now or datetime.now(UTC)
    out = {"requeued": 0, "closed": 0}
    for t in (await session.execute(
            select(AgentTask).where(AgentTask.agent_id == a.id,
                                    AgentTask.status.in_(_IN_FLIGHT))
            .order_by(AgentTask.id)
            # Skipped, not waited for: whoever holds the row is settling it,
            # and the sweep looks again.
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True))).scalars():
        if requeue and _timing_out(t):
            t.cancel_requested_at = t.cancel_acked_at = None
            t.output = None
            await _requeue_rest(session, t, set(), now, "its ghost is gone")
            out["requeued"] += 1
            continue
        if t.cancel_requested_at is not None and not _timing_out(t):
            t.status = "cancelled"
            t.finished_at = now
            t.error = CANCEL_UNACKED
        elif requeue and t.kind not in NO_REQUEUE_KINDS and not _staged_signin(t):
            t.status = "queued"
            t.agent_id = None
            t.claimed_at = t.started_at = None
            t.error = (f"requeued: {why}. It was not run to completion and "
                       f"nothing was imported from it.")
            out["requeued"] += 1
            continue
        else:
            await _discard_signin(session, t)
            t.status = "failed"
            t.finished_at = now
            t.cancel_requested_at = t.cancel_acked_at = None
            t.error = (f"closed: {why}. Its credential is refused, so no "
                       f"result could have arrived; restart it by hand to "
                       f"run it again.")
        out["closed"] += 1
        if t.kind == secretvalidate.KIND:
            # The finding must not read `pending` for ever.
            try:
                async with session.begin_nested():
                    await secretvalidate.apply_failure(session, t)
            except Exception:                        # noqa: BLE001
                log.exception("secret validation failure for task %s", t.id)
    if out["requeued"] or out["closed"]:
        log.warning("%s was disabled holding work: %d requeued, %d closed",
                    a.name, out["requeued"], out["closed"])
    return out


#: How much of the queue one poll will look at. Bounded because a
#: project can hold thousands of queued tasks and this runs on every
#: beat of every agent.
DISPATCH_WINDOW = 100


#: The bands live in `app/taskqueue.py`; re-exported because web.py,
#: the assistant and the PoC worker import them from here.
#:
#: PRIORITY_INTERACTIVE is work an operator is sitting and waiting
#: for, which jumps the backlog: a replay, a PoC, a task the assistant
#: queued. It is the HIGH band, and was the number 100 before the bands
#: had names -- so a user who marks something critical overtakes even
#: that, which is what "critical" is for.
#:
#: It is deliberately NOT a capacity override. A queue-jumping task
#: still waits for a free slot, still goes through the scope gate at
#: dispatch and still counts against the project's parallelism — it
#: overtakes the backlog, it does not get its own lane past the
#: controls.
PRIORITY_INTERACTIVE = PRIORITY_HIGH

#: "Launch now" (`POST /tasks/{id}/launch`): the next thing that ghost
#: is handed, slot or no slot. Defined with the bands in
#: `app/taskqueue.py` (above critical) and imported above.

#: Kinds an operator sits and waits on. Addressed to a ghost at the
#: interactive band, one of these is handed over even when every slot
#: is taken -- see `_express`.
INTERACTIVE_KINDS = frozenset({"replay"})

#: At most this many express tasks handed to one ghost per beat, over
#: and above its slots. Bounded so a script replaying five hundred
#: requests cannot use the express lane to run five hundred at once.
EXPRESS_PER_BEAT = 4


def _express(t: AgentTask) -> bool:
    """Is this addressed task handed over whether or not a slot is free?

    Two cases. A replay at the interactive band: one HTTP request,
    seconds of work and no memory to speak of, that somebody is staring
    at a dialog waiting for. Priority alone put it at the head of the
    queue but it still waited for a SLOT, and on a fleet at
    `--parallel 2` with both slots holding twenty-minute amass runs the
    head of the queue is twenty minutes away. And a task an operator
    pressed "launch now" on, which says the same thing in so many words.

    Not an override of the ghost's own memory veto (see `heartbeat`),
    of the scope gate, or of the heavy cap -- only of the slot count.
    """
    p = t.priority or 0
    return p >= PRIORITY_LAUNCH or (t.kind in INTERACTIVE_KINDS
                                    and p >= PRIORITY_INTERACTIVE)


def _express_sql():
    """`_express` as a WHERE clause, for the cheap "any waiting?" test."""
    return or_(AgentTask.priority >= PRIORITY_LAUNCH,
               and_(AgentTask.kind.in_(tuple(INTERACTIVE_KINDS)),
                    AgentTask.priority >= PRIORITY_INTERACTIVE))


def _next_up(*where) -> object:
    """The next slice of the queue, taking each kind in turn.

    Oldest-first within a kind, round-robin across kinds: every kind's
    oldest task, then every kind's second, and so on. A single large
    batch therefore delays the other kinds rather than excluding them.

    **Priority outranks both**, and has to outrank them in two places
    rather than one. The window below reads DISPATCH_WINDOW rows, so
    ordering only the final result would be no use at all: a task
    sitting at position 3,000 of its own kind is not in the window to
    be re-ordered. So the row number within a kind is computed per
    band — which puts a jumping task at rn=1 for its kind, inside the
    window — and the outer ordering then puts its band ahead of every
    other kind's rn=1 as well. Either one alone leaves a case where the
    jump silently does not happen.

    Straight `ORDER BY id` was not merely unfair, it was invisible.
    Only DISPATCH_WINDOW rows are read, so a batch bigger than the
    window is not "ahead in the queue" -- it IS the queue, and nothing
    behind it can be seen at all until most of it has drained. A
    thousand crawls were queued ahead of nine hundred version scans
    and the scans did not run once in four hours; they were never
    looked at, and no amount of waiting for a free slot would have
    helped, because the slots were free. Widening the window would
    only have moved the number at which this happens again.

    Age still orders everything within a kind, so nothing overtakes
    work of its own type.

    The operator's own ordering sits between the two: a task moved by
    hand (`queue_pos`) is placed within its band ahead of or behind the
    fair middle, and the ranking is `taskqueue.order_of`, shared with
    every listing so the order on the screen is the order it runs in.
    """
    # Before the window: tasks _claim would refuse must not fill it.
    r = taskqueue.ranked(*where, missionctx.not_orphaned())
    return (select(AgentTask)
            .join(r, AgentTask.id == r.c.id)
            .order_by(*taskqueue.order_of(r))
            .limit(DISPATCH_WINDOW))


async def _claim(session: AsyncSession, agent_id: int, task: AgentTask,
                 now: datetime) -> bool:
    """Take one task for one agent, if nobody else has. -> whether it did.

    The hand-over used to read the queue, decide, and then set
    `agent_id` and `status` on the ORM rows it had read. Nothing stopped
    a second heartbeat reading the same rows between the read and the
    commit, and both then wrote: the later commit owned the task, and
    BOTH agents had been told to run it. On one engagement, ten ghosts
    on a deep queue of fast nslookup and masscan tasks did this about a
    thousand times in twenty minutes. Every copy ran against the
    client's estate, and every copy but the last writer's was refused
    "no such task for this agent" when it reported -- so the scan
    happened two or three times and only one result survived.

    So the write is a compare-and-set: `status = 'queued'` and the row
    either unaddressed or addressed to THIS agent, in the WHERE clause.
    On Postgres a second claimant blocks on the first's row lock, then
    re-checks the WHERE against the committed row, finds it claimed,
    and updates nothing. Exactly one heartbeat gets a rowcount of 1,
    and only that one hands it out.

    Called as each task is chosen rather than once at the end, so a
    heartbeat that loses a row carries on down the queue and fills its
    slots from the rows behind it. Claiming the batch at the end left
    every loser empty-handed for the beat: eight ghosts beating together
    all picked the same head of the queue and seven of them went home
    with nothing.

    A Core UPDATE with `synchronize_session=False`, and the in-memory
    row patched afterwards with `set_committed_value`: an ORM attribute
    write would be flushed as an unconditional UPDATE by id, which is
    precisely the write this replaces.
    """
    res = await session.execute(
        update(AgentTask)
        .where(AgentTask.id == task.id,
               AgentTask.status == "queued",
               or_(AgentTask.agent_id.is_(None),
                   AgentTask.agent_id == agent_id),
               missionctx.not_orphaned())
        .values(status="claimed", agent_id=agent_id, claimed_at=now)
        .execution_options(synchronize_session=False))
    if res.rowcount != 1:
        return False
    set_committed_value(task, "status", "claimed")
    set_committed_value(task, "agent_id", agent_id)
    set_committed_value(task, "claimed_at", now)
    return True


# ------------------------------------------------------------ the scope
#: Task kinds that send packets at whatever they are pointed at. Checked
#: against the project's scope lists before they are queued and again
#: before they are handed over.
#:
#: `install` and `shell` are absent because they name no target: install
#: acts on the agent itself, and shell is already refused to everything
#: but a deliberate operator. If a kind is ever added that reaches the
#: network without putting its hosts in `args`, this list is where it
#: would be missed — so the extractor errs wide, see scopegate.task_hosts.
SCOPED_KINDS = tuple(k for k in TASK_KINDS if k not in ("install",))

#: Kinds the generic task routes refuse, each with where to go instead.
#:
#: `secret_validate` hands a client's credential to a Ghost and on to the
#: third party that issued it. Its authorisation -- the ROE switch or a
#: recorded operator confirmation -- is written into the task's args by
#: `secretvalidate.request`, and the release route trusts those args. A
#: task queued through the generic routes could write them itself, so
#: those routes must never queue one.
OWN_ROUTE_KINDS: dict[str, str] = {
    "browse": ("run a browser script with browse_page: "
               "POST /api/web/browse"),
    "secret_validate": ("queue secret validation from the finding: "
                        "POST /api/vulns/{id}/secret/validate"),
    "repo_pull": ("pull a repository from its own record: "
                  "POST /api/repositories/{id}/pull"),
}

#: The external tool each kind needs on the agent. The authoritative
#: copy — `tools.Baseline` in the agent installs exactly these, and an
#: agent that could not get one says so on registration.
#:
#: The kinds absent from this map need nothing: nslookup and reverse_ip
#: use the Go resolver, install and shell are the agent itself, and
#: amass is now LINKED INTO the agent rather than executed -- so an
#: agent with no amass binary runs an amass task perfectly well, and
#: listing it here would have the fleet report a missing tool that
#: nothing needs. `REQUIRED_TOOLS` is derived from this map, which is
#: why that follows from the one deletion.
KIND_TOOL: dict[str, str] = {
    "nmap": "nmap",
    "masscan": "masscan",
    # `gobuster` and `gospider`/`katana` are deliberately absent. Both
    # run inside the agent now -- libgobuster with an embedded
    # wordlist, and katana's standard engine -- so there is no binary
    # to be missing. Leaving them here had the fleet report two tools
    # as absent that nothing needs and that no install could satisfy,
    # which is exactly what the note above this map warns against.
    "nuclei": "nuclei",
    "nuclei_tech": "nuclei",
    "nuclei_confirm": "nuclei",
    # Also nuclei, in DAST mode — the same binary. dnsx and testssl are
    # deliberately absent: dnsx is linked into the agent as a library and
    # testssl probes natively with crypto/tls, so neither needs a binary,
    # exactly like amass/katana above and portscan.
    "nuclei_dast": "nuclei",
    # `httpx` is absent for the reason `katana` is: linked into the
    # agent. Requiring the binary would have the fleet report httpx
    # missing on every agent built since, and refuse it the work.
    # Source code analysis tools. Each requires its own binary on the
    # ghost; they are installable (see ghost/internal/tools/tools.go)
    # but not in the baseline because not every engagement needs them.
    "semgrep": "semgrep",
    "trufflehog": "trufflehog",
    "osv": "osv-scanner",
}

#: Everything an agent is expected to have. Returned by the API so the
#: UI can show a fleet's coverage, and so the list lives in one place
#: rather than being inferred from whichever tasks happen to exist.
REQUIRED_TOOLS = tuple(sorted(set(KIND_TOOL.values())))


def _has_tool(a: Agent, kind: str) -> bool:
    """Can this agent run this kind of task?

    Unknown is treated as yes. An agent that has never reported its
    inventory — one mid-enrollment, or an older build — would otherwise
    be given nothing at all, which is a worse failure than letting it
    try and report honestly.
    """
    need = KIND_TOOL.get(kind)
    if not need:
        return True
    try:
        have = json.loads(a.tools) if a.tools else {}
    except (TypeError, ValueError):
        return True
    if not have:
        return True
    return need in have


#: The text a ghost reports when it is handed a kind its build has no
#: runner for (ghost/internal/agent/agent.go, `execute`). Matched on
#: results so a build too old to advertise its runners still teaches
#: the server what it cannot do -- see `_has_runner`.
NO_RUNNER_MARK = "has no runner for kind"


def _has_runner(a: Agent, kind: str) -> bool:
    """Does this agent's BUILD have a runner for this kind?

    A different question from `_has_tool`, and one it never asked: a
    ghost can hold the nuclei binary and be a build from before
    `nuclei_dast` existed. Checked against two records:

    * `runner_kinds`, what the ghost said at registration. NULL --
      a build that predates saying -- is unknown and read as yes, for
      the reason `_has_tool` gives: an old fleet would otherwise get
      nothing at all.
    * `no_runner_kinds`, what it has been seen to fail with "no
      runner". The only knowledge there is about such an old build,
      and enough: it fails a kind once, not once per task.
    """
    if kind in _jlist(a.no_runner_kinds):
        return False
    if a.runner_kinds is None:
        return True
    return kind in _jlist(a.runner_kinds)


def _can_take(a: Agent, kind: str) -> bool:
    """Both halves: a runner in the build and the tool on the host."""
    return _has_runner(a, kind) and _has_tool(a, kind)


async def _nobody_can_run(session: AsyncSession, project_id: int, kind: str,
                          agent: Agent | None = None,
                          args: dict | None = None) -> str | None:
    """A warning when no online ghost that could be handed this kind can
    run it, else None.

    Said at queue time because the alternative is finding out from the
    queue depth, later: the task is not failed (a newer ghost may come
    along, which is the point of leaving it queued) but nothing will
    take it until one does. A ghost that never said what it can run
    counts as able -- this warns on what is known, not on silence.
    """
    needs6 = args is not None and await ipv6.Needs(session, project_id)(kind, args)
    if agent is not None:
        if _can_take(agent, kind):
            if needs6 and not agent.ipv6_ok:
                return (f"{agent.name} has no working IPv6 and the targets have no "
                        f"IPv4 address; the task will wait until it has")
            return None
        return (f"{agent.name} cannot run {kind} (its build has no runner "
                f"for it, or it lacks the tool); the task will wait until "
                f"that ghost is updated")
    online = await _eligible_agents(session, project_id)
    able = sum(1 for x in online if _can_take(x, kind))
    if online and able == 0:
        return (f"0 of {len(online)} online ghosts can run {kind}; queued "
                f"anyway -- it waits in the pool for a ghost whose build "
                f"has a runner for it")
    if needs6 and not any(x.ipv6_ok and _can_take(x, kind) for x in online):
        return f"queued, but {ipv6.WAIT_REASON}; it waits for one that has"
    return None


#: Distinguishes "not looked up yet" from "looked up, and the project
#: sets none". See the dispatch loop.
_UNSET = object()

#: Task kinds whose tool sends a User-Agent and can be told what to
#: put in it.
#:
#: Not every kind. masscan and portscan send no HTTP at all; amass,
#: nslookup and reverse_ip are DNS. Listing them would mean passing an
#: argument the runner ignores, which reads to anyone later as though
#: the setting applies there when it does not.
UA_KINDS = ("nmap", "gobuster", "katana", "nuclei", "nuclei_dast", "httpx",
            "screenshot", "params", "xss", "jwt_active", "graphql", "browse")


def nmap_skip_discovery(args: dict) -> dict:
    """An nmap task's args with `-Pn` added, unless it says otherwise.

    nmap's default is to ask whether a host is up before scanning it,
    and to scan nothing at all when the answer is no. Against an estate
    behind a perimeter that drops ICMP and unsolicited probes -- which
    is most estates worth testing -- that answer is almost always no.
    On one engagement, every nmap run against a name that resolved
    (2,205 of them, full 65,535-port TCP sweeps among them) finished in
    about 44 seconds with no ports scanned and no output, and the
    project held zero services after more than six thousand scans. The
    ports were never asked about; the hosts had simply not answered a
    ping.

    So host discovery is skipped by default, at hand-over, for every
    nmap task however it was queued -- the dialog, a sweep, automation,
    the API. Done here rather than in the agent so it takes effect on
    the next heartbeat without redeploying a fleet, and so tasks already
    in the queue get it too.

    Not added when the task:

    * sets `host_discovery: true` -- the explicit opt-out, for a sweep
      of a large range where skipping discovery would mean a full scan
      of every empty address;
    * already names a discovery option of its own (`-Pn`, `-PS443`,
      `-PE`, ...), which is a decision somebody made and nmap would
      combine with ours in ways nobody chose; or
    * is a ping sweep (`-sn`), where discovery is the whole scan.
    """
    if args.get("host_discovery") is True:
        return args
    extra = str(args.get("extra") or "")
    words = extra.split()
    if any(w.startswith("-P") or w == "-sn" for w in words):
        return args
    return {**args, "extra": " ".join([*words, "-Pn"])}


async def _project_ua_policy(
    session: AsyncSession, project_id: int
) -> tuple[bool, str | None]:
    """How this engagement wants its User-Agent handled, read once.

    Returns ``(rotate, static)``:

    - ``rotate`` -- the project rotates per task from the vendored pool
      (models.Project.user_agent_random). When True the static value is
      IGNORED, which is the whole point of the box: not one fixed client
      across a scan.
    - ``static`` -- the engagement's one attribution string, or None for
      the agent's own default. Validated on the way in (schemas
      ProjectBase._ua) and trimmed-to-empty is stored as NULL, so an
      empty string here would mean a direct column write; normalise it.

    One query for the batch; the per-task random choice is made at the
    call site so each task gets a different string, not one for the
    whole hand-over.
    """
    pr = await session.get(Project, project_id)
    if pr is None:
        return (False, None)
    rotate = bool(getattr(pr, "user_agent_random", False))
    static = (getattr(pr, "user_agent", None) or "").strip() or None
    return (rotate, static)


async def _project_words(session: AsyncSession, project_id: int) -> list[str]:
    """The project's extra content-discovery paths, cleaned.

    Returns a list rather than the raw text so the agent does not have
    to agree with this about what a line is. Leading slashes are
    stripped because a wordlist holds paths relative to the base url
    and `/admin` would be requested as `//admin`, which some servers
    answer differently and others refuse outright.

    Capped. A project that pastes a 200,000-line list into a text box
    should not have that travel on every heartbeat; at that size it
    belongs on the agent as a file and named with `wordlist`.
    """
    pr = await session.get(Project, project_id)
    raw = (getattr(pr, "url_wordlist", None) or "") if pr else ""
    out: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        w = line.strip().lstrip("/")
        # A comment line is how people annotate a list they maintain.
        if not w or w.startswith("#"):
            continue
        if w not in seen:
            seen.add(w)
            out.append(w)
        if len(out) >= MAX_EXTRA_WORDS:
            break
    return out


#: Most extra paths a project may append. Past this the list belongs
#: in a file on the agent, named with `wordlist`, rather than being
#: carried on every heartbeat.
MAX_EXTRA_WORDS = 5000


def _geo(address: str | None) -> dict | None:
    """Where this ghost is, from its own outbound address.

    Looked up on READ rather than stored, unlike a target address.
    Two reasons, and they are about ghosts specifically: there are a
    handful of them rather than thousands, so the cost is nothing; and
    a ghost's outbound address changes when it moves or its network
    does, so a stored answer would go quietly stale while still
    looking authoritative.

    Returns None when geolocation is off, no database is installed, or
    the address is private -- all of which are ordinary, and none of
    which is an error worth surfacing on a fleet listing.
    """
    if not address:
        return None
    try:
        from .. import geoip
        loc = geoip.lookup(address)
    except Exception:                            # noqa: BLE001
        return None
    if not loc.known:
        return None
    out = {"country": loc.country, "country_name": loc.country_name,
           "city": loc.city, "subdivision": loc.subdivision,
           "asn": loc.asn, "org": loc.organisation}
    # Coordinates only when they mean something; see geoip.positioned.
    if loc.positioned:
        out["latitude"], out["longitude"] = loc.latitude, loc.longitude
    return out


def _too_old(a: Agent, task: AgentTask) -> bool:
    """Is this a task this Ghost's build does not understand?

    A script proof on a Ghost from before scripts existed would be
    handed to nuclei as a template; an UNATTENDED one needs a Ghost that
    can cage it (`script_sandbox`). Left queued for one that can.
    app/pocscript.py.
    """
    if task.kind != "poc":
        return False
    try:
        args = json.loads(task.args or "{}")
    except ValueError:
        return False
    if not pocscript.is_script(args.get("language")):
        return False
    if args.get("unattended"):
        return not holding.has_sandbox(a.tools)
    return not pocscript.version_ok(a.version)


async def _script_refusal(session: AsyncSession, task: AgentTask) -> str | None:
    """Why this script proof must not run, or None. app/pocscript.py.

    The second of two checks, and the one that cannot be gone round:
    `run_poc` refuses an unapproved script, but a `poc` task can also be
    queued by hand through the generic task API, and every task --
    however it was queued -- is claimed here. So the script in the task
    must be the text a person approved on that proof, byte for byte.
    """
    if task.kind != "poc":
        return None
    try:
        args = json.loads(task.args or "{}")
    except ValueError:
        return None
    if not pocscript.is_script(args.get("language")):
        return ("nuclei templates are no longer run as proofs; ask for a new "
                "proof and it will be written as a script")
    poc = await session.get(Poc, int(args.get("poc_id") or 0),
                            execution_options=holding.SEE) \
        if str(args.get("poc_id") or "").isdigit() else None
    if poc is None:
        return "a script proof must name the proof it belongs to (poc_id)"
    if (poc.language != args.get("language")
            or not pocscript.approved(poc)
            or (poc.auto_approved and not args.get("unattended"))
            or pocscript.sha256(args.get("template")) != poc.approved_sha256):
        return ("this script is not the text a person approved on proof "
                f"{poc.id}; approve it in the proof's editor and run it again")
    if poc.auto_approved:
        # Asked again at the claim: the setting may have changed since it
        # was queued.
        why, _who = await pocapproval.ruling(session, poc, task.project_id)
        if why:
            return f"this script needs a person's approval: {why}"
    return None


def _needs_privilege(task: AgentTask) -> bool:
    """Does this task need raw sockets, so only a privileged agent?

    Only two things do, and the narrowness is the point:

      * masscan, which builds its own packets or does nothing
      * nmap asked for `-sS` specifically

    `-sT` is the ordinary connect() syscall and `-sV` probes over
    normal connections on top of whatever discovery ran, so an
    unprivileged agent runs both perfectly well -- and under the
    coverage ordering it therefore produces STRONGER results than a
    privileged agent running the default `-sS`. Gating those on
    privilege would idle good agents for no reason.

    The reason `-sS` has to be gated rather than attempted: nmap
    without the privilege runs a connect scan, reports success, and
    the coverage recorded would be for a syn scan that never happened.
    """
    if task.kind == "masscan":
        return True
    if task.kind != "nmap":
        return False
    try:
        args = json.loads(task.args) if task.args else {}
    except (TypeError, ValueError):
        return False
    return isinstance(args, dict) and args.get("technique") == "syn"


#: How many times a failed task goes back in the queue before it waits
#: for a person.
#:
#: Two. Most failures are about the agent or the moment — a container
#: that died mid-scan, a resolver that timed out, a host unreachable
#: for a minute — and another agent will simply succeed. The other
#: kind fails identically everywhere, and the difference between them
#: is not reliably visible from here, so the count is what stops a bad
#: task grinding the queue forever. After that it is failed and stays
#: failed until somebody restarts it, because at that point the thing
#: that needs looking at is the task, not the fleet.
MAX_RETRIES = 2

#: Failures that say something about the REQUEST rather than the run.
#: Retrying these on another agent produces the same result, more
#: slowly, twice.
_PERMANENT = (
    "refused by the project's scope",
    "out of scope",
    "unknown task kind",
    "not installable",
    "takes one domain per task",
    "takes one url per task",
    "is an ip address",
    # `resultcap.MARK`: the same task would produce the same result.
    "result too large",
)


def _retryable(error: str) -> bool:
    low = (error or "").lower()
    return not any(p in low for p in _PERMANENT)


#: Kinds that are never handed to a second agent after a failure.
#:
#: Requeueing is right for a scan: the work is "find out what is on
#: these hosts", any agent can do it, and the one that just died is the
#: least likely to succeed. It is wrong for a replay. WHICH ghost sent
#: the request is part of the result — the egress address is the whole
#: reason this stopped being sent from the Oddjob server — so moving it
#: to another ghost answers a different question, and sending the same
#: edited POST twice because the first ghost's report was lost is a
#: second real request at a client.
#: `repo_pull` too: the person was told which address the provider would see.
NO_REQUEUE_KINDS = ("replay", "browse", "repo_pull")

#: How a ghost reports a task that was in flight when the ghost ITSELF
#: stopped (ghost/internal/agent/runstate.go, `interruptedMark`). Every
#: build in the field already opens the error with exactly this, which
#: is why it is matched as text rather than added as a field.
INTERRUPTED_MARK = "the agent stopped while this task was running"

#: How many times a task may be interrupted by its agent dying before
#: it is failed. Counted apart from attempts and set well above
#: MAX_RETRIES: an OOM kill takes every task in the process, so most
#: interruptions say nothing about the task -- but a task that is
#: itself what kills the agent would otherwise be requeued, and kill
#: the next agent, for ever. Five deaths with it in flight is enough
#: to say it is the likely cause.
MAX_INTERRUPTIONS = 5


def _interrupted(status: str, error: str | None) -> bool:
    """Is this result an agent reporting its own death under the task?"""
    return (status != "done"
            and (error or "").lstrip().lower().startswith(INTERRUPTED_MARK))


#: How many times a task's scanner may be OOM-killed (the result's `oom`
#: flag, the ghost's cgroup evidence) before the task is failed. Not
#: counted as attempts: running out of memory is about the ghost and
#: what else it was running, not the task, and the requeue prefers a
#: different ghost. Bounded all the same, because a task too big for
#: every ghost in the fleet would otherwise go round for ever.
MAX_OOM_KILLS = 3


def kind_limits(pr) -> dict[str, int]:
    """The project's per-kind, per-ghost ceilings, {kind: n}. Anything
    unreadable is no limit rather than an error: a bad value in this
    column must not stop the queue."""
    try:
        raw = json.loads(getattr(pr, "ghost_kind_limits", None) or "{}")
    except (ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): int(v) for k, v in raw.items()
            if isinstance(v, int) and not isinstance(v, bool) and v > 0}


def _oom_result(t: AgentTask, a: Agent, body: ResultIn, now: datetime) -> bool:
    """Handle a result whose scanner was OOM-killed. True if it requeued.

    Requeued WITHOUT spending an attempt, to the pool, remembering which
    ghost it died on so the next hand-out prefers another. After
    MAX_OOM_KILLS it fails, and the error says what to change.
    """
    t.oom_kills = (t.oom_kills or 0) + 1
    t.oom_agent_id = a.id
    sig = f"signal {body.killed_signal}" if body.killed_signal else "a signal"
    if t.oom_kills < MAX_OOM_KILLS:
        t.status = "queued"
        t.agent_id = None
        t.claimed_at = t.started_at = t.finished_at = None
        t.error = (f"{t.kind} was killed for memory on {a.name} ({sig}; OOM "
                   f"kill {t.oom_kills} of {MAX_OOM_KILLS} allowed), "
                   f"requeued without spending an attempt, preferring "
                   f"another ghost: {body.error or ''}")[:4000]
        return True
    t.status = "failed"
    t.finished_at = now
    t.error = (f"{body.error or t.kind + ' was killed for memory'} [OOM-killed "
               f"{t.oom_kills} times, last on {a.name}. The ghosts running "
               f"it do not have the memory for it alongside their other "
               f"work: lower how many run at once -- set_ghost_kind_limit "
               f"({t.kind}, 1) for this kind, or set_ghost_parallel for the "
               f"ghost -- or give the ghost more memory, then restart it "
               f"by hand]")[:4000]
    return False


#: Task kinds whose output is a list of hostnames rather than a scan
#: file. These do not go through the file importers — there is nothing
#: to parse a format out of — so they get their own path below.
NAME_KINDS = ("amass",)


async def _import_names(session: AsyncSession, pr: Project, t: AgentTask,
                        *, actor: str) -> dict:
    """File the names an agent discovered as targets.

    Unlike `domains.detect`, which extrapolates names from patterns and
    produces hypotheses, these were RESOLVED by a tool on an agent: the
    name exists. So they are created rather than queued for triage —
    which is the difference the operator means by "it found some, add
    them".

    Scope still decides. The generator is not the only thing that
    wanders onto a neighbour's estate; a passive source will happily
    return a name that belongs to someone else, and `index_for` is what
    keeps it out of the inventory.
    """
    try:
        payload = json.loads(t.output or "{}")
    except json.JSONDecodeError as e:
        return {"error": f"output was not JSON: {e}"}
    if isinstance(payload, list):                # tolerate a bare list
        payload = {"names": payload}
    names = [str(n).strip().rstrip(".").lower()
             for n in (payload.get("names") or []) if str(n).strip()]
    domain = str(payload.get("domain") or "").strip().lower()
    # Optional map of name -> list of DNS record type labels, e.g.
    # {"cdn.example.com": ["a", "cname"]}. Populated by the amass agent
    # when it can read them from the graph; absent on older payloads.
    record_types: dict[str, list[str]] = payload.get("record_types") or {}

    idx = await index_for(session, pr.id)
    created: list[str] = []
    existed: list[str] = []
    refused: dict[str, str] = {}
    seen: set[str] = set()
    for name in names:
        if name in seen:
            continue
        seen.add(name)
        try:
            validate_host(name)
        except Exception:                        # noqa: BLE001
            # A tool returning a malformed line is ordinary; it is not a
            # reason to abandon the other four hundred.
            refused[name] = "not a usable hostname"
            continue
        dup = (await session.execute(
            select(Target).where(in_project(pr.id),
                                 Target.host == name))).scalar_one_or_none()
        if dup is not None:
            existed.append(name)
            continue
        ruling = idx.check(name)
        if not ruling.allowed:
            refused[name] = ruling.reason
            continue
        if clouds.is_cloud_domain(name):
            # Amass on a client zone can find CNAMEs that point into the
            # provider's own infrastructure (azure.com, amazonaws.com).
            # Those are the provider's assets, not the client's: creating
            # them pollutes the inventory and feeds the automation loops.
            refused[name] = "cloud provider domain"
            continue
        rts = record_types.get(name)
        dns_rt = json.dumps(sorted(rts)) if rts else None
        tgt = Target(project_id=pr.id, host=name, alive=None,
                     dns_record_types=dns_rt)
        session.add(tgt)
        await session.flush()
        await record(session, tgt.id, "discovered",
                     f"found by {t.kind} under {domain or 'a submitted domain'}",
                     detail=None if redact.sensitive(t.kind, t.args) else t.summary,
                     actor=None, source=actor)
        created.append(name)
    await session.commit()
    return {"domain": domain, "found": len(seen), "created": created,
            "already_existed": existed, "out_of_scope": refused}


def _prepare_args(kind: str, args: dict | None, project=None) -> dict:
    """A task's arguments with its kind's defaults applied and checked.

    katana's crawl profile (app/katanaargs.py) and the port list of a
    port scan (app/portargs.py). A 422, because
    the refusals are all about the request, not about the project.
    """
    try:
        args = katanaargs.prepare(kind, args, project)
    except katanaargs.KatanaArgError as e:
        raise HTTPException(422, str(e)) from e
    # A port scanner's `ports`: merged so a repeat cannot make nmap
    # refuse the whole scan, and refused when it is not a port list --
    # see app/portargs.py for the batch that failed both ways.
    try:
        args = portargs.prepare(kind, args)
        args = webscans.prepare(kind, args)
    except (portargs.PortArgError, webscans.WebScanArgError) as e:
        raise HTTPException(422, str(e)) from e
    try:
        args = httpxargs.prepare(kind, args)
    except httpxargs.HttpxArgError as e:
        raise HTTPException(422, str(e)) from e
    # An nmap task's `scripts` mode (#558): a banner-only or no-scripts
    # scan that also asks for -A or names its own --script is refused
    # here, before it can queue, rather than one instruction silently
    # winning on the agent. See app/nmapscripts.py.
    try:
        args = nmapscripts.prepare(kind, args)
    except nmapscripts.NmapScriptsError as e:
        raise HTTPException(422, str(e)) from e
    return _no_guessing(kind, args)


def _no_guessing(kind: str, args: dict | None) -> dict:
    """The arguments, unless a model is asking to guess a login with them."""
    try:
        return loginguess.task_args(kind, args)
    except loginguess.LoginGuess as e:
        raise HTTPException(
            403, f"refused: {e}. Guessing logins is for a person to start, "
                 f"from the Ghosts page; approving this call does not "
                 f"release it") from e


async def _assert_task_in_scope(session: AsyncSession, pr: Project,
                                kind: str, args: dict | None) -> None:
    """Refuse a task the authorisation does not cover.

    The point of enforcement that matters most. Everything else here
    writes rows; this one puts packets on somebody's network from a
    machine inside it, and the agent cannot be the one to decide — it
    does what it is told, which is the entire design.

    Three questions, from the same document: may we touch these
    hosts, are we inside the dates, and is this technique permitted.
    Only the first was ever asked.
    """
    if kind not in SCOPED_KINDS:
        return
    # Dates and technique ceiling first, because they are facts about
    # the engagement rather than about this task's arguments: an
    # operator told "out of scope" for a task queued after the
    # engagement ended will go and edit the scope list.
    why = roe.refusal(pr, kind)
    if why is not None:
        raise HTTPException(ROE_STATUS, f"a {kind} task on {pr.code} "
                                        f"was refused: {why}")
    idx = await index_for(session, pr.id)
    if not idx.defined:
        return
    ruling = check_task_targets(idx, args)
    if ruling is not None:
        raise refuse(ruling, f"a {kind} task on {pr.code}")


#: A rules-of-engagement refusal is a 403: the operator is not
#: permitted to do this, as distinct from the 422 an out-of-allowlist
#: host gets, which is a fact about the request that editing the scope
#: list would fix. Editing the scope list does not make an expired
#: engagement current.
ROE_STATUS = 403


#: How many known names to hand a reverse lookup. Each one costs the
#: agent a forward DNS query per address, so a project with thousands
#: of names and thousands of addresses would multiply into something
#: nobody asked for. The cap is on the names; the operator chooses the
#: addresses.
MAX_REVERSE_CANDIDATES = 1500


async def _record_tasking(session: AsyncSession, pr: Project, kind: str,
                          args: dict, user: User, agent: Agent | None,
                          task_id: int | None = None) -> None:
    """Note on each target's timeline that work was queued against it.

    A target's timeline is meant to be the whole story of what was done
    to that host. It had the results — a service found, a name
    resolved, a finding filed — and not the asking, so "was this ever
    scanned, and with what?" could only be answered from the task
    table, by someone who knew to look there and could match a target
    to a row in an arguments blob.

    Recorded at queue time rather than on completion, deliberately: a
    scan that was started and never came back is the case where you
    most want to know it was started.

    Only targets the project actually holds. A task against a CIDR or a
    name not in the inventory has no timeline to write to, and
    inventing a row for one would be inventing a target.
    """
    subjects = [str(t).strip() for t in (args.get("targets") or []) if str(t).strip()]
    if not subjects:
        return
    rows = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host.in_(subjects)))).scalars().all()
    if not rows:
        return

    # What it will actually do, in the words of the thing being run.
    bits = []
    if args.get("ports"):
        bits.append(f"ports {args['ports']}")
    for key in ("mode", "profile", "wordlist", "rate"):
        if args.get(key):
            bits.append(f"{key} {args[key]}")
    if args.get("scripts"):
        bits.append("with NSE scripts")
    where = f" on {agent.name}" if agent else " (project pool)"
    detail = ", ".join(bits) or None

    for t in rows:
        await record(
            session, t.id, "scan",
            f"{kind} queued{where}" + (f" — {detail}" if detail else ""),
            detail=(f"Task {task_id} queued by {user.username}. "
                    if task_id else f"Queued by {user.username}. ")
                   + (f"Arguments: {detail}. " if detail else "")
                   + ("Addressed to this Ghost." if agent
                      else "Pooled, so the project's routing decides which "
                           "Ghost takes it."),
            actor=user, source=f"ghost:{kind}")


async def _candidates(session: AsyncSession, project_id: int) -> list[str]:
    """Names to resolve when answering "what else is at this address".

    Attached when the task is HANDED OUT, not when it is queued.
    Queue-time was fine while one task carried four hundred addresses;
    one task per address means the same fifteen hundred names would be
    written into the arguments column fifteen hundred times over. The
    list is also fresher this way — a name added between queueing and
    dispatch is one the lookup can now confirm.
    """
    rows = (await session.execute(
        select(Target.host).where(in_project(project_id))
        .limit(MAX_REVERSE_CANDIDATES * 2))).scalars().all()
    names = {h for h in rows if h and not _looks_like_ip(h)}
    return sorted(names)[:MAX_REVERSE_CANDIDATES]


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").split("%", 1)[0])
        return True
    except ValueError:
        return False


# ---------------------------------------------------------- dispatching
GHOST_MODES = ("mesh", "primary", "geo")


def _task_args(task: AgentTask) -> dict:
    """A task's arguments as a dict, whatever is in the column.

    Tolerant on purpose: this feeds a GATE, and a row whose args will
    not parse must not become a task that skips the check. An
    unreadable value yields an empty dict, which `check_task` treats
    as "names no host" -- the scope gate reaches the same conclusion
    the same way.
    """
    try:
        v = json.loads(task.args) if task.args else {}
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


def _regions_of(a: Agent) -> set[str]:
    return {r.strip().lower() for r in (a.regions or "").split(",") if r.strip()}


async def _eligible_agents(session: AsyncSession, project_id: int) -> list[Agent]:
    """Agents that are present, best first.

    Present, not idle. A busy agent is included on purpose: it is the
    primary's turn whether or not it happens to be mid-scan, and
    dropping it would hand the engagement to a standby every time a
    scan ran longer than a heartbeat interval. Nothing is pushed at an
    agent anyway -- work is only ever handed over when one asks -- so
    counting a busy agent as present cannot give it work it cannot do.

    Ordered by priority then id so the order is total; with ties broken
    arbitrarily, two agents could each believe they are next.
    """
    rows = (await session.execute(
        select(Agent).where(Agent.project_id == project_id,
                            Agent.status != "disabled")
        .order_by(Agent.priority, Agent.id))).scalars().all()
    busy = {aid for (aid,) in (await session.execute(
        select(AgentTask.agent_id).where(
            AgentTask.project_id == project_id,
            AgentTask.status.in_(("claimed", "running"))).distinct())).all()}
    return [a for a in rows
            if _stale(a, 1 if a.id in busy else 0) in ("online", "busy")]


#: What `pick_ghost` found, in the order it prefers them. The caller
#: reports this to the operator verbatim, because the three are three
#: different waits: none at all, a slot or two, and "whenever that host
#: comes back".
DISPATCH_IDLE = "idle"
DISPATCH_BUSY = "busy"
DISPATCH_ABSENT = "absent"


def _refuses(a: Agent) -> set[str]:
    """The kinds this ghost's last beat said its host cannot run now."""
    try:
        note = json.loads(a.last_dispatch or "{}")
    except ValueError:
        return set()
    said = note.get("unaffordable") if isinstance(note, dict) else None
    return set(said) if isinstance(said, list) else set()


async def pick_ghost(session: AsyncSession, project_id: int,
                     only: int | None = None,
                     host: str | None = None,
                     kind: str = "replay") -> tuple[Agent | None, str]:
    """The ghost to put one piece of interactive work on.

    -> (agent, where it stands) or (None, DISPATCH_ABSENT).

    Three answers, deliberately kept apart rather than collapsed into
    "got one / did not":

      idle    beating now and holding nothing. The task will be handed
              over on its next beat, which is seconds away.
      busy    beating now and mid-scan. The task is queued against it
              and jumps that ghost's backlog, but still waits for a
              slot -- see PRIORITY_INTERACTIVE.
      absent  nothing is beating. Queued against whichever ghost this
              engagement has, which may be hours away or may be never.

    `absent` is still a ghost, and that is the point: queueing against
    a quiet ghost is a better answer than refusing, because an agent
    whose link dropped for a minute is the common case and the
    operator's request survives it. Having NO ghost at all is a
    different fact, and gets None so the caller can say so plainly
    rather than inventing a destination.

    Ordered by the agent's own priority then id, the same total order
    `_eligible_agents` uses. Two callers disagreeing about which ghost
    is first is how the same engagement sends two packets from two
    egress addresses and reports one.

    `only` narrows the choice to one named agent -- still required to
    be an enabled ghost OF THIS PROJECT, so naming another engagement's
    ghost answers None exactly as an empty fleet does.

    `host` is where the request goes: one with only an IPv6 address is
    sent from a Ghost with working IPv6 when there is one.
    """
    stmt = select(Agent).where(Agent.project_id == project_id,
                               Agent.status != "disabled",
                               Agent.retired_at.is_(None))
    if only is not None:
        stmt = stmt.where(Agent.id == only)
    rows = (await session.execute(
        stmt.order_by(Agent.priority, Agent.id))).scalars().all()
    if not rows:
        return None, DISPATCH_ABSENT
    # Only a ghost whose build can run a replay. "Holding nothing" used
    # to be the whole test for idle, and a ghost that cannot run the
    # work it is offered holds nothing for ever -- so the one broken
    # ghost in a fleet looked like the most idle one and was handed
    # EVERY replay: 35 on one engagement, pinned to a ghost that had
    # completed nothing and failed nothing, all sitting `awaiting`.
    # If none can (all of them predate saying), the old order stands.
    able = [a for a in rows if _can_take(a, kind)]
    if kind != "replay":
        # Every build that has a kind this new also says which it has.
        able = [a for a in able if a.runner_kinds is not None and kind not in _refuses(a)]
        if not able:
            return None, DISPATCH_ABSENT
    able = able or list(rows)
    if host and await ipv6.Needs(session, project_id)(kind, {"host": host}):
        able = [a for a in able if a.ipv6_ok] or able
    busy = {aid for (aid,) in (await session.execute(
        select(AgentTask.agent_id).where(
            AgentTask.project_id == project_id,
            AgentTask.status.in_(("claimed", "running")))
        .distinct())).all()}
    now = datetime.now(UTC)

    def beating(a: Agent) -> bool:
        seen = _aware(a.last_seen)
        return seen is not None and (now - seen) < OFFLINE_AFTER

    def pressured(a: Agent) -> bool:
        # The ghost's own memory/disk veto, as its last beat recorded
        # it. The express lane does not override that (see `_express`),
        # so a vetoing ghost is the last live choice, not an idle one.
        try:
            note = json.loads(a.last_dispatch or "{}")
        except ValueError:
            return False
        return isinstance(note, dict) and bool(note.get("pressured"))

    live = [a for a in able if beating(a)]
    willing = [a for a in live if not pressured(a)]
    for a in willing:
        if a.id not in busy:
            return a, DISPATCH_IDLE
    if willing:
        # All of them are working. The first in the same order the rest
        # of the router uses, so this is the one a reader can predict.
        # A replay goes to a busy ghost straight away regardless -- it
        # does not wait for a slot (`_express`).
        return willing[0], DISPATCH_BUSY
    if live:
        return live[0], DISPATCH_BUSY
    return able[0], DISPATCH_ABSENT


async def _may_claim(session: AsyncSession, project: Project, agent: Agent,
                     task: AgentTask) -> bool:
    """Whether this agent is the one that should run this task.

    Called when an agent asks for work and an unassigned task is
    waiting. The decision is made here, on each poll, rather than when
    the task was queued -- which is what lets a primary failover or a
    newly-arrived agent change the answer without anything having to
    re-plan.
    """
    # A Ghost the autoscaler has cordoned for scale-down takes no new work,
    # whatever the routing mode: it is finishing what it holds so its instance
    # can be terminated. This is the whole of "stop processing" — a draining
    # Ghost is simply never the answer to "who should run this".
    if agent.drain_requested_at is not None:
        return False

    # An operator told this Ghost to stop accepting work. The cordon is the
    # same shape as draining above -- never the answer to "who should run
    # this" -- but reversible and with no termination behind it: the Ghost
    # keeps heartbeating and finishes what it holds, and `resume` clears the
    # mark. One choke point, like drain, so a paused Ghost cannot be reached
    # through any routing mode or by a task addressed straight to it.
    if agent.paused_at is not None:
        return False

    # The country gates come first, and apply in EVERY ghost_mode.
    #
    # They are not a routing preference like `geo` below -- that one
    # picks which of several willing agents should take a task, and
    # falls through to "anyone" when a task names no region. These say
    # whether the packets may be sent at all, so falling through is
    # exactly what they must not do. A gate that only applies in one
    # of three modes is a gate somebody will switch off by changing an
    # unrelated setting.
    #
    # Free when nothing is set, which is every project and agent until
    # somebody sets one: `check_task` returns before touching the
    # database if both lists are empty.
    ruling = await countrygate.check_task(session, project, agent,
                                          _task_args(task))
    if not ruling.allowed:
        return False

    mode = (project.ghost_mode or "mesh").lower()

    if mode == "geo":
        want = (task.region or "").strip().lower()
        if want:
            # A task that names a region runs in that region or not at
            # all. Falling back to "anyone" would quietly send work
            # somewhere the operator deliberately excluded.
            return want in _regions_of(agent)
        # No region asked for: any eligible agent, as mesh.
        return True

    if mode == "primary":
        # Only agents that can run this kind. A primary whose build has
        # no runner for it skips the task, and without this filter it
        # would still win the election for it -- so nobody would ever
        # take it.
        # The same goes for one without IPv6 on work that needs it, and the
        # dispatcher has already asked that about this agent.
        eligible = [e for e in await _eligible_agents(session, project.id)
                    if _can_take(e, task.kind)]
        if not all(e.ipv6_ok for e in eligible) and await ipv6.Needs(
                session, project.id)(task.kind, task.args):
            eligible = [e for e in eligible if e.ipv6_ok]
        if not eligible:
            return False
        # The election, such as it is: the best-ranked agent that is
        # currently online. Nothing is stored, so a primary that stops
        # heartbeating simply stops being the answer.
        return eligible[0].id == agent.id

    # mesh: first to ask. An agent mid-scan is not asking, so this
    # spreads by actual capacity rather than by a count we would have
    # to keep accurate.
    return True


# ------------------------------------------------------ server identity
async def server_kex(session: AsyncSession) -> tuple[str, str]:
    """This instance's X25519 pair, made once and kept.

    Separate from the signing identity: one key, one job. Reusing an
    Ed25519 key for key agreement is possible and is the kind of
    cleverness that turns into a paper.
    """
    row = await session.get(Setting, agentcrypto.SERVER_KEX_SETTING)
    if row is not None and row.value:
        return row.value, agentcrypto.kex_public_of(row.value)
    priv, pub = agentcrypto.generate_kex()
    if row is None:
        session.add(Setting(key=agentcrypto.SERVER_KEX_SETTING, value=priv))
    else:
        row.value = priv
    await session.commit()
    return priv, pub


async def sealed_key(session: AsyncSession, a: Agent) -> bytes | None:
    """The symmetric key shared with this agent, or None if it has no
    key-agreement half — an agent enrolled before sealing existed."""
    if not a.kex_public_key:
        return None
    priv, _pub = await server_kex(session)
    return agentcrypto.shared_key(priv, a.kex_public_key)


async def server_identity(session: AsyncSession) -> tuple[str, str]:
    """This instance's Ed25519 keypair, made once and kept.

    It is what an agent pins, so rotating it deliberately orphans every
    enrolled agent -- which is the correct behaviour if the private key
    is believed lost, and a bad surprise otherwise. Nothing here
    rotates it automatically.
    """
    row = await session.get(Setting, agentcrypto.SERVER_KEY_SETTING)
    if row is not None and row.value:
        return row.value, agentcrypto.public_of(row.value)
    priv, pub = agentcrypto.generate()
    if row is None:
        session.add(Setting(key=agentcrypto.SERVER_KEY_SETTING, value=priv))
    else:
        row.value = priv
    await session.commit()
    return priv, pub


# ----------------------------------------------------------- agent auth
async def _signed_agent(request: Request, session: AsyncSession,
                        allow_disabled: bool = False) -> Agent | None:
    """Authenticate by Ed25519 signature, or return None if none offered.

    Raises rather than returning None once an agent has been *named*: a
    caller claiming to be agent 7 with a bad signature is a failure, not
    an invitation to try the weaker scheme.
    """
    sig = request.headers.get(agentcrypto.SIG_HEADER, "").strip()
    claimed = request.headers.get(agentcrypto.AGENT_HEADER, "").strip()
    if not sig and not claimed:
        return None

    ts = request.headers.get(agentcrypto.TS_HEADER, "").strip()
    nonce = request.headers.get(agentcrypto.NONCE_HEADER, "").strip()
    if not (sig and claimed and ts and nonce):
        raise HTTPException(401, "a signed request needs agent, timestamp, "
                                 "nonce and signature")
    if not agentcrypto.fresh(ts):
        # Said precisely, because the usual cause is a drifted clock on
        # a host nobody has logged into for weeks, and "unauthorised"
        # sends the operator looking in the wrong place.
        raise HTTPException(401, "timestamp outside the accepted window — "
                                 "check the clock on the agent host")
    if not agentcrypto.nonces.check_and_add(nonce):
        raise HTTPException(401, "nonce already used")

    try:
        a = await session.get(Agent, int(claimed))
    except ValueError as e:
        raise HTTPException(401, "malformed agent id") from e
    if a is None or not a.public_key:
        raise HTTPException(401, "unknown agent")

    # Sealed requests are signed over the envelope, not its contents:
    # the signature covers exactly what crossed the network. The seal
    # middleware has already swapped in the plaintext by now, so it
    # leaves the original here for this check.
    # A result over the size limit (`resultcap`) was not kept: the route
    # sees a stand-in, and the signature is checked against the hash of
    # the body that was actually sent, computed as it streamed past.
    over = getattr(request.state, "result_oversize", None)
    if over:
        body, digest = b"", over["digest"]
    else:
        digest = None
        body = getattr(request.state, "sealed_body", None)
        if body is None:
            body = await request.body()
    if not agentcrypto.verify(a.public_key, sig, request.method,
                              request.url.path, body, ts, nonce, digest=digest):
        raise HTTPException(401, "signature does not verify")
    if a.status == "disabled" and not allow_disabled:
        raise HTTPException(403, "this agent is disabled")
    return a


async def _resolve_agent(request: Request, session: AsyncSession,
                         allow_disabled: bool) -> Agent:
    """Authenticate the AGENT to the server.

    Two schemes, and the order matters. An agent that has registered a
    public key must sign; presenting its callback key instead is
    refused. Without that rule an attacker who obtained the weaker
    secret could simply omit the signature and be let in, which would
    make the stronger scheme decorative.

    The key path remains for agents enrolled before identities existed.
    Keys are scanned linearly because only a hash is stored and there
    are tens of agents, not millions.
    """
    signed = await _signed_agent(request, session, allow_disabled)
    if signed is not None:
        return signed

    auth = request.headers.get("Authorization", "")
    key = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not key:
        key = request.headers.get("X-Ghost-Key", "").strip()
    if not key:
        raise HTTPException(401, "no agent key supplied")
    for a in (await session.execute(select(Agent))).scalars():
        if verify_key(key, a.callback_key_hash):
            if a.public_key:
                raise HTTPException(
                    401, "this agent has an identity and must sign its "
                         "requests; a key alone is not accepted")
            if a.status == "disabled" and not allow_disabled:
                raise HTTPException(403, "this agent is disabled")
            return a
    raise HTTPException(401, "unknown agent key")


async def agent_from_key(request: Request,
                         session: AsyncSession = Depends(get_session)) -> Agent:
    """The ordinary case: a working agent doing work."""
    return await _resolve_agent(request, session, allow_disabled=False)


async def agent_even_if_killed(request: Request,
                               session: AsyncSession = Depends(get_session)) -> Agent:
    """For the two routes that must be able to answer a killed agent.

    A 403 is not actionable by a process whose whole job is to retry:
    it would reconnect every few seconds forever. Heartbeat and
    register therefore authenticate it, then tell it to exit. No other
    route accepts a disabled agent, so it can be told to stop and can
    do nothing else.
    """
    return await _resolve_agent(request, session, allow_disabled=True)


def _aware(dt: datetime | None) -> datetime | None:
    """Treat a stored timestamp as UTC when it arrives naive.

    Postgres hands back tz-aware values for a `DateTime(timezone=True)`
    column, but a value built in Python before it was ever stored, or
    read from a naive column, is not. Comparing the two raises.
    """
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


async def _project_code(session: AsyncSession, project_id: int) -> str:
    p = await session.get(Project, project_id)
    return p.code if p else "?"


# ------------------------------------------------------ operator routes
#: [a-z0-9]. No uppercase and no punctuation: the name turns up in
#: container names, log lines and `ghost:<name>` audit actors, and a
#: character that needs quoting in one of those is a character that
#: eventually gets mangled in another.
_SUFFIX_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"
_SUFFIX_RE = re.compile(r"-[a-z0-9]{6}$")


def _new_suffix() -> str:
    # `secrets` rather than `random`: this is not a secret, but it is an
    # identifier that must not collide, and a seeded PRNG across two
    # processes enrolling at once is exactly how it would.
    return "".join(secrets.choice(_SUFFIX_CHARS) for _ in range(6))


def unique_agent_name(raw: str) -> str:
    """`kodi` -> `kodi-a3f9k2`.

    Two machines are called `kodi`, and an operator naming the second
    one has no way to know the first exists. Worse is the case this was
    actually written for: an agent is deleted server-side while its
    container keeps heartbeating forever, and a later agent takes the
    same name -- so the logs read as one agent that intermittently
    fails authentication rather than as two agents, one of them an
    orphan.

    Applied at ENROLMENT only. A rename is taken exactly as typed --
    see the note there -- so this is about the name nobody chose, not
    about overruling the one somebody did.
    """
    base = _SUFFIX_RE.sub("", (raw or "").strip())[:120] or "ghost"
    return f"{base}-{_new_suffix()}"


@router.post("", response_model=AgentEnrolled, status_code=201)
async def enroll(body: EnrollIn, project: str = Query(...),
                pr: Project = Depends(require_project("admin")),
                user: User = Depends(get_current_user),
                session: AsyncSession = Depends(get_session)):
    """Enroll an agent and mint its two keys.

    Admin on the project, because enrolling an agent creates something
    that can run privileged commands on a machine and send their output
    here. That is not a reader's decision.
    """
    if body.connection_mode not in ("callback", "call_in"):
        raise HTTPException(422, "connection_mode is callback or call_in")
    if body.target_os not in (None, "linux", "darwin", "windows"):
        raise HTTPException(422, "target_os is linux, darwin or windows")

    _, server_pub = await server_identity(session)

    cb_raw, cb_hash = new_agent_key()
    ci_raw, ci_hash = new_agent_key()
    tok_raw, tok_hash = new_agent_key()
    expires = datetime.now(UTC) + ENROLL_TTL
    a = Agent(project_id=pr.id, name=unique_agent_name(body.name),
              callback_key_hash=cb_hash, call_in_key_hash=ci_hash,
              enroll_token_hash=tok_hash, enroll_expires_at=expires,
              connection_mode=body.connection_mode, target_os=body.target_os,
              notes=body.notes, status="offline")
    session.add(a)
    await audit.record(session, "ui", "ghost.create", user=user,
                       project_code=pr.code,
                       detail=f"{a.name!r} mode={a.connection_mode} "
                              f"os={a.target_os or 'any'}")
    await session.commit()
    await session.refresh(a)
    await broker.publish("agents", action="enroll", project=pr.code)
    # After the commit: the ghost exists whether or not Slack hears
    # about it, and a channel that is down must not fail the enrolment
    # an operator is waiting on. No address yet -- it has not connected
    # -- and the line says so rather than leaving a blank where a
    # location goes.
    await slack.announce_ghost(session, pr, slack.ghost_created,
                               name=a.name, ip=None)
    return AgentEnrolled(agent=_agent_out(a, pr.code, ceiling=_project_ceiling(pr)),
                         callback_key=cb_raw, call_in_key=ci_raw,
                         enroll_token=tok_raw, enroll_expires_at=expires,
                         server_public_key=server_pub)


@router.get("", response_model=list[AgentOut])
async def list_agents(project: str | None = Query(None),
                      pr: Project = Depends(require_project("readonly")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(Agent).where(Agent.project_id == pr.id)
        .order_by(Agent.name))).scalars().all()

    # One grouped count rather than a query per agent. The per-agent
    # version was two round trips per row, which is invisible with three
    # agents and is not the shape to leave in place.
    counts: dict[tuple[int, str], int] = {
        (aid, status): n
        for aid, status, n in (await session.execute(
            select(AgentTask.agent_id, AgentTask.status,
                   func.count(AgentTask.id))
            .where(AgentTask.project_id == pr.id,
                   AgentTask.status.in_(("queued", "claimed", "running",
                                         "done", "failed")))
            .group_by(AgentTask.agent_id, AgentTask.status))).all()}

    # The rows themselves, not just their count: the fleet table shows
    # what each agent is working on now that it can be working on
    # several things, and "3 running" does not answer which three.
    in_flight: dict[int, list[AgentTask]] = {}
    for t in (await session.execute(
            select(AgentTask)
            .where(AgentTask.project_id == pr.id,
                   AgentTask.status.in_(("claimed", "running")),
                   AgentTask.agent_id.is_not(None))
            .order_by(AgentTask.id))).scalars():
        in_flight.setdefault(t.agent_id, []).append(t)

    # Open blocks for the whole project in one query, the same
    # definition the dispatcher excludes on (open, reaffirmed within
    # the cooldown), so the table shows what is steering work.
    blocks: dict[int, list[dict]] = {}
    cutoff = datetime.now(UTC) - cloudblock.BLOCK_COOLDOWN
    for b in (await session.execute(
            select(GhostBlock)
            .where(GhostBlock.project_id == pr.id,
                   GhostBlock.cleared_at.is_(None),
                   GhostBlock.last_seen >= cutoff)
            .order_by(GhostBlock.last_seen.desc()))).scalars():
        blocks.setdefault(b.agent_id, []).append({
            "host": b.host, "waf": b.waf, "status": b.status,
            "evidence": b.evidence, "hits": b.hits,
            "first_seen": b.first_seen.isoformat() if b.first_seen else None,
            "last_seen": b.last_seen.isoformat() if b.last_seen else None})

    # Which Ghosts hold an open C2 listener, in one query for the whole
    # fleet rather than a probe per row. A listener holds the egress IP the
    # same as a manual hold does, but it is computed live here, never
    # written, so it releases itself when the listener closes.
    listener_held = await cloudaws.agents_with_open_listener(
        session, [a.id for a in rows])

    ceiling = _project_ceiling(pr)
    out = []
    for a in rows:
        # Claimed counts as in flight: the agent has taken it and the
        # operator is waiting on it, which is what the column means.
        running = counts.get((a.id, "running"), 0) + counts.get((a.id, "claimed"), 0)
        a.status = _stale(a, running)
        out.append(_agent_out(
            a, pr.code, counts.get((a.id, "queued"), 0), running,
            completed=counts.get((a.id, "done"), 0),
            failed=counts.get((a.id, "failed"), 0),
            ceiling=ceiling, running_rows=in_flight.get(a.id, []),
            blocks=blocks.get(a.id), listener_held=a.id in listener_held))
    return out


#: `{int}` so the unconstrained segment cannot swallow the literal word
#: "tasks" from a later `/tasks/...` route — see `remove_agent`.
@router.patch("/{agent_id:int}", response_model=AgentOut)
async def set_agent(agent_id: int, body: AgentPatch | None = None,
                    enabled: bool | None = Query(None),
                    pr: Project = Depends(require_project("admin")),
                    _: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if enabled is not None:
        # Disabling is remembered; offline is recomputed from last_seen.
        a.status = "offline" if enabled else "disabled"
    if body is not None:
        if body.name is not None:
            # Taken verbatim. The suffix belongs to ENROLMENT, where
            # the name is generated and nobody is watching; a person
            # typing a name into the dialog has decided what they want
            # it called, and re-imposing a discriminator there would be
            # the tool arguing with its operator. Collisions become
            # possible again at that point, which is the operator's
            # call to make. Bounded only so a long paste cannot exceed
            # the column and turn a rename into a 500.
            a.name = body.name.strip()[:128] or a.name
        if body.priority is not None:
            a.priority = body.priority
        if body.parallel_override is not None:
            # 0 means "back to automatic", stored as NULL so there is
            # one representation of "no opinion" rather than two.
            a.parallel_override = body.parallel_override or None
        if body.scan_countries is not None:
            bad = [c for c in body.scan_countries
                   if not re.fullmatch(r"[A-Za-z]{2}", str(c).strip())]
            if bad:
                raise HTTPException(
                    422, f"not ISO 3166-1 alpha-2 country codes: {bad[:5]}")
            a.scan_countries = countrygate.render(body.scan_countries)
        if body.regions is not None:
            # Normalised on the way in so "JP, eu " and "jp,eu" are the
            # same thing when the dispatcher compares them.
            a.regions = ",".join(
                sorted({r.strip().lower() for r in body.regions.split(",")
                        if r.strip()})) or None
        if body.notes is not None:
            a.notes = body.notes
        if body.listen_tcp is not None or body.listen_udp is not None:
            # `admin` on the project, like everything else in this
            # handler. Opening a port on the engagement's own
            # infrastructure and inviting a connection to it is not a
            # readonly act.
            refused = await listeners.set_for_agent(
                session, a, tcp=body.listen_tcp, udp=body.listen_udp)
            if refused:
                raise HTTPException(422, "; ".join(refused[:5]))
        if body.debug is not None:
            # Turning it off drops what was already collected. The
            # store is a diagnostic buffer, not a record: it names the
            # hosts the ghost was scanning, and leaving it behind
            # after the question has been answered is how a debugging
            # aid turns into a second copy of the engagement.
            a.debug = bool(body.debug)
            if not a.debug:
                await session.execute(
                    delete(AgentDebugLog).where(
                        AgentDebugLog.agent_id == a.id))
        # The decoy page. Each None leaves its field alone, so a client
        # sending neither keeps what it has; the Ghost reads the new value
        # on its next register.
        if body.welcome_enabled is not None:
            a.welcome_enabled = bool(body.welcome_enabled)
        if body.welcome_port is not None:
            a.welcome_port = body.welcome_port
    await session.commit()
    await broker.publish("agents", action="update", project=pr.code)
    return _agent_out(a, pr.code, ceiling=_project_ceiling(pr))


#: Where the built agent binaries are looked for, in order. The image
#: builds them into the first; a development checkout has them in the
#: second after `make release`.
GHOST_DIRS = (
    Path("/app/ghost-dist"),
    Path(__file__).resolve().parents[3] / "ghost" / "dist",
)

GHOST_BINARIES = {
    ("linux", "amd64"): "ghost-linux-amd64",
    ("linux", "arm64"): "ghost-linux-arm64",
    ("darwin", "amd64"): "ghost-darwin-amd64",
    ("darwin", "arm64"): "ghost-darwin-arm64",
    ("windows", "amd64"): "ghost-windows-amd64.exe",
    ("windows", "arm64"): "ghost-windows-arm64.exe",
}


def _ghost_binary(name: str) -> Path | None:
    for d in GHOST_DIRS:
        p = d / name
        # resolve() then check containment: the name comes from a fixed
        # table rather than the caller, but a path join that can be
        # talked out of its directory is worth closing anyway.
        try:
            rp = p.resolve()
            if rp.is_file() and rp.is_relative_to(d.resolve()):
                return rp
        except (OSError, ValueError):
            continue
    return None


@router.get("/downloads")
async def list_downloads(_: User = Depends(get_current_user)):
    """Which agent binaries this Oddjob can hand out.

    Reported rather than assumed, because an image built without the
    Go stage has none, and a download button that 404s looks like a
    bug rather than a missing build.
    """
    out = []
    for (goos, arch), name in sorted(GHOST_BINARIES.items()):
        p = _ghost_binary(name)
        out.append({"os": goos, "arch": arch, "name": name,
                    "available": p is not None,
                    "bytes": p.stat().st_size if p else 0})
    return {"builds": out,
            "any": any(b["available"] for b in out)}


@router.get("/download/{goos}/{arch}")
async def download_agent(goos: str, arch: str,
                         _: User = Depends(get_current_user)):
    """Hand over the agent binary for a platform.

    Behind a session on purpose. It is a static, non-secret artefact,
    but an unauthenticated endpoint serving an executable from the
    engagement's own server is a thing worth not having.
    """
    name = GHOST_BINARIES.get((goos.lower(), arch.lower()))
    if name is None:
        raise HTTPException(
            404, f"no build for {goos}/{arch}. Available: "
                 f"{', '.join(f'{o}/{a}' for o, a in sorted(GHOST_BINARIES))}")
    p = _ghost_binary(name)
    if p is None:
        raise HTTPException(
            503, f"this Oddjob has no {goos}/{arch} agent binary. They are "
                 f"built into the image; in a development checkout run "
                 f"`make release` in ghost/.")
    return FileResponse(p, filename=name,
                        media_type="application/octet-stream")


class ReachOut(BaseModel):
    ok: bool
    detail: str
    status: dict | None = None


@router.post("/{agent_id}/reach", response_model=ReachOut)
async def reach_agent(agent_id: int,
                      pr: Project = Depends(require_project("user")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Call into the agent, instead of waiting for it to call us.

    This is the other half of call-in mode, which until now was only a
    stored URL: Oddjob never actually reached in, so the mode was a
    label. It is useful for two things — telling an agent to poll now
    rather than at its next heartbeat, and answering "is it actually
    alive?" when the heartbeat is merely late.

    The request is signed with this instance's private key. The agent
    pinned the matching public key at enrollment and checks it, so
    reaching an agent proves to *it* that the caller is the Oddjob it
    enrolled with -- not merely someone who found the port.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if not a.call_in_url:
        raise HTTPException(
            409, f"{a.name} has not advertised a reachable address. It is "
                 f"running in {a.connection_mode} mode; an agent that dials "
                 f"out does not need one.")

    priv, _pub = await server_identity(session)
    url = a.call_in_url.rstrip("/") + "/poll"
    path = urlsplit(url).path or "/"
    ts = str(int(time.time()))
    nonce = secrets.token_urlsafe(12)
    headers = {
        "X-Ghost-Timestamp": ts,
        "X-Ghost-Nonce": nonce,
        "X-Ghost-Signature": agentcrypto.sign(priv, "POST", path, b"", ts, nonce),
        "Content-Type": "application/json",
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as c:
            r = await c.post(url, headers=headers)
    except httpx.HTTPError as e:
        # A failure to reach it is a fact about the network between
        # here and there, not about the agent. Said that way round so
        # nobody concludes the host is down when the route is.
        raise HTTPException(
            502, f"could not reach {a.name} at {a.call_in_url}: {e}. That is "
                 f"this server's view of the path, not proof the agent is down.") from e
    if r.status_code >= 300:
        raise HTTPException(
            502, f"{a.name} refused the call ({r.status_code}): "
                 f"{r.text[:200]}")
    try:
        body = r.json()
    except ValueError:
        body = None
    return ReachOut(ok=True, detail=f"{a.name} answered and was asked to poll",
                    status=body if isinstance(body, dict) else None)


class ReEnrolled(BaseModel):
    agent: AgentOut
    enroll_token: str
    enroll_expires_at: datetime
    server_public_key: str
    server_kex_public_key: str
    #: Both rotate on a re-enrol, so both have to come back. Returning
    #: only the enrolment token meant a CALL-IN agent could be rotated
    #: but never restarted: the server had a new call-in key, the
    #: operator had no way to learn it, and the agent could not be
    #: reached again. Replacing the agent was the only way out, which
    #: threw away its name and everything it had ever run.
    callback_key: str
    call_in_key: str
    #: What the operator has to do on the host, because the agent will
    #: not recover on its own.
    instructions: str


@router.post("/{agent_id}/reenroll", response_model=ReEnrolled)
async def reenroll_agent(agent_id: int,
                         pr: Project = Depends(require_project("admin")),
                         _: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Issue a fresh one-time token for an agent that already exists.

    For rotating an agent's keys, and for bringing one enrolled before
    end-to-end encryption onto the sealed channel. Creating a new agent
    would do the same for the channel and orphan everything this one
    has done — its name, its task history, what it found — so the
    record is kept and only the keys change.

    The identity on the host stops working the moment this is called.
    That is the point: a rotation that leaves the old key usable has
    rotated nothing. The agent cannot recover on its own, because the
    key it holds is no longer one the server knows, so the response
    says exactly what to do on the host.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")

    _, server_pub = await server_identity(session)
    _, server_kex_pub = await server_kex(session)

    cb_raw, cb_hash = new_agent_key()
    ci_raw, ci_hash = new_agent_key()
    tok_raw, tok_hash = new_agent_key()
    expires = datetime.now(UTC) + ENROLL_TTL

    # The old identity goes now, not when the new one is redeemed. An
    # agent whose keys are being rotated because they may be exposed
    # must stop being accepted immediately, and an unredeemed token is
    # not a reason to keep trusting the key it replaces.
    a.public_key = None
    a.kex_public_key = None
    a.enroll_used_at = None
    a.enroll_token_hash = tok_hash
    a.enroll_expires_at = expires
    a.callback_key_hash = cb_hash
    a.call_in_key_hash = ci_hash
    await session.commit()
    await session.refresh(a)
    await broker.publish("agents", action="reenroll", project=pr.code)

    return ReEnrolled(
        agent=_agent_out(a, pr.code, ceiling=_project_ceiling(pr)),
        enroll_token=tok_raw, enroll_expires_at=expires,
        callback_key=cb_raw, call_in_key=ci_raw,
        server_public_key=server_pub, server_kex_public_key=server_kex_pub,
        instructions=(
            f"{a.name} will fail to authenticate from now until it redeems "
            f"this token. On the host: stop the agent, delete identity.json "
            f"from its workdir (the old keypair is no longer accepted), and "
            f"start it again with --enroll and this token. In Docker, "
            f"removing the state volume does the same thing."))


@router.post("/{agent_id}/kill", response_model=AgentOut)
async def kill_agent(agent_id: int,
                     pr: Project = Depends(require_project("admin")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Stop an agent, without losing what it found.

    Three things at once, because any one alone leaves a way back in:
    the record is disabled so its credential is refused, its unstarted
    tasking is cancelled so a reconnecting process finds nothing to do,
    and the next heartbeat is answered with an instruction to exit.

    Deliberately not a delete. The tasks carry the output of scans that
    already ran against the client's estate, and that is evidence --
    see `remove_agent`, which will not throw it away by accident
    either. An agent that cannot reach the network any more still has a
    history worth keeping.

    **A cloud Ghost is also terminated**: its EC2 instance destroyed and
    its Elastic IP released, on the account it was launched from. One kill
    path for every Ghost, from the UI, the API and MCP alike -- a cloud
    Ghost locked out but still running is an instance billing for nothing
    on an address a target may be watching. The lockout happens first and
    stands even if AWS refuses the terminate; that failure is left on the
    row (`cloud_state` "error", `cloud_note`) and in the audit line, and
    killing it again retries the terminate.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    r = await _kill_one(session, a)
    # Not the per-target timeline: an Event hangs off a target and an
    # agent is not one, so inventing a target_id to get a line would
    # put a false entry on a real host. The audit trail is keyed on
    # time rather than on an asset, which is the right shape for this.
    await audit.record(session, "ui", "ghost.kill", user=user,
                       project_code=pr.code,
                       detail=f"killed {a.name}"
                              + (f", cancelled {r['cancelled']} queued task(s)"
                                 if r["cancelled"] else "")
                              + (f", closed {r['running_closed']} in flight"
                                 if r["running_closed"] else "")
                              + (f"; {r['cloud']}" if r["cloud"] else ""),
                       commit=True)
    await broker.publish("agents", action="killed", project=pr.code)
    return _agent_out(a, pr.code, ceiling=_project_ceiling(pr))


@router.post("/{agent_id}/pause", response_model=AgentOut)
async def pause_agent(agent_id: int,
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Tell a Ghost to stop accepting new work, without stopping it.

    The reversible counterpart to `kill`. A paused Ghost stays enrolled,
    stays online, keeps heartbeating and finishes whatever it is already
    running -- it is simply handed nothing new until `resume`. Nothing is
    cancelled: "stop accepting work" is about the queue ahead of it, not
    the work in its hands, and failing its running tasks is what `kill`
    is for.

    Idempotent: pausing an already-paused Ghost keeps the original
    `paused_at` rather than resetting the clock, so "paused since" stays
    true across a double click.

    Not available on a killed Ghost -- `disabled` already takes no work
    and is not coming back, so a pause on top would be a control that
    reads as meaningful and changes nothing.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if a.status == "disabled":
        raise HTTPException(409, "this Ghost has been killed; there is no "
                                 "work to pause")
    already = a.paused_at is not None
    if not already:
        a.paused_at = datetime.now(UTC)
        # Keyed on the ghost like the rest of its timeline (enroll, ip
        # rotations, results) rather than on a target, because an Event
        # hangs off a target and a Ghost is not one. Attributed to the
        # operator who did it -- `user=` -- since a person made this call.
        await audit.record(session, "ui", "ghost.pause", user=user,
                           project_code=pr.code,
                           detail=f"{a.name} paused — stopped accepting new work",
                           commit=True)
        await broker.publish("agents", action="paused", project=pr.code)
    return _agent_out(a, pr.code, ceiling=_project_ceiling(pr))


@router.post("/{agent_id}/resume", response_model=AgentOut)
async def resume_agent(agent_id: int,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Let a paused Ghost accept work again.

    Clears the operator pause so the dispatcher may hand it tasks once
    more. Idempotent: resuming a Ghost that is not paused is a no-op that
    writes no timeline entry, so a stray click does not litter the log.

    Deliberately does NOT touch `drain_requested_at`: an autoscaler
    scale-down is a different decision with a different owner, and a
    resume must not quietly cancel a termination the operator never asked
    about.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if a.paused_at is not None:
        a.paused_at = None
        await audit.record(session, "ui", "ghost.resume", user=user,
                           project_code=pr.code,
                           detail=f"{a.name} resumed — accepting work again",
                           commit=True)
        await broker.publish("agents", action="resumed", project=pr.code)
    return _agent_out(a, pr.code, ceiling=_project_ceiling(pr))


@router.post("/{agent_id}/set-ip-hold", response_model=AgentOut)
async def set_ip_hold(agent_id: int,
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Hold a Ghost's egress IP by hand so it will not rotate.

    The twin of `clear-ip-hold`, and the manual counterpart to the two
    automatic holds: a confirmed subdomain takeover writes one, and an open
    C2 listener computes one live. This writes a PERSISTENT hold to the row
    — `ip_hold_at` with the reason "Held by operator" — for when an operator
    wants the address pinned for a reason Oddjob cannot see (a phishing
    lure still in flight, a callback expected on an old address). It does
    not expire; the operator clears it from the same menu.

    `user` on the project, the same level as cycling and clearing: pinning
    an address is operational, not the admin decision that terminating is.
    Idempotent — a hold on an already-held Ghost keeps the existing reason
    rather than overwriting a takeover's, and writes no line."""
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if a.ip_hold_at is None:
        a.ip_hold_at = datetime.now(UTC)
        a.ip_hold_reason = "Held by operator"
        await audit.record(session, "ui", "ghost.ip_hold.set", user=user,
                           project_code=pr.code,
                           detail=f"{a.name} IP put on hold by operator",
                           commit=True)
        await broker.publish("agents", action="ip_hold_set", project=pr.code)
    return _agent_out(a, pr.code, ceiling=_project_ceiling(pr))


@router.post("/{agent_id}/clear-ip-hold", response_model=AgentOut)
async def clear_ip_hold(agent_id: int,
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Release the hold on a Ghost's egress IP so it may rotate again.

    A hold is set automatically when a subdomain takeover is confirmed, to
    stop the next scheduled rotation moving the address out from under the
    evidence. Clearing it is the deliberate act that says the finding has
    been captured (or dismissed) and the address is free to move — which is
    why it is a button an operator presses, not something that lapses on a
    timer. `user` on the project: releasing a hold is operational, the same
    level as pausing. Idempotent; a clear on a Ghost that is not held is a
    no-op that writes no line."""
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if a.ip_hold_at is not None:
        was = a.ip_hold_reason
        a.ip_hold_at = None
        a.ip_hold_reason = None
        await audit.record(session, "ui", "ghost.ip_hold.clear", user=user,
                           project_code=pr.code,
                           detail=f"{a.name} IP hold cleared"
                                  + (f" (was: {was})" if was else ""),
                           commit=True)
        await broker.publish("agents", action="ip_hold_cleared", project=pr.code)
    return _agent_out(a, pr.code, ceiling=_project_ceiling(pr))


@router.get("/{agent_id}/log", response_model=list[dict])
async def agent_log(agent_id: int, limit: int = Query(200, ge=1, le=1000),
                    pr: Project = Depends(require_project("readonly")),
                    _: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Everything that has happened to one Ghost, newest first.

    The Ghost's own slice of the audit trail -- its timeline. Two kinds
    of entry name a Ghost, and both belong here:

      * what the GHOST did, recorded under `username = "ghost:<name>"`:
        enrolled an identity, (re)registered, rotated its egress IP,
        returned a task result, retired;
      * what an OPERATOR did TO it, recorded under their own username
        with the Ghost named in the message: killed, paused, resumed,
        proxying turned on or off.

    So the filter is "names this Ghost", by the reliable key OR by the
    message, and it is scoped to this project first. A Ghost's name is
    unique within its project and carries a random suffix
    (`unique_agent_name`), so the message match cannot stray onto another
    Ghost; the worst a collision could do is show one extra operator line,
    never another engagement's data, which the project scope already rules
    out.

    Audit source, NOT the per-target `Event` timeline, for the reason the
    `kill` handler gives: an Event hangs off a target and a Ghost is not
    one.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    who = f"ghost:{a.name}"
    rows = (await session.execute(
        select(AuditEvent)
        .where(AuditEvent.project_code == pr.code,
               or_(AuditEvent.username == who,
                   AuditEvent.detail.ilike(f"%{a.name}%")))
        .order_by(AuditEvent.at.desc(), AuditEvent.id.desc())
        .limit(limit))).scalars().all()
    return [{"id": r.id,
             "at": r.at.isoformat() if r.at else None,
             "action": r.action,
             "username": r.username,
             # True when the Ghost itself wrote the line, so the UI can
             # tell "the Ghost did X" from "someone did X to the Ghost".
             "by_ghost": r.username == who,
             "detail": r.detail} for r in rows]


async def _kill_one(session: AsyncSession, a: Agent) -> dict:
    """Disable one agent, fail its queued and in-flight work, terminate it if
    it is a cloud Ghost. Commits. Returns a per-agent summary line.

    The shared core of `kill_agent` and the bulk `kill_agents`: one lockout
    path, so a Ghost killed in a batch is disabled, has its work closed and its
    cloud instance terminated by exactly the same code as one killed on its
    own. Deliberately does NOT audit or publish -- the caller does, because a
    batch wants one summary line and one broadcast, not one per Ghost.
    """
    a.status = "disabled"
    # Queued work is pointless now. Work already RUNNING is closed out
    # too, which this deliberately did not do: the reasoning was that
    # the process might still be alive and would report back. It
    # cannot. `submit_result` authenticates with `agent_from_key`,
    # which refuses a disabled agent, so a killed agent's result is
    # rejected at the door — and the task sat in `running` for the rest
    # of the engagement, inflating every count that reads it and
    # looking to an operator like a scan still in progress.
    cancelled = running_closed = 0
    now = datetime.now(UTC)
    for t in (await session.execute(
            select(AgentTask).where(
                AgentTask.agent_id == a.id,
                AgentTask.status.in_(("queued", "claimed", "running")))
            .order_by(AgentTask.id).with_for_update())).scalars():
        was = t.status
        await _discard_signin(session, t)
        t.status = "failed"
        t.finished_at = now
        if was == "queued":
            t.error = "cancelled: the agent was killed before this task started"
            cancelled += 1
        else:
            t.error = ("the agent was killed while this was running. Its "
                       "credential is refused from that moment, so it could "
                       "not have reported a result even if the scan finished.")
            running_closed += 1
    await session.commit()
    await session.refresh(a)
    cloud = await _terminate_on_kill(session, a)
    return {"id": a.id, "name": a.name, "cancelled": cancelled,
            "running_closed": running_closed, "cloud": cloud}


async def _terminate_on_kill(session: AsyncSession, a: Agent) -> str | None:
    """Terminate a killed cloud Ghost's instance and release its address.
    Returns a line for the audit log, or None for a hand-deployed Ghost (or
    one whose instance is already gone). Never raises: the kill has already
    happened, and a refusal from AWS is recorded on the row instead."""
    if (a.cloud_account_id is None or not a.cloud_instance_id
            or a.cloud_state == "terminated"):
        return None
    acct = await session.get(CloudAccount, a.cloud_account_id)
    if acct is None:
        return (f"instance {a.cloud_instance_id} NOT terminated: its cloud "
                "account is gone")
    iid = a.cloud_instance_id
    try:
        await cloudaws.terminate(session, a, acct)
    except cloudaws.CloudError as e:
        await session.refresh(a)
        return f"instance {iid} NOT terminated: {e}"
    a.retired_at = datetime.now(UTC)
    a.retired_reason = "cloud instance terminated"
    await session.commit()
    await session.refresh(a)
    return (f"terminated instance {iid}"
            + (f" (Elastic IP not released: {cloudaws.leaked_of(a)}; the "
               "sweep will retry)" if cloudaws.leaked_of(a)
               else ", Elastic IP released"))


class BulkKillIn(BaseModel):
    """Which Ghosts to kill: named, or all of them by type.

    At least one of `ids` or `all` -- an empty body killing every Ghost on the
    engagement would be too easy to send by accident. `all` with `include_cloud`
    false (the default) kills the hand-deployed and public-service fleet and
    SPARES the Ghosts Oddjob provisioned in the cloud, because killing one of
    those also TERMINATES its instance and releases its Elastic IP -- an
    irreversible, billable act that should be asked for, not defaulted into. A
    named cloud Ghost in `ids` is likewise skipped unless `include_cloud` is
    set, so a copied list of ids can never terminate cloud infrastructure by
    surprise. `dry_run` reports what would happen and changes nothing.
    """
    ids: list[int] = Field(default_factory=list, max_length=5000)
    all: bool = False
    include_cloud: bool = False
    dry_run: bool = False


#: `/kill-batch` is a literal single segment, declared before the `/{agent_id}`
#: routes below so Starlette matches it in order rather than trying to read
#: "kill-batch" as an agent id.
@router.post("/kill-batch", response_model=dict)
async def kill_agents(body: BulkKillIn,
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Kill many Ghosts at once -- the bulk form of `kill_agent`.

    Each selected Ghost is disabled, its queued and in-flight work failed, and
    a cloud Ghost is also terminated -- the same lockout as one at a time,
    through `_kill_one`. A Ghost already disabled is reported in `skipped` and
    left alone (its cloud instance, if any, is not re-terminated here; use the
    single kill to retry that). The cloud fleet is spared by default -- see
    `BulkKillIn` for why.
    """
    if not (body.ids or body.all):
        raise HTTPException(
            422, "name Ghosts in `ids`, or set `all` to kill every active "
                 "Ghost on the engagement (cloud Ghosts are spared unless "
                 "`include_cloud` is set)")
    q = select(Agent).where(Agent.project_id == pr.id)
    if body.ids:
        q = q.where(Agent.id.in_(body.ids))
    elif not body.include_cloud:
        # A Ghost Oddjob provisioned in the cloud carries an instance id; a
        # hand-deployed or public-service one does not. `all` spares the former
        # so a wind-down of the throwaway fleet does not silently terminate the
        # cloud infrastructure with it. (`_terminate_on_kill` keys on the same
        # field, so this is the exact set that a kill would terminate.)
        q = q.where(Agent.cloud_instance_id.is_(None))
    cand = (await session.execute(q.order_by(Agent.name))).scalars().all()

    skipped: dict[str, str] = {}
    to_kill: list[Agent] = []
    for a in cand:
        if a.cloud_instance_id is not None and not body.include_cloud:
            # Reached only via `ids` (the `all` query already excluded these):
            # a named cloud Ghost, no opt-in to terminate. Refuse rather than
            # surprise the caller with a destroyed instance.
            skipped[str(a.id)] = ("a cloud Ghost; killing it terminates its "
                                  "instance. Set include_cloud to do that.")
        elif a.status == "disabled":
            skipped[str(a.id)] = "already disabled"
        else:
            to_kill.append(a)
    if body.ids:
        found = {a.id for a in cand}
        for i in body.ids:
            if i not in found:
                skipped[str(i)] = "no such agent"

    if body.dry_run:
        return {"dry_run": True,
                "would_kill": [{"id": a.id, "name": a.name,
                                "cloud": a.cloud_instance_id is not None}
                               for a in to_kill],
                "skipped": skipped}

    killed = [await _kill_one(session, a) for a in to_kill]
    if killed:
        n_cloud = sum(1 for r in killed if r["cloud"])
        await audit.record(session, "ui", "ghost.kill", user=user,
                           project_code=pr.code,
                           detail=f"bulk kill: {len(killed)} Ghost(s) disabled"
                                  + (f", {n_cloud} cloud instance(s) terminated"
                                     if n_cloud else ""), commit=True)
        await broker.publish("agents", action="killed", project=pr.code)
    return {"killed": killed, "skipped": skipped}


#: `{int}` rather than a bare parameter: this route is declared before the
#: `/tasks/...` routes, and an unconstrained segment would swallow the
#: literal word "tasks" as an agent id, so `GET /ghosts/tasks/resources`
#: 422'd on parsing. Agent ids are database integers; nothing else ever
#: reaches this route, so constraining it to digits loses nothing.
@router.delete("/{agent_id:int}", status_code=204)
async def remove_agent(agent_id: int,
                       pr: Project = Depends(require_project("admin")),
                       _: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Remove the agent record. Its task history is kept.

    The FK is SET NULL, not CASCADE: the tasks hold the raw output of
    scans that ran against the client's estate, and losing that because
    someone tidied up an agent list would be losing evidence.

    Work the agent had taken but not finished is closed out here. It
    can never report back -- the thing that was running it is gone --
    and leaving it `claimed` would show an operator a scan that is
    forever about to produce something.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    for t in (await session.execute(
            select(AgentTask).where(
                AgentTask.agent_id == a.id,
                AgentTask.status.in_(("queued", "claimed", "running")))
            .order_by(AgentTask.id).with_for_update())).scalars():
        await _discard_signin(session, t)
        t.status = "failed"
        t.error = f"the agent {a.name} was deleted while this task was pending"
        t.finished_at = datetime.now(UTC)
    await session.commit()
    await session.delete(a)
    await session.commit()
    await broker.publish("agents", action="deleted", project=pr.code)


@router.post("/{agent_id}/tasks", response_model=TaskOut, status_code=201)
async def create_task(agent_id: int, body: TaskIn,
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Queue work for an agent.

    The kind is checked here rather than on the agent: an unknown kind
    should be refused by the thing that knows the catalogue, not
    discovered by a privileged process on someone else's network.
    """
    a = await session.get(Agent, agent_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, "no such agent")
    if body.kind in ("browser_record", "browser_replay"):
        raise HTTPException(422, "start browser work from the Credentials account routes")
    if body.kind in OWN_ROUTE_KINDS:
        raise HTTPException(422, OWN_ROUTE_KINDS[body.kind])
    if body.kind not in TASK_KINDS:
        raise HTTPException(
            422, f"unknown task kind {body.kind!r}. Known: "
                 f"{', '.join(sorted(TASK_KINDS))}")
    if body.kind == "install":
        want = [t for t in (body.args.get("tools") or []) if t]
        bad = [t for t in want if t not in INSTALLABLE]
        if not want:
            raise HTTPException(422, "install needs a non-empty `tools` list")
        if bad:
            # An open-ended install instruction to a privileged agent is
            # remote code execution with extra steps.
            raise HTTPException(
                422, f"not installable: {', '.join(bad)}. Allowed: "
                     f"{', '.join(INSTALLABLE)}")
    if why := await missionctx.refusal(session, body.kind, body.args):
        raise HTTPException(403, why)
    await _assert_task_in_scope(session, pr, body.kind, body.args)

    task_args = missionctx.session_args(
        body.kind, _prepare_args(body.kind, body.args, pr))
    # Credentials for the target this task names, when there are any.
    # Merged last so an argument the operator sent still wins over the
    # store; only web kinds read them — see CRED_TASK_KINDS.
    # Never for a mission: nobody is there to decide to sign in.
    if body.kind in CRED_TASK_KINDS and missionctx.current() is None:
        from ..credauth import auth_args_for_host
        for h in task_hosts(task_args):
            ca = await auth_args_for_host(session, pr.id, h)
            if ca:
                task_args.update(ca)
                break
    if body.kind == "nmap":
        task_args = {**task_args, "addressed_to": a.id}
    t = AgentTask(agent_id=a.id, project_id=pr.id, requested_by=user.id,
                  mission_id=missionctx.current(),
                  kind=body.kind,
                  args=json.dumps(task_args),
                  region=(body.region or "").strip().lower() or None,
                  import_as=body.import_as or TASK_KINDS.get(body.kind),
                  priority=PRIORITY_NORMAL if body.priority is None else body.priority,
                  status="queued")
    session.add(t)
    await session.flush()
    await _record_tasking(session, pr, body.kind, task_args, user,
                          a, t.id)
    await writeback.queued(session, pr.id, t)
    await session.commit()
    await session.refresh(t)
    await broker.publish("agents", action="task", project=pr.code)
    out = _task_out(t, pr.code)
    out.warning = await _nobody_can_run(session, pr.id, body.kind, a, task_args)
    return out


@router.get("/routing", response_model=RoutingOut)
async def read_routing(pr: Project = Depends(require_project("readonly")),
                       _: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    eligible = await _eligible_agents(session, pr.id)
    pending = (await session.execute(
        select(func.count(AgentTask.id)).where(
            AgentTask.project_id == pr.id, AgentTask.agent_id.is_(None),
            AgentTask.status == "queued"))).scalar_one()
    running = (await session.execute(
        select(func.count(AgentTask.id)).where(
            AgentTask.project_id == pr.id,
            AgentTask.status.in_(("claimed", "running"))))).scalar_one()
    # Finished within the hour, which is a RATE rather than a running
    # total: a lifetime count climbs whether or not anything has
    # happened since the operator last looked, which is the question
    # being asked.
    done_1h = (await session.execute(
        select(func.count(AgentTask.id)).where(
            AgentTask.project_id == pr.id,
            AgentTask.finished_at.is_not(None),
            AgentTask.finished_at >= datetime.now(UTC) - timedelta(hours=1)
        ))).scalar_one()
    first = eligible[0] if eligible else None
    mode = (pr.ghost_mode or "mesh").lower()
    return RoutingOut(
        # The setting as stored: 0 is unlimited, which the UI shows
        # as such rather than as a number.
        mode=mode, max_parallel=max(0, int(pr.ghost_max_parallel or 0)),
        running_tasks=int(running), completed_last_hour=int(done_1h),
        scan_countries=sorted(countrygate.parse(pr.scan_countries)),
        geoip_available=await geoip.enabled(session),
        current_primary=first.id if (mode == "primary" and first) else None,
        current_primary_name=first.name if (mode == "primary" and first) else None,
        eligible=len(eligible), unassigned_tasks=pending,
        kind_limits=kind_limits(pr))


@router.put("/routing", response_model=RoutingOut)
async def set_routing(body: RoutingIn,
                      pr: Project = Depends(require_project("admin")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    if body.mode is not None:
        mode = (body.mode or "").strip().lower()
        if mode not in GHOST_MODES:
            raise HTTPException(422, f"mode is one of {', '.join(GHOST_MODES)}")
        pr.ghost_mode = mode
    if body.max_parallel is not None:
        pr.ghost_max_parallel = int(body.max_parallel)
    if body.scan_countries is not None:
        # Settable with geolocation off. Refusing would mean an
        # operator cannot write down where an engagement is authorised
        # until the licence key is in, and the authorisation is a fact
        # about the engagement either way. It simply does not bite
        # until there is a database to resolve a country with, which
        # is what `geoip_available` tells the UI.
        bad = [c for c in body.scan_countries
               if not re.fullmatch(r"[A-Za-z]{2}", str(c).strip())]
        if bad:
            raise HTTPException(
                422, f"not ISO 3166-1 alpha-2 country codes: {bad[:5]}")
        pr.scan_countries = countrygate.render(body.scan_countries)
    if body.kind_limits is not None:
        lim = kind_limits(pr)
        for kind, n in body.kind_limits.items():
            kind = (kind or "").strip()
            if kind not in TASK_KINDS:
                raise HTTPException(
                    422, f"{kind!r} is not a task kind; one of "
                         f"{', '.join(sorted(TASK_KINDS))}")
            if not isinstance(n, int) or not 0 <= n <= 64:
                raise HTTPException(
                    422, f"the limit for {kind} is 0 (none) to 64, not {n!r}")
            if n == 0:
                lim.pop(kind, None)
            else:
                lim[kind] = n
        pr.ghost_kind_limits = json.dumps(lim, sort_keys=True) if lim else None
    await session.commit()
    await broker.publish("agents", action="routing", project=pr.code)
    return await read_routing(pr=pr, _=_, session=session)


class BulkTaskIn(BaseModel):
    """One task per subject, created in one request."""
    kind: str
    #: One task is made for each of these, with `targets` set to it.
    subjects: list[str] = Field(min_length=1, max_length=5000)
    #: Everything else the tasks share — ports, flags, mode.
    args: dict = {}
    #: Address them all to one agent, or leave null for the pool.
    agent_id: int | None = None
    region: str | None = None
    rescan_unresponsive: bool = Field(
        False,
        description="Look a subject up again even though a previous run "
                    "answered it with nothing. Off by default, so a sweep "
                    "does not re-ask questions already answered. Only "
                    "affects the lookup kinds; a subject whose previous "
                    "lookup errored or timed out is never skipped and so "
                    "needs no flag to retry.")
    rescan: bool = Field(
        False,
        description="Crawl a URL that has already been crawled. Off by "
                    "default: katana and gobuster send real traffic to a "
                    "client, and a site that has been walked has been "
                    "walked. Worth turning on when paths have been added "
                    "since. Only affects the web discovery kinds; it is "
                    "the same decision the Enumerate dialog calls Kitchen "
                    "Sink.")
    #: Every task in the sweep lands in this band. See TaskIn.priority.
    priority: str | int | None = Field(
        None, description="critical | high | normal | low (default normal)")

    @field_validator("priority")
    @classmethod
    def _band(cls, v):
        return parse_priority(v)


async def queue_per_host(session: AsyncSession, pr: Project, kind: str,
                         subjects: list[str], args: dict, user: User,
                         agent: Agent | None = None,
                         region: str | None = None,
                         source: str = "ui",
                         rescan_unresponsive: bool = False,
                         rescan: bool = False,
                         priority: int | None = None) -> dict:
    """One task per subject, scope-checked individually.

    The single implementation behind both the bulk endpoint and the
    assistant's enumerate tool. Shared deliberately: the scope gate, the
    per-host split and the timeline record are the parts that must not
    differ depending on whether a human clicked or a sentence asked, and
    the surest way to keep them identical is to have one copy.

    Scope is checked per subject. One target being out of scope is not a
    reason to refuse the other 1,737, so refusals come back named.

    **A web URL that has already been crawled is not crawled again**
    unless `rescan` says to. katana and gobuster both send real
    traffic to a client to answer a question that has an answer
    already, so repeating one is a decision somebody makes rather
    than something a double-click can cause. Reported as
    `already_done`, distinct from `already_queued`.

    A lookup subject that has already been answered with a definite
    nothing is skipped and reported as skipped -- not refused, and not
    silently dropped. `rescan_unresponsive` turns that off for one run.
    Only the lookup kinds are filtered: "no open ports" from a port
    scan is a result about a moment, and declining to look again would
    be a different and much stronger claim than this knows how to make.
    """
    # The engagement's dates and technique ceiling, once. These are
    # facts about the engagement, not about a subject, so there is no
    # subset of the batch that is allowed and the whole call fails.
    if kind in OWN_ROUTE_KINDS:
        # The assistant's tasking tool comes through here too; see
        # OWN_ROUTE_KINDS for why these kinds have a door of their own.
        raise HTTPException(422, OWN_ROUTE_KINDS[kind])
    _roe = roe.refusal(pr, kind)
    if _roe is not None:
        raise HTTPException(ROE_STATUS,
                            f"a {kind} task on {pr.code} was refused: {_roe}")
    idx = await index_for(session, pr.id)
    # The caller's OTHER arguments, once, before anything is queued.
    #
    # The loop below checks each subject and nothing else, and the
    # subject only ever replaces `targets` in the stored args --
    # `{**args, "targets": [subject]}`. Everything else the caller
    # sent went through untouched and unexamined, and `extra` is
    # spliced onto the scanner's command line ahead of the targets,
    # where nmap and masscan accept bare targets perfectly happily.
    # A decoy under `targets` and a range under `extra` was a full
    # scan of anything on the internet with every gate reporting
    # "in scope".
    #
    # The whole call fails rather than a subject: these arguments
    # apply to every task the batch would create, so there is no
    # subset of it that is allowed.
    # katana's defaults, and a refusal of any argument that would
    # widen its scope, before anything is checked or queued.
    args = _prepare_args(kind, args, pr)
    _rest = {k: v for k, v in (args or {}).items()
             if k not in scopegate.TARGET_KEYS}
    _bad = scopegate.check_task_targets(idx, _rest) if idx.defined else None
    if _bad is not None:
        raise scopegate.refuse(_bad, "a task argument")
    # Loaded once for the batch, and only for the kind that can use
    # it. See the carve-out at the foot of scopegate.py: a DNS
    # lookup of a hop an in-scope host's own CNAME points at is
    # allowed, because without it the takeover detector can never
    # reach a verdict -- and nothing else is.
    hops: set[str] = set()
    if kind in scopegate.RESOLVE_ONLY_KINDS:
        hops = await scopegate.cname_hops(session, pr.id)
    created: list[int] = []
    refused: dict[str, str] = {}
    by_cname: list[str] = []
    skipped: dict[str, int] = {}
    already: list[str] = []
    repeated: list[str] = []
    seen: set[str] = set()

    # One query for the whole batch rather than one per subject.
    quiet: dict[str, int] = {}
    if not rescan_unresponsive:
        quiet = await lookuphistory.answered_empty(session, pr.id, kind,
                                                   list(subjects))

    # One run of a tool against one subject is one task. A second task
    # for a subject whose first has not finished is not more work, it
    # is the same work twice: the same requests to the same host, and
    # two results that have to be reconciled.
    #
    # Enforced HERE rather than trusted to each caller. The standing
    # orders filter on their own history and the dialogs filter on
    # theirs, and when one of those filters was wrong this had no
    # floor -- a single project accumulated five queued copies of the
    # same URL and 97,959 tasks. A caller may still ask twice; it just
    # cannot produce two.
    in_flight = await outstanding_subjects(session, pr.id, (kind,))

    # And for web discovery, the stronger floor: not merely "is this
    # happening now" but "has this URL ever been crawled".
    #
    # `outstanding_subjects` alone lets a FINISHED crawl be queued
    # again by anyone who did not consult `owed()` first -- and until
    # now the only thing that did was the dialog's own listing. A
    # second operator, a stale dialog left open while the first
    # queued, the MCP tool, a script: all of them re-crawled a site
    # that had already been crawled, with no flag asked for and
    # nothing in the reply saying it had happened.
    #
    # Per URL, not per host: one host can serve several sites, and
    # `https://h/` and `https://h:8443/` are two different
    # applications that each owe their own crawl.
    #
    # Only the web kinds. "No open ports" from a port scan is a result
    # about a moment and declining to look again would be a much
    # stronger claim than this knows how to make -- the same reasoning
    # the `quiet` filter above is restricted by.
    done: set[tuple[str, str]] = set()
    if kind in WEB_TASK_KINDS and not rescan:
        done = await tasked_subjects(session, pr.id, (kind,))

    # Credentials the batch should carry, loaded once for every host it
    # names. A manual queue is the operator's own decision to scan, and a
    # credential on file for the target is part of what that decision
    # means: the crawl sees the application behind the login, not the
    # login. Only web kinds read them — see CRED_TASK_KINDS.
    from ..credauth import auth_args_for_hosts, host_of
    creds_by_host = (await auth_args_for_hosts(session, pr.id,
                                              [host_of(s) or s for s in subjects])
                     if kind in CRED_TASK_KINDS else {})

    for raw in subjects:
        subject = (raw or "").strip()
        if not subject or subject in seen:
            continue
        seen.add(subject)
        # `as_host`, not the raw subject. A web subject is a URL --
        # katana and gobuster cannot be pointed at a bare hostname --
        # and the scope document names hosts and addresses, never
        # URLs, so asking it about `https://host/` matched nothing and
        # refused every one of them. `check_task_targets` already went
        # through `as_host` for exactly this reason; these two direct
        # callers did not.
        ruling = idx.check(as_host(subject) or subject)
        if not ruling.allowed:
            if scopegate.resolvable_hop(kind, subject, hops):
                # Allowed by the carve-out, not by the scope list,
                # and named back separately so the difference is
                # visible to whoever reads the result.
                by_cname.append(subject)
            else:
                refused[subject] = ruling.reason
                continue
        # After the gate, so an out-of-scope subject still reads as
        # refused. Which of the two it is matters: one is a scope
        # problem to fix, the other is this run declining to repeat
        # itself.
        if subject in quiet:
            skipped[subject] = quiet[subject]
            continue
        if (kind, subject.lower()) in in_flight:
            already.append(subject)
            continue
        # Reported separately from `already`, because the two are
        # different facts and the operator acts on them differently:
        # one is "wait for it", the other is "it has been done, pass
        # rescan if you want it again".
        if (kind, subject.lower()) in done:
            repeated.append(subject)
            continue
        task_args = {**args, "targets": [subject]}
        # Merged last so a hand-sent argument still wins over the store.
        h = host_of(subject) or subject.lower()
        if creds_by_host.get(h):
            task_args.update(creds_by_host[h])
        if agent and kind == "nmap":
            task_args["addressed_to"] = agent.id
        t = AgentTask(
            agent_id=agent.id if agent else None, project_id=pr.id,
            requested_by=user.id, kind=kind,
            args=json.dumps(task_args),
            region=region,
            import_as=TASK_KINDS.get(kind),
            priority=PRIORITY_NORMAL if priority is None else priority,
            status="queued")
        session.add(t)
        await session.flush()
        await _record_tasking(session, pr, kind, task_args, user,
                              agent, t.id)
        created.append(t.id)

    await session.commit()
    await broker.publish("agents", action="task", project=pr.code)
    await audit.record(session, source, f"{kind}.bulk", user=user,
                       project_code=pr.code,
                       detail=f"queued {len(created)} {kind} task(s), one "
                              f"per target"
                              + (f"; {len(by_cname)} allowed as CNAME hops"
                                 if by_cname else "")
                              + (f"; {len(refused)} refused" if refused else "")
                              + (f"; {len(skipped)} already answered empty"
                                 if skipped else "")
                              + (f"; {len(already)} already in flight"
                                 if already else "")
                              + (f"; {len(repeated)} already done"
                                 if repeated else ""),
                       commit=True)
    # Said with the receipt rather than discovered from the queue
    # depth: "71 queued" read as success while every ghost in the
    # project was a build with no runner for the kind.
    warning = (await _nobody_can_run(session, pr.id, kind, agent,
                                     {"targets": sorted(seen - set(refused))})
               if created else None)
    return {"ids": created, "refused": refused, "queued": len(created),
            "warning": warning,
            "skipped": skipped, "already_queued": already,
            "already_done": repeated,
            # Named back, not folded into `queued`. A permission used
            # silently is one nobody audits, and this one is the
            # single place a task runs against a name the scope list
            # does not carry.
            "allowed_as_cname_hop": by_cname}


@router.post("/tasks/bulk", response_model=dict, status_code=201)
async def create_tasks_bulk(body: BulkTaskIn,
                            pr: Project = Depends(require_project("user")),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """One task per subject, in a single round trip.

    Splitting work into one task per target is what lets the fleet
    share it, lets one failure stay one failure, and makes the queue
    depth mean "how many targets are left". Doing that from the client
    meant one POST per target — 1,738 sequential requests for a
    reverse-lookup sweep, which is a minute of waiting and a minute of
    load for work the server can do in one statement.
    """
    if body.kind in ("browser_record", "browser_replay"):
        raise HTTPException(422, "start browser work from the Credentials account routes")
    if body.kind in OWN_ROUTE_KINDS:
        raise HTTPException(422, OWN_ROUTE_KINDS[body.kind])
    if body.kind not in TASK_KINDS:
        raise HTTPException(
            422, f"unknown task kind {body.kind!r}. Known: "
                 f"{', '.join(sorted(TASK_KINDS))}")
    if body.kind == "install":
        raise HTTPException(
            422, "install is addressed to one agent and takes a tool list, "
                 "not a subject per task")

    agent = None
    if body.agent_id is not None:
        agent = await session.get(Agent, body.agent_id)
        if agent is None or agent.project_id != pr.id:
            raise HTTPException(404, "no such agent")

    return await queue_per_host(
        session, pr, body.kind, list(body.subjects), dict(body.args), user,
        agent, (body.region or "").strip().lower() or None,
        rescan_unresponsive=body.rescan_unresponsive,
        rescan=body.rescan, priority=body.priority)


@router.post("/tasks", response_model=TaskOut, status_code=201)
async def create_pooled_task(body: TaskIn,
                             pr: Project = Depends(require_project("user")),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Queue work for the project rather than for a named agent.

    This is what makes the routing modes mean anything: the task waits
    unassigned until an agent asks for work and the policy says it is
    the one. Queue against an agent directly when you specifically want
    that agent -- a scan that must run from a particular vantage point
    is a real requirement, and the policy does not override it.
    """
    if body.kind in ("browser_record", "browser_replay"):
        raise HTTPException(422, "start browser work from the Credentials account routes")
    if body.kind in OWN_ROUTE_KINDS:
        raise HTTPException(422, OWN_ROUTE_KINDS[body.kind])
    if body.kind not in TASK_KINDS:
        raise HTTPException(
            422, f"unknown task kind {body.kind!r}. Known: "
                 f"{', '.join(sorted(TASK_KINDS))}")
    if body.kind == "install":
        raise HTTPException(
            422, "install is addressed to one agent, not to the pool — "
                 "queue it against the agent you mean to change")
    if (pr.ghost_mode or "mesh").lower() == "geo" and not (body.region or "").strip():
        # Better refused than silently run from wherever answered first,
        # which is the thing geo mode exists to prevent.
        raise HTTPException(
            422, "this project routes by region, so a pooled task needs "
                 "`region` — or queue it against a specific agent")
    if why := await missionctx.refusal(session, body.kind, body.args):
        raise HTTPException(403, why)
    await _assert_task_in_scope(session, pr, body.kind, body.args)

    task_args = missionctx.session_args(
        body.kind, _prepare_args(body.kind, body.args, pr))
    # Same merge as the agent-addressed path: a credential on file for
    # the target this task names goes with it.
    # Never for a mission: nobody is there to decide to sign in.
    if body.kind in CRED_TASK_KINDS and missionctx.current() is None:
        from ..credauth import auth_args_for_host
        for h in task_hosts(task_args):
            ca = await auth_args_for_host(session, pr.id, h)
            if ca:
                task_args.update(ca)
                break
    t = AgentTask(agent_id=None, project_id=pr.id, requested_by=user.id,
                  mission_id=missionctx.current(),
                  kind=body.kind,
                  args=json.dumps(task_args),
                  region=(body.region or "").strip().lower() or None,
                  import_as=body.import_as or TASK_KINDS.get(body.kind),
                  priority=PRIORITY_NORMAL if body.priority is None else body.priority,
                  status="queued")
    session.add(t)
    await session.flush()
    await _record_tasking(session, pr, body.kind, task_args, user,
                          None, t.id)
    await writeback.queued(session, pr.id, t)
    await session.commit()
    await session.refresh(t)
    await broker.publish("agents", action="task", project=pr.code)
    out = _task_out(t, pr.code)
    out.warning = await _nobody_can_run(session, pr.id, body.kind, None, task_args)
    return out


class QueuedOut(BaseModel):
    """One waiting task, as the queue panel shows it."""
    id: int
    kind: str
    #: What it will act on, shortened. The whole point of opening the
    #: queue is to find the one submission that should not be there,
    #: and "amass" twelve times over does not let anyone do that.
    subject: str
    args: dict = {}
    #: None means the project pool: no agent owns it yet.
    agent_id: int | None = None
    agent_name: str | None = None
    region: str | None = None
    requested_by: str | None = None
    created_at: datetime | None = None
    #: queued everywhere here, but kept explicit so the panel can show
    #: a task that started between the click and the render.
    status: str = "queued"
    #: critical | high | normal | low.
    priority: str = "normal"
    #: Its place in its own queue (this agent's addressed work, or the
    #: pool), 1 = next out. None once it is no longer waiting. Computed
    #: by the same ordering the dispatcher uses -- `taskqueue.order_of`
    #: -- so this is the order it runs in, not an estimate of it.
    queue_rank: int | None = None
    #: Its place within its band of that queue, and the band's size:
    #: what "already at the top / bottom" is measured against, since a
    #: task moves only among tasks of its own priority.
    band_rank: int | None = None
    band_size: int | None = None
    #: One number that sorts every queued task on the project into
    #: dispatch order: by band, then the pool and each agent's queue in
    #: turn. What a table sorts on; `queue_rank` is what it shows.
    queue_order: int | None = None


def _subject(kind: str, args: dict) -> str:
    """The one phrase that says what a task is for."""
    # `dest_url` is the replay kind's destination. It is not called
    # `url` for a reason that has nothing to do with this function --
    # see the note at the call site in routers/web.py -- so it is
    # named here too rather than having a replay show as a bare
    # hostname in the queue.
    args = redact.args(browserkinds.task_args(kind, args))
    for key in ("domain", "url", "dest_url", "host"):
        if args.get(key):
            return str(args[key])
    for key in ("targets", "domains", "urls"):
        v = args.get(key)
        if isinstance(v, list) and v:
            head = ", ".join(str(x) for x in v[:3])
            return head + (f" and {len(v) - 3} more" if len(v) > 3 else "")
    if kind == repo_service.KIND:
        return str(args.get("repository") or "repository")
    if kind == "install":
        return ", ".join(str(x) for x in (args.get("tools") or [])) or "tools"
    return "—"


def _listed_subject(t: AgentTask) -> str:
    """The subject for a list that read-only users read."""
    subject = _subject(t.kind, json.loads(t.args) if t.args else {})
    return redact.cut(subject) if redact.sensitive(t.kind, t.args) else subject


def _task_subject(t: AgentTask) -> str | None:
    """The host a task's findings belong to, for importers that need one.

    `AgentTask` has no `subject` column -- the subject lives in `args`
    and `_subject` is how every other path reads it. v0.3.26 passed
    `t.subject` here, which raised AttributeError and made every Ghost
    result upload with importable output a 500. `None` when the task
    names nothing usable, which the importers already handle.
    """
    s = _subject(t.kind, json.loads(t.args) if t.args else {})
    return None if s in ("", "—") else s


async def _auto_decisions(session: AsyncSession, pr: Project, text: str,
                          fmt: str, target_host: str | None = None,
                          parsed: tuple | None = None) -> dict[str, Decision]:
    """Answers to give a strict import so it can finish unattended.

    The unattended path (a Ghost delivering a result, or an operator
    re-importing one from the task modal) has no person on the other end
    to answer "add this host?" for every unknown name. The scope list is
    the operator's explicit boundary, so it stands in: a host the project
    may add gets answered **add**, and everything else stays undecided
    and comes back as a survey rather than being written or dropped.

    This is what makes an engagement that started from IP ranges work at
    all. A masscan over `203.0.113.0/24` reports the hosts it found as
    bare addresses — `203.0.113.4`, no name — and a project whose scope
    is that CIDR has never "seen" any of them, so strict mode surveyed
    every one and wrote nothing. The estate sat in `output` with zero
    targets. Answering the in-scope ones here creates exactly what the
    operator scoped and no more; an out-of-scope host still needs a
    person, because for it the scope list said "no" rather than "yes".

    -> `{host: Decision("add")}` keyed on the name as the importer spells
    it. The caller merges these UNDER any explicit decisions, so an
    operator's answer always wins over the auto one.
    """
    from .. import importers
    from ..scopegate import index_for
    try:
        # Read-only use of the document, so a caller that already parsed
        # it (`import_scan_result`, which then hands the same one to
        # `_run`) passes it in rather than paying for a second parse.
        # Off the loop when it does parse; see `scans._run`.
        _detected, scan = parsed or await asyncio.to_thread(
            importers.parse, text, fmt, target_host=target_host)
    except Exception:                              # noqa: BLE001
        # A document that cannot be parsed raises in `_run` anyway; the
        # auto-pass must not be the place it dies. No answers is the same
        # as "nothing to decide", and `_run` reports the real error.
        return {}
    idx = await index_for(session, pr.id)
    out: dict[str, Decision] = {}
    for ph in scan.hosts:
        if not ph.host:
            continue
        h = ph.host.strip().rstrip(".").lower()
        if not h or h in out:
            continue
        # The same two lists the policy would ask about this host: the name
        # and every address it was seen at. A CIDR-only scope recognises a
        # bare address directly, and a name is let in by its recorded
        # address — so both must be offered, exactly as `Policy.resolve`
        # does, or the auto-answer disagrees with what a human "add" would
        # have produced.
        found = [a for a in (ph.ip_address, ph.ipv6_address) if a]
        try:
            ruling = idx.check(h, found)
        except Exception:                          # noqa: BLE001
            continue
        if ruling.allowed:
            out[h] = Decision(action="add")
    return out


@router.get("/tools", response_model=dict)
async def required_tools(_: User = Depends(get_current_user)):
    """What a Ghost is expected to have, and what each one is for.

    One list, here. The agent installs exactly these at startup and
    reports what it could not get; the dispatcher reads that to avoid
    sending work nothing on the other end can run. Published so the UI
    can show a fleet's coverage without inferring the list from
    whichever tasks happen to exist.
    """
    return {
        "required": list(REQUIRED_TOOLS),
        # The kinds that need nothing are as worth stating as the ones
        # that do: "why does this agent still get nslookup work" has an
        # answer, and it is here.
        "by_kind": {k: KIND_TOOL.get(k) for k in sorted(TASK_KINDS)},
        # Per-kind options a caller has to know exist to use. nmap's
        # `scripts` mode is here because its default runs vuln and
        # empty-password checks with every -sV, and a caller who never
        # learns that cannot honour a banner-only engagement (#558).
        "options": {
            "nmap": {
                "scripts": {
                    "values": list(nmapscripts.MODES),
                    "default": nmapscripts.DEFAULT,
                    "effect": dict(nmapscripts.DESCRIPTIONS),
                    "note": "args.scripts on an nmap task. A ghost built "
                            "before this option ignores it and runs the "
                            "curated set; update ghosts before relying on "
                            "none or banner.",
                },
            },
        },
    }


@router.get("/queue", response_model=list[QueuedOut])
async def list_queue(limit: int = Query(200, le=1000),
                     offset: Annotated[int, Query(ge=0)] = 0,
                     pr: Project = Depends(require_project("readonly")),
                     _: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Everything waiting to run on this project, in dispatch order.

    Both kinds of waiting: the project pool, which belongs to no agent
    yet, and work addressed to one agent that has not picked it up. A
    panel that showed only the pool would leave an operator unable to
    find the task they actually want to cancel.

    In dispatch order, because the question is usually "what is in
    front of mine": by band across the whole project, and within a band
    the pool first, then each agent's addressed work, each by any hand
    placement and then fairly by kind and age. The order comes from
    `taskqueue.queue_order`, the same ranking the dispatcher reads -- it
    used to be `ORDER BY id`, which was only true until the first
    priority task.
    """
    order = (await taskqueue.queue_order(session, pr.id))[offset:offset + limit]
    byid = {t.id: t for t in (await session.execute(
        select(AgentTask).where(AgentTask.id.in_([o[0] for o in order]))))
        .scalars()} if order else {}
    rows = [byid[o[0]] for o in order if o[0] in byid]
    names = {a.id: a.name for a in (await session.execute(
        select(Agent).where(Agent.project_id == pr.id))).scalars()}
    who = {u.id: u.username for u in (await session.execute(
        select(User).where(User.id.in_(
            {t.requested_by for t in rows if t.requested_by}))))
        .scalars()} if rows else {}
    out = []
    for n, (tid, qrank, brank, bsize) in enumerate(order, offset + 1):
        t = byid.get(tid)
        if t is None:
            continue
        args = json.loads(t.args) if t.args else {}
        # The queue is read by read-only users too.
        subject, said = _subject(t.kind, args), redact.args(args)
        if redact.sensitive(t.kind, args):
            subject, said = redact.cut(subject), redact.origins(said)
        out.append(QueuedOut(
            id=t.id, kind=t.kind, subject=subject,
            args=said, agent_id=t.agent_id,
            agent_name=names.get(t.agent_id) if t.agent_id else None,
            region=t.region, requested_by=who.get(t.requested_by),
            created_at=t.created_at, status=t.status,
            priority=level_name(t.priority), queue_rank=qrank,
            band_rank=brank, band_size=bsize, queue_order=n))
    return out


class QueueSummaryOut(BaseModel):
    """How much is waiting, counted rather than listed."""
    #: Every queued task on the project -- the depth /queue cannot
    #: report, because it answers with a capped bare list.
    total: int
    #: Of those, how many sit in the project pool with no agent yet.
    #: The same number /routing calls `unassigned_tasks`.
    pooled: int
    by_kind: dict[str, int] = {}


@router.get("/queue/summary", response_model=QueueSummaryOut)
async def queue_summary(pr: Project = Depends(require_project("readonly")),
                        _: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """The queue's true depth, and what kind of work it is.

    `/queue` returns at most 1,000 rows as a plain array, so its length
    is the size of the page, not of the queue: a caller counting it saw
    1,000 against a pool of 1,499 and was told nothing was missing.
    This is the count, without the rows -- 1,500 rows is ~250 KB, and
    "how many of each kind" was usually the question anyway.
    """
    waiting = (AgentTask.project_id == pr.id, AgentTask.status == "queued")
    by_kind = {k: int(n) for k, n in (await session.execute(
        select(AgentTask.kind, func.count(AgentTask.id)).where(*waiting)
        .group_by(AgentTask.kind).order_by(AgentTask.kind))).all()}
    pooled = (await session.execute(
        select(func.count(AgentTask.id)).where(
            *waiting, AgentTask.agent_id.is_(None)))).scalar_one()
    return QueueSummaryOut(total=sum(by_kind.values()), pooled=int(pooled),
                           by_kind=by_kind)


class TaskRow(BaseModel):
    """One task, as the tasks table on the Ghost page shows it."""
    id: int
    kind: str
    subject: str
    #: awaiting | in progress | complete | not tested | failed. The stored words
    #: are queued/claimed/running/done/not_tested/failed; these are what an operator
    #: reading a table means by them.
    state: str
    raw_status: str
    agent_id: int | None = None
    agent_name: str | None = None
    attempts: int = 0
    #: Times its scanner was OOM-killed. Not attempts: see MAX_OOM_KILLS.
    oom_kills: int = 0
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    #: When anything about it last changed. `attempts` goes back to 0 on a
    #: restart by hand, so this is what shows a task moved on since a list.
    updated_at: datetime | None = None
    #: Why it failed, or why it went back in the queue. The one column
    #: that is empty on a task that behaved.
    notes: str | None = None
    #: As on TaskOut.
    sensitive: bool = False
    requested_by: str | None = None
    #: Whether the task carries raw tool output worth looking at. Kept as
    #: a flag rather than the text itself: `output` can be several
    #: megabytes of nmap XML, and a table lists hundreds of rows. The
    #: detail endpoint returns the body on demand.
    has_output: bool = False
    #: The format the output should be imported as, when it should. None
    #: for kinds whose result is not an importable scan (install, nslookup),
    #: and the flag that tells the modal whether "reimport" can do anything.
    import_as: str | None = None
    #: critical | high | normal | low.
    priority: str = "normal"
    #: Its place in its own queue (this agent's addressed work, or the
    #: pool), 1 = next out. None once it is no longer waiting. Computed
    #: by the same ordering the dispatcher uses -- `taskqueue.order_of`
    #: -- so this is the order it runs in, not an estimate of it.
    queue_rank: int | None = None
    #: Its place within its band of that queue, and the band's size:
    #: what "already at the top / bottom" is measured against, since a
    #: task moves only among tasks of its own priority.
    band_rank: int | None = None
    band_size: int | None = None
    #: One number that sorts every queued task on the project into
    #: dispatch order: by band, then the pool and each agent's queue in
    #: turn. What a table sorts on; `queue_rank` is what it shows.
    queue_order: int | None = None
    #: When an operator asked for this running task to be stopped, and
    #: when its ghost acknowledged. `state` already says "cancelling";
    #: these say since when, and whether the ghost has heard.
    cancel_requested_at: datetime | None = None
    cancel_acked_at: datetime | None = None


class TaskDetail(TaskRow):
    """A task with its body, for the detail modal on a completed row.

    `TaskRow` carries flags so the table stays cheap; this is what the
    modal asks for when a row is clicked — the raw tool output and the
    import result as parsed objects.
    """
    #: The raw tool output, or "" when the task has none. Screenshots are
    #: stripped of their base64 payload at import time, so even a big
    #: estate's worth of pictures is not what this returns.
    output: str = ""
    #: What the importer made of it: the counts, the surveyed hosts, the
    #: refusals. None until something has been imported (or tried).
    import_result: dict | None = None
    #: Stated on its own so it survives when `import_result` is withheld.
    needs_decision: bool = False

    @model_validator(mode="after")
    def _awaits_decision(self):
        if self.import_result:
            self.needs_decision = bool(self.import_result.get("needs_decision"))
        return self


#: Stored status -> what the table says. `claimed` is "in progress":
#: an agent has it and the operator is waiting on it, which is what
#: they mean, and a separate word for "taken but not yet started"
#: would be a distinction nobody is acting on.
_STATE = {"queued": "awaiting", "claimed": "in progress",
          "running": "in progress", "done": "complete", "failed": "failed",
          "cancelled": "cancelled", NOT_TESTED: "not tested"}


def _state(t: AgentTask) -> str:
    """What the table says for this task. A running task an operator has
    asked to stop is "cancelling" until its ghost reports it stopped:
    still on the ghost, still holding the slot, but not something to
    wait on."""
    if cancelling(t):
        return "cancelling"
    return _STATE.get(t.status, t.status)


def _in_state(state: str):
    """The stored rows that `_state` would call `state`."""
    if state == "cancelling":
        return and_(AgentTask.status.in_(_IN_FLIGHT), AgentTask.cancel_requested_at.is_not(None))
    raw = [r for r, shown in _STATE.items() if shown == state]
    if not raw:
        raise HTTPException(422, f"no task state {state!r}")
    if state == "in progress":
        return and_(AgentTask.status.in_(raw), AgentTask.cancel_requested_at.is_(None))
    return AgentTask.status.in_(raw)


#: What `since`/`until` may be measured on.
_TASK_TIMES = {"created": AgentTask.created_at, "started": AgentTask.started_at,
               "finished": AgentTask.finished_at}
TaskTimeField = Literal["created", "started", "finished"]
TaskOrder = Literal["asc", "desc"]


def _task_filters(pr: Project, *, state: str | None = None,
                  status: str | None = None, kind: str | None = None,
                  agent_id: int | None = None, task_id: int | None = None,
                  since: str | None = None, until: str | None = None,
                  time_field: str = "created") -> list:
    """The WHERE every task list and count shares, so they cannot disagree.
    `since` is inclusive and `until` exclusive; a task with no `time_field`
    time (never started, not finished) is outside any window on it."""
    column = _TASK_TIMES.get(time_field)
    if column is None:
        raise HTTPException(422, "time_field is created, started or finished")
    where = [AgentTask.project_id == pr.id]
    if state is not None:
        where.append(_in_state(state))
    if status is not None:
        where.append(AgentTask.status == status)
    if kind is not None:
        where.append(AgentTask.kind == kind)
    if agent_id is not None:
        where.append(AgentTask.agent_id == agent_id)
    if task_id is not None:
        where.append(AgentTask.id == task_id)
    start, end = parse_when("since", since), parse_when("until", until)
    if start is not None:
        where.append(column >= start)
    if end is not None:
        where.append(column < end)
    return where


def _cursor(order: str, task_id: int) -> str:
    return base64.urlsafe_b64encode(f"t1:{order}:{task_id}".encode()).decode().rstrip("=")


def _read_cursor(cursor: str) -> tuple[str, int]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        version, order, task_id = raw.split(":")
        if version != "t1" or order not in ("asc", "desc"):
            raise ValueError(raw)
        return order, int(task_id)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(422, "not a task cursor; pass next_cursor back unchanged") \
            from None


async def _settle_cancels(session: AsyncSession, pr: Project) -> None:
    # Cancels past their grace are settled here as well as on a beat:
    # a project whose every ghost is offline has nothing beating to do
    # it, and "cancelling..." for ever is the one answer that is wrong.
    # Narrow (in flight AND asked to stop), so it reads nothing on a
    # project nobody is cancelling anything on.
    if await expire_cancels(session, (await session.execute(
            select(AgentTask).where(
                AgentTask.project_id == pr.id,
                AgentTask.status.in_(_IN_FLIGHT),
                AgentTask.cancel_requested_at.is_not(None)))).scalars().all()):
        await session.commit()


async def _task_slice(session: AsyncSession, where: list, *, limit: int,
                      offset: int = 0, cursor: str | None = None,
                      order: str | None = None) -> tuple[list, str | None]:
    """One page of (task, has_output), and the cursor for the next, or None.

    Keyset on the id: unique, assigned in creation order and never changed,
    so a page boundary cannot fall inside a tie, and a task queued while a
    client is paging newest-first sorts before the first page instead of
    shifting every later one."""
    if cursor:
        was, last = _read_cursor(cursor)
        if order is not None and order != was:
            raise HTTPException(422, f"this cursor was issued for order={was}")
        order = was
        where = [*where, AgentTask.id < last if was == "desc" else AgentTask.id > last]
    order = order or "desc"
    # The table lists hundreds of done tasks, and `output`/`stderr` can
    # be megabytes each (nmap XML, crawl bodies). None of them are on
    # TaskRow -- it carries a `has_output` flag, not the text -- but a
    # plain `select(AgentTask)` loads every column anyway, which is what
    # pulled gigabytes of TOASTed result bodies into the app to build a
    # lean row on a big engagement. Defer the heavy text and the two
    # other long columns TaskRow does not use, and derive `has_output`
    # in SQL (octet_length reads the stored length, so the body itself
    # does not have to come back to the app).
    heavy = (defer(AgentTask.output), defer(AgentTask.stderr),
             defer(AgentTask.summary), defer(AgentTask.import_result))
    has_out = (func.octet_length(
        func.coalesce(AgentTask.output, "")) > 0).label("has_output")
    rows = (await session.execute(
        select(AgentTask, has_out).where(*where).options(*heavy)
        .order_by(AgentTask.id.desc() if order == "desc" else AgentTask.id.asc())
        # One past the page says whether there is another.
        .offset(offset).limit(limit + 1))).all()
    more = len(rows) > limit
    rows = rows[:limit]
    return rows, _cursor(order, rows[-1][0].id) if more else None


async def _task_rows(session: AsyncSession, user: User, pr: Project,
                     rows: list) -> list[TaskRow]:
    names = {a.id: a.name for a in (await session.execute(
        select(Agent).where(Agent.project_id == pr.id))).scalars()}
    who = {u.id: u.username for u in (await session.execute(
        select(User).where(User.id.in_(
            {t.requested_by for t, _ in rows if t.requested_by})))).scalars()} \
        if rows else {}
    # Where each waiting task sits, from the dispatcher's own ordering.
    # Over the whole queue, not just the rows on this page: "top of its
    # band" is a fact about tasks this page may not include.
    # Skipped when nothing on this page is waiting: a client walking a long
    # history page by page should not rank the whole queue for each.
    place = {o[0]: (*o[1:], n) for n, o in enumerate(
        await taskqueue.queue_order(session, pr.id), 1)} \
        if any(t.status == "queued" for t, _ in rows) else {}
    operator = await _operator(session, user, pr)
    out = []
    for t, has_output in rows:
        args = json.loads(t.args) if t.args else {}
        qrank, brank, bsize, qorder = place.get(t.id, (None,) * 4)
        out.append(_served(TaskRow(
            priority=level_name(t.priority), queue_rank=qrank,
            band_rank=brank, band_size=bsize, queue_order=qorder,
            id=t.id, kind=t.kind, subject=_subject(t.kind, args),
            state=_state(t), raw_status=t.status,
            cancel_requested_at=t.cancel_requested_at,
            cancel_acked_at=t.cancel_acked_at,
            agent_id=t.agent_id,
            agent_name=names.get(t.agent_id) if t.agent_id else None,
            attempts=t.attempts or 0, oom_kills=t.oom_kills or 0,
            created_at=t.created_at, started_at=t.started_at,
            finished_at=t.finished_at,
            updated_at=t.updated_at,
            notes=(browserkinds.task_note(t.status, t.error)
                   if t.kind == browserkinds.REPLAY else t.error),
            sensitive=redact.sensitive(t.kind, t.args),
            requested_by=who.get(t.requested_by),
            has_output=has_output,
            import_as=t.import_as), operator))
    return out


class TaskPage(BaseModel):
    """A page of the engagement's tasks that says whether it is all of them."""
    items: list[TaskRow]
    #: Every task matching the filters, not only those from this page on.
    total: int
    has_more: bool
    #: Pass back as `cursor`, with the same filters. None on the last page.
    next_cursor: str | None = None


async def task_page(session: AsyncSession, user: User, pr: Project, *,
                    limit: int = 500, offset: int = 0, cursor: str | None = None,
                    order: str | None = None, **filters) -> TaskPage:
    await _settle_cancels(session, pr)
    where = _task_filters(pr, **filters)
    total = (await session.execute(
        select(func.count()).select_from(AgentTask).where(*where))).scalar_one()
    rows, next_cursor = await _task_slice(
        session, where, limit=limit, offset=offset, cursor=cursor, order=order)
    return TaskPage(items=await _task_rows(session, user, pr, rows), total=total,
                    has_more=next_cursor is not None, next_cursor=next_cursor)


@router.get("/tasks", response_model=list[TaskRow])
async def list_project_tasks(
        response: Response,
        limit: int = Query(500, ge=1, le=5000),
        offset: Annotated[int, Query(ge=0)] = 0,
        state: Annotated[str | None, Query(
            description="only tasks in this state")] = None,
        per_state: Annotated[int | None, Query(ge=1, le=1000,
            description="the newest this many of EACH state, so a "
                        "long queue does not hide what finished")] = None,
        cursor: str | None = None,
        order: TaskOrder | None = None,
        status: str | None = None,
        kind: str | None = None,
        agent_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        time_field: TaskTimeField = "created",
        pr: Project = Depends(require_project("readonly")),
        user: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """Every task on this engagement, newest first.

    The per-agent list answers "what has this scanner done"; this
    answers "what is happening on this engagement", which is the
    question with a queue in it. Includes tasks no agent ever took,
    which the per-agent view by definition cannot.

    The body is a bare list; `X-Has-More` says whether it was cut short and
    `X-Next-Cursor` continues it. `/tasks/page` says the same in the body.
    `since` (inclusive) and `until` (exclusive) apply to `time_field`.
    """
    await _settle_cancels(session, pr)
    where = _task_filters(pr, state=state, status=status, kind=kind, agent_id=agent_id,
                          since=since, until=until, time_field=time_field)
    if state is None and per_state is not None:
        if cursor:
            raise HTTPException(422, "cursor cannot be combined with per_state")
        ids: list[int] = []
        more = False
        # The states a reader sees, so two stored ones that read the same share a
        # quota and "cancelling" gets its own.
        for shown in {*_STATE.values(), "cancelling"}:
            found = (await session.execute(select(AgentTask.id).where(
                *where, _in_state(shown))
                .order_by(AgentTask.id.desc()).limit(per_state + 1))).scalars().all()
            more = more or len(found) > per_state
            ids += found[:per_state]
        where = [AgentTask.id.in_(ids)]
        rows, _ = await _task_slice(session, where, limit=len(ids), offset=offset,
                                    order=order)
        next_cursor = None
    else:
        rows, next_cursor = await _task_slice(
            session, where, limit=limit, offset=offset, cursor=cursor, order=order)
        more = next_cursor is not None
    response.headers["X-Has-More"] = "true" if more else "false"
    if next_cursor:
        response.headers["X-Next-Cursor"] = next_cursor
    return await _task_rows(session, user, pr, rows)


# Declared before `/tasks/{task_id}`, which would otherwise take "page".
@router.get("/tasks/page", response_model=TaskPage)
async def page_project_tasks(
        limit: int = Query(500, ge=1, le=5000),
        offset: Annotated[int, Query(ge=0)] = 0,
        cursor: str | None = None,
        order: TaskOrder | None = None,
        state: str | None = None,
        status: str | None = None,
        kind: str | None = None,
        agent_id: int | None = None,
        task_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        time_field: TaskTimeField = "created",
        pr: Project = Depends(require_project("readonly")),
        user: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """The task list with `total`, `has_more` and `next_cursor`."""
    return await task_page(
        session, user, pr, limit=limit, offset=offset, cursor=cursor, order=order,
        state=state, status=status, kind=kind, agent_id=agent_id, task_id=task_id,
        since=since, until=until, time_field=time_field)


async def task_summary(session: AsyncSession, pr: Project, **filters) -> dict:
    """Counts by state, stored status and kind, all computed in SQL."""
    where = _task_filters(pr, **filters)
    stopping = AgentTask.cancel_requested_at.is_not(None)
    by_state: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    total = 0
    for raw, asked, kind, n in await session.execute(
            select(AgentTask.status, stopping, AgentTask.kind, func.count())
            .where(*where).group_by(AgentTask.status, stopping, AgentTask.kind)):
        state = "cancelling" if asked and raw in _IN_FLIGHT else _STATE.get(raw, raw)
        by_state[state] = by_state.get(state, 0) + n
        by_status[raw] = by_status.get(raw, 0) + n
        by_kind[kind] = by_kind.get(kind, 0) + n
        total += n
    return {"total": total, "by_state": by_state, "by_status": by_status,
            "by_kind": by_kind, "time_field": filters.get("time_field", "created"),
            "since": filters.get("since"), "until": filters.get("until")}


@router.get("/tasks/summary", response_model=dict)
async def summarise_project_tasks(
        state: str | None = None,
        status: str | None = None,
        kind: str | None = None,
        agent_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        time_field: TaskTimeField = "created",
        pr: Project = Depends(require_project("readonly")),
        _: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """How many tasks match, by state, status and kind, without paging them."""
    await _settle_cancels(session, pr)
    return await task_summary(session, pr, state=state, status=status, kind=kind,
                              agent_id=agent_id, since=since, until=until,
                              time_field=time_field)


@router.get("/tasks/counts", response_model=dict[str, int])
async def count_project_tasks(pr: Project = Depends(require_project("readonly")),
                              _: User = Depends(get_current_user),
                              session: AsyncSession = Depends(get_session)):
    """How many tasks this engagement has in each state, all of them."""
    stopping = AgentTask.cancel_requested_at.is_not(None)
    out: dict[str, int] = {}
    for raw, asked, n in await session.execute(
            select(AgentTask.status, stopping, func.count()).where(
                AgentTask.project_id == pr.id).group_by(AgentTask.status, stopping)):
        state = "cancelling" if asked and raw in _IN_FLIGHT else _STATE.get(raw, raw)
        out[state] = out.get(state, 0) + n
    return out


@router.get("/tasks/resources", response_model=list[dict])
async def list_task_resources(project: str,
                              user: User = Depends(require_site_admin),
                              session: AsyncSession = Depends(get_session)):
    """How much of a ghost each task used.

    Site-admin only, and deliberately NOT on the task serializers: the
    figures describe this fleet's own machinery — how hard one unit of
    work hit a host — not the client's estate, so nothing a project
    member can read should carry them. The question answered is "how
    much would a scan like this cost on a ghost like that", which is
    what an operator weighs before pointing heavy work at a small host.

    One row per task (the latest attempt), joined to the task's kind and
    subject so a reader can group by kind without a second round trip.

    Declared BEFORE `/tasks/{task_id}`: FastAPI matches routes in order,
    and the parameterised segment would otherwise swallow the literal
    word "resources".
    """
    pr = (await session.execute(
        select(Project).where(Project.code == project))).scalars().first()
    if pr is None:
        raise HTTPException(404, "no such project")
    rows = (await session.execute(
        select(TaskResourceSample, AgentTask.kind, AgentTask.args)
        .join(AgentTask, AgentTask.id == TaskResourceSample.task_id)
        .where(AgentTask.project_id == pr.id)
        .order_by(TaskResourceSample.created_at.desc())
        .limit(500))).all()
    out = []
    for s, kind, args in rows:
        subj = _subject(kind, json.loads(args) if args else {})
        out.append({
            "task_id": s.task_id,
            "agent_id": s.agent_id,
            "kind": kind,
            "subject": None if subj in ("", "—") else subj,
            "cpu_seconds": s.cpu_seconds,
            "mem_peak_bytes": s.mem_peak_bytes,
            "net_bytes": s.net_bytes,
            "duration_seconds": s.duration_seconds,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        })
    return out


@router.get("/tasks/{task_id}", response_model=TaskDetail)
async def task_detail(task_id: int,
                      pr: Project = Depends(require_project("readonly")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """One task with its raw tool output and import result.

    The tasks table lists flags only — `has_output`, `import_as` — because
    the body itself can be several megabytes and the table shows hundreds
    of rows at once. Clicking a completed row opens this: what the tool
    actually said, what the importer made of it, and (via the import route)
    the way to run the importer over it again with different answers.

    `import_result` is returned as the parsed object rather than the stored
    string so the modal reads one shape; an error result — a document that
    could not be filed at all — parses to `{"error": ...}` and renders the
    same way.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.project_id != pr.id:
        raise HTTPException(404, "no such task")
    args = json.loads(t.args) if t.args else {}
    import_result = None
    if t.import_result:
        try:
            import_result = json.loads(t.import_result)
        except (ValueError, TypeError):
            import_result = {"error": "import result is not valid JSON"}
    operator = await _operator(session, user, pr)
    agent_name = None
    if t.agent_id:
        a = await session.get(Agent, t.agent_id)
        agent_name = a.name if a else None
    requested_by = None
    if t.requested_by:
        u = await session.get(User, t.requested_by)
        requested_by = u.username if u else None
    return _served(TaskDetail(
        id=t.id, kind=t.kind, subject=_subject(t.kind, args),
        state=_state(t), raw_status=t.status,
        cancel_requested_at=t.cancel_requested_at,
        cancel_acked_at=t.cancel_acked_at,
        agent_id=t.agent_id, agent_name=agent_name,
        attempts=t.attempts or 0, oom_kills=t.oom_kills or 0,
        created_at=t.created_at, started_at=t.started_at,
        finished_at=t.finished_at,
        updated_at=t.updated_at,
        notes=(browserkinds.task_note(t.status, t.error)
               if t.kind == browserkinds.REPLAY else t.error),
        requested_by=requested_by,
        has_output=bool((t.output or "").strip()),
        import_as=t.import_as,
        priority=level_name(t.priority),
        output=(browserkinds.task_output(t.output, args)
                if t.kind == browserkinds.REPLAY
                else t.output or ""),
        sensitive=redact.sensitive(t.kind, t.args),
        import_result=import_result), operator)


@router.post("/tasks/{task_id}/retry", response_model=TaskRow)
async def retry_task(task_id: int,
                     pr: Project = Depends(require_project("user")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Put a failed task back in the queue by hand.

    The automatic retry stops after two, because a request that is
    simply wrong fails the same way on every agent and would otherwise
    grind the queue. This is the other side of that: once somebody has
    looked at why, they can send it round again. The counter resets —
    they have made a judgement the counter was standing in for.

    Only a failed task, or one that could not test its site. One that is
    queued is already going to run, and one in flight would then exist
    twice. Browser work must be requested from Credentials, where account
    and scope are rechecked.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.project_id != pr.id:
        raise HTTPException(404, "no such task")
    if t.status not in ("failed", NOT_TESTED):
        raise HTTPException(
            409, f"task {task_id} is {_STATE.get(t.status, t.status)}, not "
                 f"failed. Only a failed task can be restarted — this one is "
                 f"either going to run or running now.")
    _restart(t, user)
    await session.commit()
    await audit.record(session, "ui", "ghost.task.retry", user=user,
                       project_code=pr.code,
                       detail=f"restarted {t.kind} task {t.id}", commit=True)
    await broker.publish("agents", action="task", project=pr.code)
    return TaskRow(
        id=t.id, kind=t.kind,
        subject=_subject(t.kind, json.loads(t.args) if t.args else {}),
        state="awaiting", raw_status="queued", attempts=0,
        created_at=t.created_at,
        notes=(browserkinds.task_note(t.status, t.error)
               if t.kind == browserkinds.REPLAY else t.error),
        sensitive=redact.sensitive(t.kind, t.args),
        priority=level_name(t.priority))


class PriorityIn(BaseModel):
    priority: str | int = Field(
        description="critical | high | normal | low")

    @field_validator("priority")
    @classmethod
    def _band(cls, v):
        p = parse_priority(v)
        if p is None:
            raise ValueError("priority is one of critical, high, normal, low")
        return p


class BulkPriorityIn(PriorityIn):
    ids: list[int] = Field(min_length=1, max_length=5000)


def _not_queued(t: AgentTask, doing: str) -> HTTPException:
    return HTTPException(
        409, f"task {t.id} is {_STATE.get(t.status, t.status)}, not "
             f"queued. Only a waiting task can be {doing} — an agent "
             f"already has this one, and its place in the queue no "
             f"longer means anything.")


_BROWSER_RETRY_REFUSAL = (
    "Browser tasks cannot be restarted from the Ghost queue. Use Renew "
    "from Credentials for a sign-in, or start a new recording there.")


def _restart(t: AgentTask, user: User) -> None:
    """Back to the pool with both counters reset: whoever restarts it
    has made the judgement the counters were standing in for."""
    # A stale replay must not bypass the account lock, single-flight check,
    # or current scope/flow validation by being put straight back in the pool.
    if t.kind in browserkinds.BROWSER_KINDS:
        raise HTTPException(409, _BROWSER_RETRY_REFUSAL)
    # A model may not send a person's password scan round again either.
    if loginguess.by_model():
        t.args = json.dumps(_no_guessing(t.kind, _task_args(t)))
    was = t.error
    t.status = "queued"
    t.agent_id = None
    # A person restarting it has taken it over from whatever mission it was.
    t.mission_id = None
    # Back to the fair middle of its band in the POOL: a position it was
    # given in some agent's queue means nothing in this one.
    t.queue_pos = None
    t.attempts = 0
    t.interruptions = 0
    t.oom_kills = 0
    t.claimed_at = t.started_at = t.finished_at = None
    t.output = t.stderr = t.summary = None
    t.exit_code = None
    t.error = f"restarted by {user.username}; previously: {was or 'failed'}"[:4000]


class BulkRetryIn(BaseModel):
    """Which failed tasks to restart: named, or chosen by filter.

    At least one of `ids`, `kind`, `agent_id`, `error_contains` or
    `all_failed` -- an empty body restarting every failure on the
    engagement would be too easy to send by accident.
    """
    ids: list[int] = Field(default_factory=list, max_length=5000)
    kind: str | None = None
    #: The ghost the task last failed on.
    agent_id: int | None = None
    #: Case-insensitive substring of the failure, e.g. "the agent
    #: stopped" for everything lost to agent crashes.
    error_contains: str | None = Field(None, max_length=500)
    all_failed: bool = False
    limit: int = Field(1000, ge=1, le=5000)


@router.post("/tasks/retry", response_model=dict)
async def retry_tasks(body: BulkRetryIn,
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Restart many failed tasks at once.

    The one-at-a-time route was the only way back for a backlog lost to
    an agent crash loop -- 213 tasks, one request each. Same rules as
    that route: only FAILED tasks move (a named task in any other state
    is reported, not touched), each returns to the pool, and both of
    its counters reset. Browser tasks are reported as skipped; a fresh
    request from Credentials is needed for the current account and scope.
    """
    if not (body.ids or body.kind or body.agent_id is not None
            or body.error_contains or body.all_failed):
        raise HTTPException(
            422, "name tasks in `ids`, or filter by `kind`, `agent_id` or "
                 "`error_contains`, or set `all_failed` to restart every "
                 "failed task on the engagement")
    q = select(AgentTask).where(AgentTask.project_id == pr.id,
                                # A site that could not be tested would
                                # answer the same, so only by name.
                                AgentTask.status.in_(
                                    ("failed", NOT_TESTED) if body.ids
                                    else ("failed",)))
    if body.ids:
        q = q.where(AgentTask.id.in_(body.ids))
    if body.kind:
        q = q.where(AgentTask.kind == body.kind)
    if body.agent_id is not None:
        q = q.where(AgentTask.agent_id == body.agent_id)
    if body.error_contains:
        q = q.where(func.lower(AgentTask.error).contains(
            body.error_contains.lower(), autoescape=True))
    browser = AgentTask.kind.in_(browserkinds.kinds())
    # Apply the restart limit to eligible tasks: an old browser failure
    # must not occupy the first slot on every filtered retry forever.
    rows = (await session.execute(
        q.where(~browser).order_by(AgentTask.id).limit(body.limit))).scalars().all()
    skip_limit = len(body.ids) if body.ids else body.limit
    browser_ids = (await session.execute(
        q.with_only_columns(AgentTask.id).where(browser)
        .order_by(AgentTask.id).limit(skip_limit + 1))).scalars().all()
    done, refused = [], {}
    for t in rows:
        try:
            _restart(t, user)
            done.append(t.id)
        except HTTPException as e:
            refused[str(t.id)] = str(e.detail)
    # Named but not restarted, and why: a task that is already queued
    # or running is fine where it is, and one on another engagement or
    # gone is simply not there -- the caller asked about each by name.
    skipped = {**refused, **{
        str(i): _BROWSER_RETRY_REFUSAL for i in browser_ids[:skip_limit]}}
    if body.ids:
        rest = sorted(set(body.ids) - set(done) - set(browser_ids)
                      - {int(i) for i in refused})
        if rest:
            found = {t.id: t for t in (await session.execute(
                select(AgentTask).where(AgentTask.project_id == pr.id,
                                        AgentTask.id.in_(rest))))
                .scalars().all()}
            for i in rest:
                t = found.get(i)
                skipped[str(i)] = ("no such task" if t is None else
                                   f"{_STATE.get(t.status, t.status)}, not "
                                   f"failed"
                                   if t.status not in ("failed", NOT_TESTED) else
                                   "did not match the filter")
    await session.commit()
    if done:
        await audit.record(session, "ui", "ghost.task.retry", user=user,
                           project_code=pr.code,
                           detail=f"restarted {len(done)} failed task(s) "
                                  f"in bulk", commit=True)
        await broker.publish("agents", action="task", project=pr.code)
    result = {"restarted": len(done), "ids": done, "skipped": skipped,
              "limited": len(rows) >= body.limit}
    if len(browser_ids) > skip_limit:
        result["note"] = (
            f"Only the first {skip_limit} skipped browser tasks are listed. "
            f"{_BROWSER_RETRY_REFUSAL}"
        )
    return result


@router.post("/tasks/{task_id}/order")
async def reorder_task(task_id: int,
                       direction: str = Query(
                           description="top | up | down | bottom"),
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Move a queued task within its queue: top, up, down or bottom.

    **Within its band of its queue.** A queue is one agent's addressed
    work, or the project pool -- they drain separately, so a position
    across them would mean nothing. And priority outranks position: to
    put a normal task ahead of a high one, raise its priority, because
    "top" of the normal band is still behind every high task.

    "up" and "down" are one row on the screen -- the listing uses the
    dispatcher's own ordering, `taskqueue.order_of` -- and moving past
    the end is a no-op that says so (`moved: false`), not an error.

    The first version of this did arithmetic on `priority` instead, so
    "bottom" of a normal task wrote priority -1 and "top" of an
    interactive one wrote 101: the band and the position were one
    number and neither could be read back. They are two columns now.
    """
    if direction not in taskqueue.DIRECTIONS:
        raise HTTPException(422, "direction must be top, up, down or bottom")
    t = await session.get(AgentTask, task_id)
    if t is None or t.project_id != pr.id:
        raise HTTPException(404, "no such task")
    if t.status != "queued":
        raise _not_queued(t, "moved")

    band = await taskqueue.band_of(session, t)
    plan = taskqueue.plan_move([(b.id, b.queue_pos) for b in band],
                               t.id, direction)
    if not plan:
        return {"ok": True, "moved": False, "id": t.id,
                "priority": level_name(t.priority),
                "note": f"already at the {'top' if direction in ('top', 'up') else 'bottom'} "
                        f"of its band"}
    for b in band:
        if b.id in plan:
            # Only queue_pos. An ORM write to status or agent_id here
            # would be the unconditional UPDATE `_claim` exists to
            # avoid; this column is read by nothing but the ordering.
            b.queue_pos = plan[b.id]
    await session.commit()
    where = "the pool" if t.agent_id is None else f"agent {t.agent_id}'s queue"
    await audit.record(session, "ui", "ghost.task.reorder", user=user,
                       project_code=pr.code,
                       detail=f"moved {t.kind} task {t.id} {direction} in "
                              f"the {level_name(t.priority)} band of {where}",
                       commit=True)
    await broker.publish("agents", action="task", project=pr.code)
    return {"ok": True, "moved": True, "id": t.id,
            "priority": level_name(t.priority), "rows_written": len(plan)}


async def _set_priority(session: AsyncSession, pr: Project, user: User,
                        ids: list[int], priority: int) -> dict:
    """Put queued tasks in a band. All or nothing.

    All or nothing because a half-applied "make these critical" is a
    queue in a state nobody asked for, and the usual reason one of them
    is refused -- an agent took it a moment ago -- is worth reading
    before trying again.
    """
    want = list(dict.fromkeys(int(i) for i in ids))
    rows = {t.id: t for t in (await session.execute(
        select(AgentTask).where(AgentTask.id.in_(want),
                                AgentTask.project_id == pr.id))).scalars()}
    missing = [i for i in want if i not in rows]
    if missing:
        raise HTTPException(404, f"no such task: {', '.join(map(str, missing))}")
    busy = [rows[i] for i in want if rows[i].status != "queued"]
    if busy:
        if len(want) == 1:
            raise _not_queued(busy[0], "reprioritized")
        raise HTTPException(
            409, f"{len(busy)} of these are no longer waiting "
                 f"({', '.join(f'#{t.id} {_STATE.get(t.status, t.status)}' for t in busy[:10])}). "
                 f"Nothing was changed; only queued tasks can be "
                 f"reprioritized.")
    level = level_name(priority)
    changed = []
    for i in want:
        t = rows[i]
        if t.priority == priority:
            continue
        t.priority = priority
        # Into the fair middle of the new band. A hand placement was
        # relative to the old band's tasks and says nothing about these.
        t.queue_pos = None
        changed.append(t.id)
    await session.commit()
    if changed:
        await audit.record(
            session, "ui", "ghost.task.priority", user=user,
            project_code=pr.code,
            detail=f"set {len(changed)} queued task(s) to {level}: "
                   + ", ".join(f"#{i}" for i in changed[:50])
                   + (f" and {len(changed) - 50} more" if len(changed) > 50 else ""),
            commit=True)
        await broker.publish("agents", action="task", project=pr.code)
    return {"ok": True, "priority": level, "changed": changed,
            "unchanged": [i for i in want if i not in changed]}


#: Kinds that mean something only on the Ghost they were addressed to.
PINNED_KINDS = (*NO_REQUEUE_KINDS, "install", "shell", "browser_record",
                "browser_replay")


def _unpin(t: AgentTask) -> str | None:
    """Give a locked task back to the pool, or say why it cannot be."""
    if t.status != "queued":
        return _not_queued(t, "unpinned").detail
    if t.kind in PINNED_KINDS:
        return (f"a {t.kind} task belongs to the ghost it was addressed to. "
                f"Cancel it and queue it again on another one.")
    t.agent_id = None
    # Its place was among that Ghost's tasks, not the pool's.
    t.queue_pos = None
    args = _task_args(t)
    if args.pop("addressed_to", None) is not None:
        t.args = json.dumps(args)
    return None


class UnpinIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=bulkops.MAX_IDS)


class UnpinItem(BaseModel):
    id: int
    #: unpinned | already in the pool | refused | missing
    result: str
    error: str | None = None


class UnpinOut(BaseModel):
    unpinned: int
    results: list[UnpinItem]


@router.post("/tasks/unpin", response_model=UnpinOut)
async def unpin_tasks(body: UnpinIn,
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Give many queued tasks back to the pool, so any Ghost can take them.

    The rules are the one-task route's, for each task on its own: one that is
    refused does not stop the others, and `results` says what became of each.
    """
    ids = list(dict.fromkeys(body.ids))
    rows = {t.id: t for t in (await session.execute(
        select(AgentTask).where(AgentTask.project_id == pr.id,
                                AgentTask.id.in_([i for i in ids if 0 < i <= bulkops.MAX_ID]))
        .order_by(AgentTask.id).with_for_update())).scalars()}
    results = []
    for i in ids:
        t = rows.get(i)
        if t is None:
            results.append(UnpinItem(id=i, result="missing"))
        elif t.status == "queued" and t.agent_id is None:
            results.append(UnpinItem(id=i, result="already in the pool"))
        elif why := _unpin(t):
            results.append(UnpinItem(id=i, result="refused", error=why))
        else:
            results.append(UnpinItem(id=i, result="unpinned"))
    done = [r.id for r in results if r.result == "unpinned"]
    if done:
        more = f" and {len(done) - 50} more" if len(done) > 50 else ""
        await audit.record(session, "ui", "ghost.task.unpin", user=user, project_code=pr.code,
                           detail=f"returned {len(done)} task(s) to the pool: "
                                  f"{', '.join(map(str, done[:50]))}{more}")
    await session.commit()
    if done:
        await broker.publish("agents", action="task", project=pr.code)
    return UnpinOut(unpinned=len(done), results=results)


@router.post("/tasks/{task_id}/unpin")
async def unpin_task(task_id: int,
                     pr: Project = Depends(require_project("user")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Give a queued task back to the pool, so any Ghost can take it.

    For work addressed to a Ghost that is gone: it waits for that Ghost and
    no other. The task keeps its priority. A replay, an install, a shell
    command and browser work are refused, because which Ghost runs them is
    part of what was asked for.
    """
    t = await session.scalar(
        select(AgentTask).where(AgentTask.id == task_id,
                                AgentTask.project_id == pr.id)
        .with_for_update())
    if t is None:
        raise HTTPException(404, "no such task")
    if t.status == "queued" and t.agent_id is None and t.kind not in PINNED_KINDS:
        return {"ok": True, "id": t.id, "unpinned": False,
                "note": "already in the pool"}
    was = await session.get(Agent, t.agent_id) if t.agent_id else None
    if why := _unpin(t):
        raise HTTPException(409, why)
    await session.commit()
    await audit.record(session, "ui", "ghost.task.unpin", user=user,
                       project_code=pr.code,
                       detail=f"returned {t.kind} task {t.id} to the pool from "
                              f"{was.name if was else 'a removed ghost'}",
                       commit=True)
    await broker.publish("agents", action="task", project=pr.code)
    return {"ok": True, "id": t.id, "unpinned": True,
            "note": await _nobody_can_run(session, pr.id, t.kind, None, _task_args(t))
                    or "any ghost on this project can take it now"}


@router.post("/tasks/priority")
async def set_tasks_priority(body: BulkPriorityIn,
                             pr: Project = Depends(require_project("user")),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Put many queued tasks in one band: critical, high, normal, low.

    Dispatch takes every critical task before any high one, and so on
    down; within a band, hand placement and then fairness decide. A
    task that changes band joins the new one in its fair middle.
    Refused whole (409) if any of them is no longer queued.
    """
    return await _set_priority(session, pr, user, body.ids, body.priority)


@router.post("/tasks/{task_id}/priority")
async def set_task_priority(task_id: int, body: PriorityIn,
                            pr: Project = Depends(require_project("user")),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """Put one queued task in a band. See `set_tasks_priority`."""
    return await _set_priority(session, pr, user, [task_id], body.priority)


@router.post("/tasks/{task_id}/launch")
async def launch_task_now(task_id: int,
                          pr: Project = Depends(require_project("user")),
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Put a queued task on an online agent's next beat, slot or no slot.

    This is for "I want this scan running NOW" -- the operator overrides
    the agent's own judgement about how many it can carry. The task is
    addressed to the least-loaded online agent able to run it and raised
    to PRIORITY_LAUNCH, which `heartbeat` hands over on that agent's
    next beat even when every slot is taken (`_express`). The ghost's
    memory veto, the scope gate and the heavy cap still apply.

    It used to set the task `claimed` directly. A heartbeat only hands
    out what it claims itself, so that task was never sent: the ghost
    did not know it held it, and ten minutes later the abandon sweep
    put it back in the pool "because the agent did not survive to
    finish it" -- which is the only reason launching ever appeared to
    work. The state stays `queued` (awaiting) until the beat takes it.

    Only one task per call: a batch override would be a different
    feature with different failure modes.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.project_id != pr.id:
        raise HTTPException(404, "no such task")
    if t.status != "queued":
        raise HTTPException(
            409, f"task {task_id} is {t.status}, not queued. "
                 f"Launch now only works on a task that is still waiting.")

    now = datetime.now(UTC)
    agents = [a for a in (await session.execute(
        select(Agent).where(
            Agent.project_id == pr.id,
            Agent.retired_at.is_(None),
            Agent.status == "online",
        ))).scalars().all()
        if _can_take(a, t.kind)
        and (s := _aware(a.last_seen)) is not None and now - s < OFFLINE_AFTER]
    if not agents:
        raise HTTPException(
            409, f"no online agent can run a {t.kind} task to launch this on")

    # Count what each already holds.
    load = {a.id: 0 for a in agents}
    held = (await session.execute(
        select(AgentTask.agent_id, func.count()).where(
            AgentTask.project_id == pr.id,
            AgentTask.status.in_(("claimed", "running")),
            AgentTask.agent_id.in_([a.id for a in agents]),
        ).group_by(AgentTask.agent_id))).all()
    for row in held:
        if row[0] in load:
            load[row[0]] = row[1]

    target = min(agents, key=lambda a: (load[a.id], a.id))
    t.agent_id = target.id
    t.priority = max(t.priority or 0, PRIORITY_LAUNCH)
    await session.commit()
    await audit.record(session, "ui", "ghost.task.launch", user=user,
                       project_code=pr.code,
                       detail=f"launched {t.kind} task {t.id} on {target.name}",
                       commit=True)
    await broker.publish("agents", action="task", project=pr.code)
    return {"ok": True, "agent": target.name, "agent_id": target.id,
            "state": _STATE["queued"], "raw_status": "queued",
            "note": f"goes to {target.name} on its next heartbeat, ahead "
                    f"of everything and whether or not a slot is free"}


# ------------------------------------------------ cancelling running work
#
# A queued task is deleted: nothing has been sent, and the row is only a
# plan. A RUNNING one cannot be deleted -- the scan is on a ghost, on
# somebody's network, and dropping the row would lose its result
# without stopping a packet. So it is asked to stop:
#
#   1. `cancel_requested_at` is set here. The task stays claimed/running
#      and keeps its slot: it IS still running until the ghost says not.
#   2. The holder's next heartbeat answers `cancel: [ids]`. The ghost
#      cancels that task's context -- SIGTERM to the scanner's process
#      group, SIGKILL ten seconds later, an in-process runner stops on
#      its context -- and acks on its next beat.
#   3. Its result arrives as `cancelled`, carrying whatever partial
#      output there was. Stored, never imported, never retried, no OOM
#      or interruption counters touched.
#
# A ghost that never acks -- a build that predates this, or one that is
# offline -- is closed out after CANCEL_ACK_GRACE by `expire_cancels`,
# and anything it sends for the task later is discarded. A task that
# FINISHES as the cancel is in flight is accepted as finished.


async def _cancel_one(session: AsyncSession, t: AgentTask,
                      now: datetime) -> dict:
    """Cancel one task, or say why not. Does not commit or audit.

    Returns what happened: `was` is "queued" or "running", `state` is
    what the task now is ("cancelled" -- gone from the queue -- or
    "cancelling"), and `repeat` is true for a running task that already
    had a cancel against it, which is answered and not re-audited.
    Raises 409 for a task that has already finished.
    """
    if t.kind in ("browser_replay", "nmap"):
        await session.refresh(t, with_for_update=True)
    args = json.loads(t.args) if t.args else {}
    out = {"task_id": t.id, "kind": t.kind,
           "subject": _subject(t.kind, args), "repeat": False}
    if t.kind == "browser_replay" and args.get("candidate") is True:
        from .. import credaccounts
        if t.status == "queued" or (t.status in _IN_FLIGHT and t.agent_id is None):
            # Preserve the recording's validation history on cancellation.
            t.status = "cancelled"
            t.finished_at = t.cancel_requested_at = t.cancel_acked_at = now
            t.error = "sign-in validation cancelled by operator"
            await credaccounts.discard_task_candidate(session, t)
            return {**out, "was": "queued", "state": "cancelled"}
    if t.status == "queued":
        await session.delete(t)
        return {**out, "was": "queued", "state": "cancelled"}
    if t.status in _IN_FLIGHT:
        if t.agent_id is None:
            # Claimed with no holder on record -- nothing exists to tell
            # it to stop, and nothing will ever report it. Closed now.
            t.status = "cancelled"
            t.finished_at = now
            t.cancel_requested_at = t.cancel_acked_at = now
            t.error = "cancelled by operator; no agent was holding it"
            return {**out, "was": "running", "state": "cancelled"}
        a = await session.get(Agent, t.agent_id)
        out["agent"] = a.name if a is not None else None
        if _timing_out(t):
            t.error = None          # the operator's cancel: nothing queued again
        if t.cancel_requested_at is not None:
            return {**out, "was": "running", "state": "cancelling",
                    "repeat": True}
        t.cancel_requested_at = now
        t.cancel_acked_at = None
        return {**out, "was": "running", "state": "cancelling"}
    raise HTTPException(
        409, f"task {t.id} is {_state(t)}, so there is nothing to cancel: it "
             f"is not waiting and not running.")


def _cancel_detail(r: dict) -> str:
    if r["was"] == "queued":
        return f"cancelled queued {r['kind']} on {r['subject']} (task {r['task_id']})"
    if r["state"] == "cancelled":
        return (f"cancelled claimed {r['kind']} on {r['subject']} "
                f"(task {r['task_id']}, no holder)")
    return (f"asked {r.get('agent') or 'its ghost'} to stop running "
            f"{r['kind']} on {r['subject']} (task {r['task_id']})")


_CANCEL_NOTE = {
    "queued": "removed from the queue; nothing had been sent",
    "running": "the ghost is told on its next heartbeat and stops the "
               "scanner gracefully (SIGTERM, then SIGKILL after 10s); "
               "partial output is kept on the task and not imported",
}


async def _cancel_and_record(session: AsyncSession, pr: Project, user: User,
                             task_id: int) -> dict:
    t = await session.get(AgentTask, task_id)
    if t is None or t.project_id != pr.id:
        raise HTTPException(404, "no such task")
    r = await _cancel_one(session, t, datetime.now(UTC))
    await session.commit()
    if not r["repeat"]:
        # `ghost.task.cancel` for both, the detail saying which: an
        # operator reading the trail needs to tell "took a plan out of
        # the queue" from "stopped a scan that was running".
        await audit.record(session, "ui", "ghost.task.cancel", user=user,
                           project_code=pr.code, detail=_cancel_detail(r),
                           commit=True)
        await broker.publish("agents", action="task", project=pr.code)
    return {"ok": True, "task_id": r["task_id"], "was": r["was"],
            "state": r["state"], "note": _CANCEL_NOTE[r["was"]]}


@router.delete("/tasks/{task_id}", status_code=204)
async def cancel_task(task_id: int,
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Cancel a task: take it out of the queue, or stop it running.

    Queued, it is deleted -- nothing has been sent. Running, it is asked
    to stop: its ghost hears on its next heartbeat, terminates the
    scanner gracefully and reports `cancelled` with whatever partial
    output it has, which is kept and not imported. Kept as DELETE for
    the callers that already use it; `POST /tasks/{id}/cancel` is the
    same operation and says which of the two happened.
    """
    await _cancel_and_record(session, pr, user, task_id)


@router.post("/tasks/{task_id}/cancel", response_model=dict)
async def cancel_task_post(task_id: int,
                           pr: Project = Depends(require_project("user")),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Cancel a task, and say what that meant.

    `was` is `queued` (deleted, nothing was sent) or `running`; `state`
    is `cancelled` or `cancelling` -- the latter until the ghost reports
    the scan stopped, or CANCEL_ACK_GRACE passes without it. 409 for a
    task that has already finished.
    """
    return await _cancel_and_record(session, pr, user, task_id)


class BulkCancelIn(BaseModel):
    """Which tasks to cancel: named, or chosen by filter.

    At least one of `ids`, `kind` or `agent_id`, or `all_active` -- an empty
    body cancelling every task on the engagement would be too easy to
    send by accident. `which` narrows a filter to queued or running
    work; named ids are cancelled whichever they are.
    """
    ids: list[int] = Field(default_factory=list, max_length=5000)
    kind: str | None = None
    agent_id: int | None = None
    which: str = Field("any", pattern="^(any|queued|running)$")
    all_active: bool = False
    limit: int = Field(1000, ge=1, le=5000)


@router.post("/tasks/cancel", response_model=dict)
async def cancel_tasks(body: BulkCancelIn,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Cancel many tasks at once, queued and running alike.

    Same rules as one at a time: a queued task is deleted, a running one
    is asked to stop on its ghost's next heartbeat, a finished one is
    reported in `skipped` and left alone.
    """
    if not (body.ids or body.kind or body.agent_id is not None
            or body.all_active):
        raise HTTPException(
            422, "name tasks in `ids`, or filter by `kind` or `agent_id`, or "
                 "set `all_active` to cancel every waiting and running task on the "
                 "engagement")
    states = {"any": ("queued", *_IN_FLIGHT), "queued": ("queued",),
              "running": _IN_FLIGHT}[body.which]
    q = select(AgentTask).where(AgentTask.project_id == pr.id,
                                AgentTask.status.in_(states))
    if body.ids:
        q = q.where(AgentTask.id.in_(body.ids))
    if body.kind:
        q = q.where(AgentTask.kind == body.kind)
    if body.agent_id is not None:
        q = q.where(AgentTask.agent_id == body.agent_id)
    rows = (await session.execute(
        q.order_by(AgentTask.id).limit(body.limit))).scalars().all()
    now = datetime.now(UTC)
    results = [await _cancel_one(session, t, now) for t in rows]
    touched = {r["task_id"] for r in results}
    skipped: dict[str, str] = {}
    if body.ids:
        rest = sorted(set(body.ids) - touched)
        if rest:
            found = {t.id: t for t in (await session.execute(
                select(AgentTask).where(AgentTask.project_id == pr.id,
                                        AgentTask.id.in_(rest))))
                .scalars().all()}
            for i in rest:
                t = found.get(i)
                skipped[str(i)] = ("no such task" if t is None
                                   else f"{_state(t)}, nothing to cancel"
                                   if t.status not in ("queued", *_IN_FLIGHT)
                                   else "did not match the filter")
    await session.commit()
    removed = [r["task_id"] for r in results if r["state"] == "cancelled"]
    stopping = [r["task_id"] for r in results if r["state"] == "cancelling"]
    fresh = [r for r in results if not r["repeat"]]
    if fresh:
        n_q = sum(1 for r in fresh if r["was"] == "queued")
        n_r = len(fresh) - n_q
        await audit.record(session, "ui", "ghost.task.cancel", user=user,
                           project_code=pr.code,
                           detail=f"bulk cancel: {n_q} queued task(s) "
                                  f"removed, {n_r} running task(s) asked to "
                                  f"stop", commit=True)
        await broker.publish("agents", action="task", project=pr.code)
    return {"cancelled": removed, "cancelling": stopping, "skipped": skipped,
            "limited": len(rows) >= body.limit}


@router.get("/{agent_id}/tasks", response_model=list[TaskOut])
async def list_tasks(agent_id: int, limit: int = Query(50, le=500),
                     task_id: int | None = None,
                     pr: Project = Depends(require_project("readonly")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    # TaskOut carries `summary`/`import_result` but never the raw
    # `output` or `stderr`, which can each be megabytes -- defer them so
    # this per-agent list does not detoast a result body it will not send.
    rows = (await session.execute(
        select(AgentTask).where(AgentTask.agent_id == agent_id,
                                AgentTask.project_id == pr.id,
                                *([AgentTask.id == task_id] if task_id is not None else []))
        .options(defer(AgentTask.output), defer(AgentTask.stderr))
        .order_by(AgentTask.id.desc()).limit(limit))).scalars().all()
    operator = await _operator(session, user, pr)
    return [_task_out(t, pr.code, operator) for t in rows]


class TaskImportBody(BaseModel):
    # Imported here rather than at module scope: the rest of this module
    # pulls scans.py in lazily, and there is no reason to be the one
    # import that reverses that.
    decisions: dict[str, HostDecision] = Field(
        default_factory=dict,
        description="host -> {action: add|map|reject, target: ...}")
    mode: str = Field("strict", description="strict | open")


@router.post("/{agent_id}/tasks/{task_id}/import")
async def import_task_result(agent_id: int, task_id: int,
                             body: TaskImportBody,
                             pr: Project = Depends(require_project("user")),
                             _: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Finish the import of a result the agent already delivered.

    A result arrives with no operator attached, so it is imported in
    strict mode: anything the project has not seen before is surveyed and
    nothing is written until somebody says otherwise. Without this route
    that is where it stopped -- the scan had run against the client's
    estate and the findings sat in `output` with no way to accept them
    short of editing the database by hand.

    The raw tool output is still on the task, so this re-runs the same
    importer over it with the answers. Unlike a held upload there is
    nothing to consume: the output stays put and the operator can try
    different decisions, which matters when the first answer maps a host
    to the wrong target.

    Decisions sent in the body win; for every host they do not name, an
    in-scope one is answered **add** (see `_auto_decisions`), so a reimport
    from the task modal creates what the operator scoped without asking
    about each address. Out-of-scope hosts stay surveyed either way.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.project_id != pr.id or t.agent_id != agent_id:
        raise HTTPException(404, "no such task")
    if not (t.output or "").strip():
        raise HTTPException(409, "this task carries no tool output to import")
    if not t.import_as:
        raise HTTPException(
            409, f"a {t.kind} result is not an importable scan format")

    from .scans import _run
    a = await session.get(Agent, agent_id)
    explicit = {k: Decision(action=v.action, target=v.target)
                for k, v in body.decisions.items()}
    auto = await _auto_decisions(session, pr, t.output, t.import_as,
                                 target_host=_task_subject(t))
    res = await _run(session, pr, t.output, t.import_as,
                     f"ghost:{a.name if a else agent_id}",
                     mode=body.mode,
                     decisions={**auto, **explicit},
                     target_host=_task_subject(t))
    t.import_result = res.model_dump_json()
    await session.commit()
    await broker.publish("agents", action="result", project=pr.code)
    for ch in ("targets", "services", "vulns", "web"):
        await broker.publish(ch, action="agent", project=pr.code)
    return {**res.model_dump(mode="json"), "sensitive": redact.sensitive(t.kind, t.args)}


# --------------------------------------------------------- agent routes
class IdentityIn(BaseModel):
    """What the agent presents once, to trade a token for an identity."""
    #: `enrol_token` was the original spelling. Accepted as an alias so
    #: an agent built before the rename can still redeem a token.
    enroll_token: str = Field(validation_alias=AliasChoices(
        "enroll_token", "enrol_token"))
    public_key: str = Field(description="Ed25519, base64 raw. The agent made "
                                        "this on its own host; the private "
                                        "half is not sent.")
    kex_public_key: str | None = Field(
        None, description="X25519, base64 raw. Omitting it means no sealing, "
                          "which an agent older than this field will do.")


#: The British spelling this route shipped with. Kept as an alias
#: because a deployed agent binary holding a fresh token should not be
#: bricked by a spelling change, and the cost of keeping it is a line.
@router.post("/enrol", response_model=dict, include_in_schema=False)
@router.post("/enroll", response_model=dict)
async def claim_identity(body: IdentityIn,
                         session: AsyncSession = Depends(get_session)):
    """Trade a one-time token for a mutual identity.

    This is the only moment the two sides learn each other. The agent
    sends the public half of a key it generated locally; it gets back
    this instance's public key, which it pins. From then on neither
    side accepts the other on a shared secret.

    The token is burned on success. It is not burned on a *failed*
    attempt, because the common failure is a typo and invalidating the
    token would mean re-enrolling for a slip -- but it is single-use
    and short-lived, so a burned-on-success token cannot be replayed to
    register a second key against the same agent.
    """
    tok = (body.enroll_token or "").strip()
    key = (body.public_key or "").strip()
    if not tok or not key:
        raise HTTPException(422, "both enroll_token and public_key are required")
    try:
        if len(agentcrypto.unb64(key)) != 32:
            raise ValueError
    except Exception as e:
        raise HTTPException(422, "public_key must be a base64 Ed25519 key") from e

    now = datetime.now(UTC)
    match: Agent | None = None
    for a in (await session.execute(
            select(Agent).where(Agent.enroll_token_hash.is_not(None)))).scalars():
        if verify_key(tok, a.enroll_token_hash or ""):
            match = a
            break
    if match is None:
        raise HTTPException(401, "unknown or already-used enrollment token")
    if match.enroll_used_at is not None:
        raise HTTPException(409, "this enrollment token has already been used")
    expires = _aware(match.enroll_expires_at)
    if expires and expires < now:
        raise HTTPException(
            401, "this enrollment token has expired — enroll the agent again")

    match.public_key = key
    kex = (body.kex_public_key or "").strip()
    if kex:
        try:
            if len(agentcrypto.unb64(kex)) != 32:
                raise ValueError
        except Exception as e:
            raise HTTPException(422, "kex_public_key must be a base64 X25519 key") from e
        match.kex_public_key = kex
    match.enroll_used_at = now
    # Burned, so the same token cannot register a second key later.
    match.enroll_token_hash = None
    _, server_pub = await server_identity(session)
    _, server_kex_pub = await server_kex(session)
    code = await _project_code(session, match.project_id)
    # The moment a scanner gains a credential against this
    # installation. Source `ghost`, not `ui`: no person is on the other
    # end of this request, and attributing it to one would be a lie
    # about who did it. The key itself is never recorded — only that
    # one was accepted, and for which agent.
    await audit.record(
        session, "ghost", "ghost.enroll", username=f"ghost:{match.name}",
        project_code=code,
        detail=f"{match.name} enrolled an identity"
               + (" with key agreement" if match.kex_public_key else ""))
    await session.commit()
    await broker.publish("agents", action="identity", project=code)
    return {"ok": True, "agent_id": match.id, "project": code,
            "server_public_key": server_pub,
            "server_kex_public_key": server_kex_pub,
            # Said back so the agent can refuse to run unsealed against
            # a server that cannot seal, rather than discovering it by
            # sending a scan result in the clear.
            "sealing": bool(match.kex_public_key),
            "connection_mode": match.connection_mode}


@router.post("/register", response_model=dict)
async def register(body: RegisterIn, request: Request,
                   a: Agent = Depends(agent_even_if_killed),
                   session: AsyncSession = Depends(get_session)):
    """Ghost announcing itself. Idempotent: it runs on every reconnect."""
    # Captured before any of it is overwritten. `last_seen` is set
    # further down, so NULL here is the honest test for "this agent has
    # never been heard from" -- which is a first start, not a return.
    was_status = a.status
    first_contact = a.last_seen is None
    a.platform, a.arch = body.platform, body.arch
    a.version, a.hostname = body.version, body.hostname
    a.privileged = bool(body.privileged)
    a.tools = json.dumps(body.tools or {})
    a.missing_tools = json.dumps(body.missing_tools or {})
    # NULL when not sent, so an old build stays "unknown" rather than
    # being recorded as able to run nothing.
    a.runner_kinds = (json.dumps(sorted({str(k) for k in body.runner_kinds}))
                      if body.runner_kinds is not None else None)
    # Forgotten on every registration. A restart is how a ghost gets a
    # new build, and the version string does not change across develop
    # builds -- so "it failed nuclei_dast last time" says nothing
    # about the binary that is registering now. Relearning costs one
    # bounced task per kind, not an attempt.
    a.no_runner_kinds = None
    # The egress address can ROTATE between reconnects -- a cloud EIP
    # swapped, a VPN re-dialled, a NAT gateway recycled -- and the
    # moment it does, the client sees a different number in their logs.
    # `register` is the ONLY write path for `outbound_ip` and runs on
    # every reconnect, so the old value is captured here, against the
    # new one, to turn a rotation into a dated audit line further down
    # rather than letting the address change leave no trace.
    old_outbound_ip = a.outbound_ip
    a.outbound_ip = body.outbound_ip
    a.outbound_ip_source = body.outbound_ip_source or None
    a.outbound_ip_note = body.outbound_ip_note or None
    # A build that does not say clears what a newer one said.
    body.store(a)
    a.public_name = (body.public_name or None)
    a.public_name_note = (body.public_name_note or None)
    # NULL when the agent could not tell, not False. False is a claim
    # that this host cannot bind 443, and the port picker warns on
    # it -- warning about a Ghost that is actually fine is how an
    # operator learns to ignore the warning.
    a.can_bind_privileged = (
        bool(body.can_bind_privileged)
        if body.can_bind_privileged_known else None)
    a.bind_note = (body.bind_note or None)
    a.interfaces = json.dumps(body.interfaces or [])
    # Blank is stored as NULL, not "". An older Ghost sends nothing and
    # a newer one that could not tell sends nothing, and both mean "no
    # answer" — which is not the same as `linux`, and not the same as
    # "no container". Flattening them here is how a UI ends up
    # asserting something nobody established.
    a.host_platform = body.host_platform or None
    a.host_platform_source = body.host_platform_source or None
    a.container = body.container or None
    a.call_in_url = body.call_in_url
    a.last_seen = datetime.now(UTC)
    # A new process. Counted on the id changing, not on registration:
    # one start announces twice (before and after installing tools),
    # and a ghost too old to send an id counts nothing rather than
    # every reconnect.
    if body.boot_id and body.boot_id != a.boot_id:
        a.boot_id = body.boot_id
        a.boot_count = (a.boot_count or 0) + 1
        a.last_boot_at = a.last_seen
        a.last_exit = (body.last_exit or "").strip()[:2000] or None
        if a.last_exit:
            a.unclean_exits = (a.unclean_exits or 0) + 1
    a.last_ip = request.client.host if request.client else None
    if a.status == "disabled":
        # A killed agent that comes back -- a restarted service, a
        # rebooted host -- is told to stop rather than refused. A 403
        # it cannot interpret would have it retry forever.
        await session.commit()
        return {"ok": True, "agent_id": a.id, "shutdown": True,
                "reason": "this agent was killed from Oddjob"}
    a.status = "online"
    await session.commit()
    code = await _project_code(session, a.project_id)
    # A rotation -- or the first address we ever saw -- becomes a dated
    # entry in the ghost AUDIT trail, NOT the per-target timeline: an
    # Event hangs off a target and a ghost is not one, so a target_id
    # invented to carry this would be a false line on a real host (same
    # reasoning as `kill` above). Only when the address actually MOVED:
    # register runs on every reconnect and an unchanged IP every few
    # seconds is exactly the noise the audit log exists to stay clear
    # of. A CLEARED address (new is None) is skipped on purpose -- the
    # agent momentarily failing to resolve its egress is "could not
    # determine", a transient gap, not a rotation to nothing, and
    # writing "changed to none" would put a false claim in an incident
    # narrative. Reached only on the live path: a killed agent returns
    # above, so a ghost that has been shut down does not log rotations
    # of an egress nobody is using. Its own commit so the dated fact
    # survives even though the registration write already landed.
    if a.outbound_ip and a.outbound_ip != old_outbound_ip:
        src = (f" (source: {a.outbound_ip_source})"
               if a.outbound_ip_source else "")
        detail = (f"{a.name} egress IP changed: "
                  f"{old_outbound_ip} → {a.outbound_ip}{src}"
                  if old_outbound_ip else
                  f"{a.name} reported egress IP {a.outbound_ip}{src}")
        # The durable side of the same fact: close the address this Ghost
        # was on and open the new one, so "every address this Ghost used,
        # and when" survives the audit log being pruned. Added before the
        # audit commit below so the interval row and the audit line land in
        # one transaction and cannot disagree.
        await ghostip.record_rotation(
            session, a, a.outbound_ip, source=a.outbound_ip_source)
        await audit.record(session, "ghost", "ghost.ip",
                           username=f"ghost:{a.name}", project_code=code,
                           detail=detail, commit=True)
        # The first thing to do with a NEW public egress address: check
        # whether a client FQDN still points at it — a subdomain takeover
        # the cloud just handed us. Backgrounded so registration returns
        # at once; it resolves the known names against the address and
        # fetches the decoy page, and on a hit files Collateral Damage and
        # holds the IP. A no-op for a private or container address.
        decoy.schedule(a.id, a.outbound_ip)
    await broker.publish("agents", action="register", project=code)
    if announces_online(was_status, "online"):
        pr_ = await session.get(Project, a.project_id)
        if pr_ is not None:
            await slack.announce_ghost(session, pr_, slack.ghost_online,
                                       name=a.name, ip=a.outbound_ip,
                                       first_time=first_contact)
    return {"ok": True, "agent_id": a.id, "project": code,
            "installable": list(INSTALLABLE),
            "task_kinds": sorted(TASK_KINDS),
            # The decoy page config the Ghost serves. Sent on every
            # register so an operator toggling it or moving the port takes
            # effect on the next reconnect without re-enrolling.
            "welcome_enabled": bool(a.welcome_enabled),
            "welcome_port": a.welcome_port or 9443,
            # Said plainly so the operator sees it in the agent list
            # rather than discovering it in a report six weeks later.
            "note": ("running unprivileged — SYN scans and OS detection "
                     "will silently fall back or fail" if not body.privileged
                     else "privileged")}


class BlockReport(BaseModel):
    """One host a Ghost is (or is no longer) blocked on."""
    #: The host as the Ghost was scanning it — a name, because a WAF
    #: blocks by name and two names on one address differ.
    host: str
    #: What refused it, as `browserfetch.Blocked` named it, or None when
    #: the signal was a status pattern rather than a fingerprinted page.
    waf: str | None = None
    status: int | None = None
    #: One line the Ghost offers as evidence: "was 200, now 403×7".
    evidence: str | None = None
    #: True when the host is answering normally again: clear the block
    #: rather than open one.
    cleared: bool = False


class HeartbeatIn(IPv6In):
    """What the agent says about itself when it checks in.

    Optional in full: an older agent sends an empty body, and the
    fallback below infers the same thing from what it is holding. A
    field here is the agent's own statement and is believed over the
    inference, because it is the only one of the two that cannot be
    stale.
    """
    #: False while at capacity. The queue is held until true.
    ready: bool | None = None
    #: What became of the listeners this agent was told to hold:
    #: `[{"id": 3, "bound": true, "error": ""}]`.
    #:
    #: Absent from an older agent, and absent is NOT "they all
    #: failed". A row nobody has reported on stays `pending`, which
    #: is the honest answer -- writing `failed` for silence would put
    #: a red cross against a port that is very likely fine. See
    #: `app/listeners.report`.
    listeners: list[dict] | None = None
    #: What it is working on, 0/None when idle. Kept for agents that
    #: run one task at a time; `running_tasks` is the general form.
    running_task: int | None = None
    #: Everything it is running. The server trusts this over its own
    #: record, because the agent is the only one that can be sure.
    running_tasks: list[int] | None = None
    #: How many more it will accept right now, as the agent sees it:
    #: its own view of what the host can stand, which the project's
    #: ceiling is then applied to. None from an agent that does not
    #: know, which is read as one.
    slots_free: int | None = None
    #: What it decided it can run in total, and why. Recorded so an
    #: operator can see a number the agent chose for itself rather
    #: than wondering why a 32-core box is running two things.
    capacity: int | None = None
    capacity_reason: str | None = None
    #: Task kinds this host cannot hold right now, whatever its slot
    #: count says.
    #:
    #: A free slot is not the same as the memory one task of a given
    #: kind needs. nuclei peaks at 185 MB merely COMPILING its
    #: template set, before a request is sent, so a 458 MB droplet
    #: reporting 143 MB available cannot run it however gently it is
    #: paced -- `-c 1` does not move a template-loading cost.
    #:
    #: Honoured where the tool and privilege checks are, and with the
    #: same outcome: the candidate stays queued for an agent that can
    #: take it. Not a refusal after claiming, which would livelock --
    #: the task returns to the pool and the same small host takes it
    #: again.
    #:
    #: Named `unaffordable`, not `cannot_run`: AgentOut already has a
    #: `cannot_run` meaning "the binary is missing", which is a
    #: persisted fact about the install. This is a transient one about
    #: right now, and one name for two different answers is how a
    #: fleet table ends up lying about why a host is idle.
    unaffordable: list[str] = []
    #: Live pressure fractions in [0,1]. -1 means unmeasurable.
    cpu_idle: float | None = None
    mem_free: float | None = None
    disk_free: float | None = None
    #: Hosts this Ghost now believes are BLOCKING it, from its own
    #: baseline — it saw each answer normally first, and only then start
    #: refusing. A cold failure is never here: that is a host that never
    #: worked, which is unreachable or out of scope, not a block. One
    #: entry carrying `cleared: true` is the opposite report — the host is
    #: answering again, so lift the block. See `blockwatch` on the Ghost
    #: and `cloudblock` here.
    blocked: list[BlockReport] | None = None
    #: Whether this Ghost was started willing to carry a proxy tunnel
    #: (`--proxy` / `GHOST_PROXY`). Absent from a build that has no
    #: tunnel client at all, and absent is kept as "never said" rather
    #: than read as false -- see `Agent.proxy_allowed`.
    proxy_allowed: bool | None = None
    #: Task ids from an earlier beat's `cancel` list that this Ghost has
    #: acted on: stopped, or did not know (already finished, or never
    #: received). Either way the server stops resending them. Absent
    #: from a build that predates cancelling, which is what the
    #: CANCEL_ACK_GRACE timeout is for.
    cancel_acked: list[int] | None = None
    #: Whether this Ghost will open an interactive login shell on its
    #: own box (`GHOST_HOST_SHELL`, on by default). Absent from a build
    #: older than the feature, and absent is kept as "never said", not
    #: false: the terminal is only offered on a Ghost that said yes, so
    #: an older build is correctly not offered one rather than offered
    #: one that will never open.
    host_shell: bool | None = None


class RetiredIn(BaseModel):
    """A ghost's last message: it has stopped, and this is what it took."""
    reason: str = ""
    removed: list[str] = []
    kept: list[str] = []
    failed: list[str] = []


@router.post("/retired", response_model=dict)
async def retired(body: RetiredIn,
                  a: Agent = Depends(agent_even_if_killed),
                  session: AsyncSession = Depends(get_session)):
    """A ghost confirming it has shut down and cleaned up after itself.

    `agent_even_if_killed`, necessarily: this arrives from an agent that
    has just been killed, and the whole value of the message is that it
    comes after the kill.

    Pressing Kill records an intention. This records what happened,
    which is a different fact and the one that matters at the end of an
    engagement — a ghost killed while its host was powered off never
    sends this, stays unretired, and that is the honest answer, because
    the tools really are still sitting on that machine.
    """
    now = datetime.now(UTC)
    a.retired_at = now
    a.retired_reason = (body.reason or "retired")[:300]
    a.retired_cleanup = json.dumps({"removed": body.removed[:100],
                                    "kept": body.kept[:100],
                                    "failed": body.failed[:100]})
    # Killed is how it stays. Retirement is the confirmation of a kill,
    # not a state an agent can put itself into to dodge one — and a
    # ghost that retired on the dead-man switch must not come back as
    # enabled the moment somebody restarts its host.
    # Already disabled: somebody killed it, and the kill closed its work.
    # Otherwise it stopped itself, having been out of touch too long, and
    # what it held is a lost Ghost's work.
    killed = a.status == "disabled"
    a.status = "disabled"
    a.last_seen = now
    await release_held(session, a, f"{a.name} shut down while holding this",
                       requeue=not killed, now=now)
    detail = f"{a.name} confirmed shutdown: {a.retired_reason}"
    if body.removed:
        detail += f"; uninstalled {', '.join(body.removed[:8])}"
    if body.failed:
        detail += f"; COULD NOT remove {', '.join(body.failed[:8])}"
    pr = await session.get(Project, a.project_id)
    await audit.record(session, "ghost", "ghost.retired",
                       project_code=pr.code if pr else None, detail=detail)
    await session.commit()
    await broker.publish("agents", action="retired",
                         project=pr.code if pr else None)
    # Deliberate, so it reads differently from going offline: a ghost
    # that said goodbye and one that stopped answering are the same
    # row and completely different news.
    if pr is not None:
        await slack.announce_ghost(session, pr, slack.ghost_retired,
                                   name=a.name, ip=a.outbound_ip)
    return {"ok": True, "recorded": True}


#: A pending host shell older than this is one the Ghost never opened,
#: and it is retired rather than asked for for ever. The same value as
#: `c2.HOST_SHELL_PENDING_TTL`, kept local so a router does not import
#: a router; the two are the ends of one timeout and must agree.
HOST_SHELL_PENDING_TTL = timedelta(seconds=90)


async def _desired_host_shells(session: AsyncSession,
                               agent_id: int) -> list[int]:
    """The host-shell sessions this Ghost should open. -> their ids.

    The pending ones, which is the whole desired set every beat -- a
    Ghost reconciles against it exactly as it does its listeners, so
    one that missed a beat is right within the next. A pending shell
    older than the TTL is one the Ghost never saw (offline, mid
    redeploy); it is closed with a reason here rather than asked for
    endlessly, because the beat is the thing that runs whether or not
    anybody is looking at the list.
    """
    now = datetime.now(UTC)
    rows = (await session.execute(
        select(ShellSession).where(
            ShellSession.agent_id == agent_id,
            ShellSession.kind == "host",
            ShellSession.state == "pending"))).scalars().all()
    wanted: list[int] = []
    changed = False
    for s in rows:
        created = s.created_at
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        if created is not None and (now - created) > HOST_SHELL_PENDING_TTL:
            s.state = "closed"
            s.closed_at = now
            s.probe_note = "the ghost did not open this shell in time"
            changed = True
        else:
            wanted.append(s.id)
    if changed:
        await session.commit()
    return sorted(wanted)


#: A recording nobody has driven for this long is over. A live browser is
#: the heaviest thing a Ghost runs and it holds a signed-in session on a
#: client's application, so a dialog somebody closed a tab on must not
#: leave one running for ever. Refreshed by every frame the operator's
#: dialog sends, so an active recording never trips it.
BROWSER_JOB_TTL = timedelta(minutes=30)


async def _desired_browsers(session: AsyncSession,
                            agent_id: int) -> list[dict]:
    """The recordings this Ghost should be driving a browser for.

    -> `[{"stream": job_id, "origin": ...}]`, the whole set every beat.

    The id the Ghost sends back is the JOB id rather than a stream on a
    tunnel, and it is the server's: the Ghost announces it on a stream it
    allocates (see `ghost/internal/shell/live.go`), so a late frame cannot
    be filed against another recording -- the same reasoning the proxy's
    own stream ids have, one level up.

    A job past `BROWSER_JOB_TTL` is closed here, on the beat, because the
    beat is the only thing that runs whether or not anybody is looking at
    a browser that has been abandoned.
    """
    now = datetime.now(UTC)
    rows = (await session.execute(
        select(BrowserJob).where(
            BrowserJob.agent_id == agent_id,
            BrowserJob.kind == "record",
            BrowserJob.state.in_(("starting", "running", "needs_human")),
            BrowserJob.closed_at.is_(None)))).scalars().all()
    out: list[dict] = []
    expired_ids: list[int] = []
    for j in rows:
        seen = j.updated_at or j.created_at
        if seen is not None and seen.tzinfo is None:
            seen = seen.replace(tzinfo=UTC)
        rec = livebrowser.live.get(j.id)
        if rec is not None:
            expired = time.monotonic() - rec.last_activity > BROWSER_JOB_TTL.total_seconds()
        else:
            expired = seen is not None and (now - seen) > BROWSER_JOB_TTL
        if expired:
            # A recorder may have saved while this heartbeat was deciding.
            # Re-test in the UPDATE, under the same row lock as _save's
            # finalization, so a stale heartbeat cannot undo a saved job.
            closed = (await session.execute(update(BrowserJob).where(
                BrowserJob.id == j.id,
                BrowserJob.closed_at.is_(None),
                BrowserJob.state.in_(("starting", "running", "needs_human")),
            ).values(state="cancelled", closed_at=now,
                     note="the recording was abandoned; "
                          "nothing was saved and the browser was closed")
                .returning(BrowserJob.id)
                .execution_options(synchronize_session=False))).scalar_one_or_none()
            if closed is not None:
                expired_ids.append(closed)
            continue
        if rec is not None:
            # `allow_invalid_tls` rides here, not on the relay: it is the
            # recording's own decision, frozen on the job row when the
            # operator started it (PATCH on the account is for REPLAYS, and
            # changing it mid-recording would make the browser's TLS state
            # disagree with what the trace shows). A Ghost too old to read
            # the field verifies, which is the safe direction.
            out.append({"stream": j.id, "origin": j.origin,
                        "nonce": j.owner_token_hash,
                        "allow_invalid_tls": bool(j.allow_invalid_tls)})
    if expired_ids:
        await session.commit()
        for job_id in expired_ids:
            livebrowser.live.close(job_id)
    return out


def _jail_hostnames(host: str | None, hostnames_json: str | None) -> list[str]:
    """Every DNS name a jailed terminal should reach, the primary first.

    A host is more than one address and often more than one name: the
    operator asked to "work this host", and the host is web01.acme.example
    AND its aliases. Each goes to the Ghost, which resolves it to its
    current A/AAAA (added to the cage) and maps it in /etc/hosts, so the
    terminal reaches the target by any of its names and still by nothing
    else. Deduped, lower-cased, trailing dot stripped. An IP-literal
    "name" is dropped -- there is nothing to resolve and the cage already
    holds the address.
    """
    out: list[str] = []
    seen: set[str] = set()
    cand: list[str] = [host or ""]
    if hostnames_json:
        try:
            cand += [str(n) for n in json.loads(hostnames_json)]
        except (ValueError, TypeError):
            pass                            # a malformed list is no list
    for n in cand:
        n = n.strip().rstrip(".").lower()
        if not n or n in seen:
            continue
        try:
            ipaddress.ip_address(n)
            continue                        # an address, not a name
        except ValueError:
            pass
        seen.add(n)
        out.append(n)
    return out


async def _desired_jail_shells(session: AsyncSession,
                               agent_id: int) -> list[dict]:
    """The jailed terminals this Ghost should open, each with its leash.

    Like `_desired_host_shells`, but a jail session carries the egress
    allow-list the Ghost needs to build the cage before it spawns the PTY:
    `{"id", "cidrs": [...], "host": "<name>", "hosts": [...]}`. `cidrs` is
    the enforced allow-list of addresses; `hosts` is every DNS name of the
    target, which the Ghost resolves (its current addresses join the cage)
    and maps in /etc/hosts so an operator can use any of them. `host` is
    kept for a Ghost too old to read `hosts`. A SEPARATE heartbeat field
    from `host_shells`, so a Ghost too old to know about jails simply never
    opens one rather than opening an UNconfined shell to a target -- the
    fail-safe that matters here.
    """
    from ..models import Target
    now = datetime.now(UTC)
    rows = (await session.execute(
        select(ShellSession, Target.host, Target.hostnames)
        .outerjoin(Target, Target.id == ShellSession.target_id)
        .where(ShellSession.agent_id == agent_id,
               ShellSession.kind == "jail",
               ShellSession.state == "pending"))).all()
    wanted: list[dict] = []
    changed = False
    for s, host, hostnames in rows:
        created = s.created_at
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        cidrs = [c for c in (s.jail_cidrs or "").split(",") if c]
        if (created is not None and (now - created) > HOST_SHELL_PENDING_TTL) \
                or not cidrs:
            # Never saw it, or it has no leash to enforce. A jail with no
            # allow-list would be an UNconfined shell to a target, so it is
            # closed, never opened.
            s.state = "closed"
            s.closed_at = now
            s.probe_note = ("the ghost did not open this shell in time"
                            if cidrs else "no egress leash to confine it to")
            changed = True
        else:
            wanted.append({"id": s.id, "cidrs": cidrs, "host": host or "",
                           "hosts": _jail_hostnames(host, hostnames)})
    if changed:
        await session.commit()
    return sorted(wanted, key=lambda d: d["id"])


@router.post("/heartbeat", response_model=dict)
async def heartbeat(request: Request, body: HeartbeatIn | None = None,
                    a: Agent = Depends(agent_even_if_killed),
                    session: AsyncSession = Depends(get_session)):
    """Keepalive, and the poll that hands out work.

    **One task at a time, and the queue is held here.** The agent beats
    throughout a scan, not only between scans — a 45-minute enumeration
    used to mean 45 minutes of silence, which is indistinguishable from
    having died — so a beat does NOT mean "give me work". Readiness is
    stated in the body, and nothing is dispatched until it is true.

    That used to be an emergent property of the client: the server
    handed work to anyone who asked and trusted a sequential agent not
    to ask twice. It is an invariant the server holds now, so a second
    process, a modified agent or a replayed request cannot take work
    this one is still running.

    Stranded work is self-healing for the same reason. An agent that
    checks in ready while the server still has a task against it did
    not survive to finish that task, so after a grace period it goes
    back in the queue rather than sitting in `claimed` for the rest of
    the engagement with nothing left to complete it.
    """
    now = datetime.now(UTC)
    ip = request.client.host if request.client else None
    # Only once it has gone stale. See HEARTBEAT_WRITE_EVERY: a quiet
    # beat that touches nothing else then writes nothing at all, which
    # is the point -- this row was being rewritten every 15 seconds
    # per agent to carry a timestamp read at 90-second resolution.
    seen = _aware(a.last_seen)
    if seen is None or (now - seen) >= HEARTBEAT_WRITE_EVERY:
        a.last_seen = now
    # An address CHANGE is always written: it is a fact about where
    # the Ghost is calling from, and the first thing an operator looks
    # at when one moves. Re-assigning the same address costs nothing —
    # SQLAlchemy compares against the loaded value and emits no column.
    if ip != a.last_ip:
        a.last_ip = ip
        a.last_seen = now
    if a.status == "disabled":
        # When it stopped is worth knowing exactly, so the throttle
        # does not apply to the beat that finds it killed.
        a.last_seen = now
        # Killed. Answer the heartbeat rather than refusing it, so the
        # agent is told to stop instead of retrying forever against a
        # 403 it cannot interpret. Recorded first: this is the last
        # thing we will hear from it, and when it stopped is worth
        # knowing.
        await session.commit()
        return {"ok": True, "task": None, "shutdown": True,
                "reason": "this agent was killed from Oddjob"}
    # Captured immediately before the write: nothing between the top of
    # this handler and here touches `status`, and the beat is the only
    # thing that brings a partitioned ghost back WITHOUT a re-register
    # -- a container restart re-registers, a network blip does not.
    was_status = a.status
    a.status = "online"
    if announces_online(was_status, "online"):
        pr_ = await session.get(Project, a.project_id)
        if pr_ is not None:
            await slack.announce_ghost(
                session, pr_, slack.ghost_online, name=a.name,
                ip=a.outbound_ip,
                # `platform` is only ever set by `register`, so NULL
                # means this one has never registered -- a first start
                # rather than a return.
                first_time=a.platform is None)

    # What this agent should be holding, and what it says it managed.
    # Both happen before any of the early returns below: a Ghost at
    # capacity still holds its ports, and an agent reporting a failed
    # bind has to be heard even on a beat that hands out no work.
    if body is not None and body.listeners is not None:
        await listeners.report(session, a.id, body.listeners)
    want = await listeners.desired(session, a.id)

    # Whether this Ghost will open an interactive shell on its own box.
    # Recorded when it says so -- believed over any default, like every
    # other self-report, because it is the only side that knows whether
    # GHOST_HOST_SHELL was set. Only written on a change, so a quiet
    # beat touches no column.
    if body is not None and body.host_shell is not None \
            and a.host_shell != body.host_shell:
        a.host_shell = body.host_shell

    if body is not None and body.ipv6_ok is not None:
        body.store(a)

    # The host shells this Ghost should be opening: the pending ones,
    # whole set every beat like the listeners, for the same reason --
    # reconciliation against a full list is what makes a Ghost that
    # missed a beat right within one more. Stale ones (the Ghost never
    # saw them) are retired first, so the list is only what is really
    # still wanted.
    host_shells = await _desired_host_shells(session, a.id)
    jail_shells = await _desired_jail_shells(session, a.id)
    # The recordings this Ghost is driving a browser for. The same
    # reconcile model as the shells: the whole set every beat, so an
    # entry that drops off is the operator closing the dialog and the
    # Ghost shutting that browser down.
    browsers = await _desired_browsers(session, a.id)

    # Block reports: the Ghost telling us a host it was working is now
    # refusing it. Requeue that work for another ghost and cycle this
    # Ghost's address if it is one we provisioned. Done BEFORE dispatch,
    # so a host just reported blocked is not handed straight back to this
    # Ghost on the very same beat.
    if body is not None and body.blocked:
        await cloudblock.ingest(session, a, body.blocked)

    # Hosts this Ghost is currently excluded from, loaded once and only
    # if a candidate makes us ask. Steers work away from a Ghost a target
    # is refusing, which is the standing half of "try another ghost".
    agent_blocks: set[str] | None = None

    async def host_blocked(task: AgentTask) -> bool:
        nonlocal agent_blocks
        if agent_blocks is None:
            agent_blocks = await cloudblock.active_blocks(session, a.id)
        if not agent_blocks:
            return False
        try:
            targs = json.loads(task.args) if task.args else {}
        except ValueError:
            return False
        # As in cloudblock: compare bare hosts, not URLs or host:port.
        return any(as_host(h).lower() in agent_blocks
                   for h in task_hosts(targs if isinstance(targs, dict) else {}))

    # Before working out what this agent can take: put back anything
    # the fleet's dead are still holding, so it can be among what this
    # one takes. `except_agent` because this agent's own held work is
    # decided below on its own word, which is better evidence than any
    # clock -- and it has just beaten, so it could not be lost anyway.
    # Throttled per project: with thirty agents beating every few
    # seconds this ran dozens of times a minute to find, almost always,
    # nothing. A lost holder is defined by minutes of silence, so a
    # check every REAP_EVERY loses nothing.
    if _reap_due(a.project_id):
        await reap_lost(session, a.project_id, except_agent=a.id)

    # Scope is re-checked here, not only at queue time. A task may sit
    # in the queue for hours, and the list can move under it — a host
    # added to the out-of-scope list after the scan was planned is
    # exactly the case a one-time check at queue time misses, and the
    # cost of missing it is packets on a host the client told us to
    # leave alone.
    # Loaded on first use: most beats hand out nothing and never ask.
    idx = None

    # The CNAME carve-out has to hold HERE as well as at queue time,
    # and it did not: 35 lookups queued cleanly and then every one
    # of them failed with "refused by the project's scope at
    # dispatch". Two gates, one patched -- which is a gate.
    #
    # Loaded lazily, and only when a resolve-only task is actually
    # about to be refused. A heartbeat arrives every few seconds
    # from every ghost, and a query per beat to answer a question
    # almost no beat asks is the wrong trade.
    hops: set[str] | None = None

    async def hop_set() -> set[str]:
        nonlocal hops
        if hops is None:
            hops = await scopegate.cname_hops(session, a.project_id)
        return hops

    # Likewise lazy, and for the same reason: every task this agent
    # is handed belongs to its own project, so this is one row, but a
    # heartbeat arrives every few seconds from every ghost and most
    # of them have nothing to dispatch.
    engagement_row: Project | None = None

    async def engagement() -> Project | None:
        nonlocal engagement_row
        if engagement_row is None:
            engagement_row = await session.get(Project, a.project_id)
        return engagement_row

    async def scope_refusal(task: AgentTask) -> str | None:
        if task.kind not in SCOPED_KINDS:
            return None
        # Checked here as well as at queue time, for the same reason
        # scope is: a task queued inside the window and handed out a
        # week later runs outside it, and nothing at queue time could
        # have seen that coming. An engagement that ends with 4,000
        # tasks queued must stop, not drain.
        #
        # Before `idx.defined`, deliberately. A project with no scope
        # list still has dates and a ceiling, and returning early on
        # the scope index would skip both.
        why = roe.refusal(await engagement(), task.kind)
        if why is not None:
            return why
        nonlocal idx
        if idx is None:
            idx = await index_for(session, a.project_id)
        if not idx.defined:
            return None
        try:
            args = json.loads(task.args) if task.args else {}
        except ValueError:
            args = {}
        ruling = check_task_targets(idx, args if isinstance(args, dict) else {})
        if ruling is None:
            return None
        # Refused by the list. The one thing that may still pass is a
        # DNS lookup of a name an in-scope host's own CNAME points
        # at -- same rule, same single kind, same closed candidate
        # set as at queue time.
        #
        # The carve-out must answer for EVERY host in the args, not
        # only the ones under `targets`. It used to read `targets`
        # alone while the refusal it was overriding could have come
        # from any key, so a task carrying one genuine hop there and
        # anything at all under `host` was re-admitted on the
        # strength of the hop -- a lookup of a name the carve-out
        # never examined. `task_hosts` is the same reader the refusal
        # came out of, which is the property that makes the two agree.
        if task.kind in scopegate.RESOLVE_ONLY_KINDS:
            subjects = scopegate.task_hosts(args if isinstance(args, dict) else {})
            known = await hop_set()
            if subjects and all(
                    scopegate.resolvable_hop(task.kind, str(t), known)
                    for t in subjects):
                return None
        return ruling.reason

    async def drop(task: AgentTask, why: str) -> None:
        """Fail it rather than skip it. A task silently passed over on
        every poll is one an operator watches stay 'queued' forever
        with nothing saying why.

        The sentence does not name the scope list any more: this gate
        now also refuses on the engagement's dates and its technique
        ceiling, and "refused by the project's scope" sent an
        operator whose engagement had expired to go and edit the
        scope list.
        """
        if _staged_signin(task):
            await session.refresh(task, with_for_update=True)
            if task.status != "queued":
                return
            await _discard_signin(session, task)
        task.status = "failed"
        task.error = f"refused by this engagement's rules at dispatch: {why}"
        task.finished_at = datetime.now(UTC)

    # What this agent is already holding. Anything here means the last
    # dispatch has not come back.
    held = (await session.execute(
        select(AgentTask).where(AgentTask.agent_id == a.id,
                                AgentTask.status.in_(("claimed", "running")))
        .order_by(AgentTask.id))).scalars().all()

    # Cancelling running work. The ghost's acks first: an id it says it
    # has acted on is not sent again, whether it stopped the task or did
    # not know it (already finished, never received) -- both are answers,
    # and resending either would be a loop. An ack for a task that is not
    # held here any more is simply ignored.
    acked = set(body.cancel_acked or []) if body is not None else set()
    beat_at = datetime.now(UTC)
    for h in held:
        if h.id in acked and cancelling(h) and h.cancel_acked_at is None:
            h.cancel_acked_at = beat_at
    # Then anything it has had long enough to act on and has not, closed
    # out here -- see CANCEL_ACK_GRACE. Its status leaves the in-flight
    # set, so every count below stops charging this ghost for it.
    await expire_cancels(session, held, beat_at)
    # What is still to be said. Every return below carries it, the
    # no-free-slot ones included: a ghost at capacity is exactly the
    # ghost an operator is most likely to be freeing a slot on.
    cancel_ids = [h.id for h in held
                  if cancelling(h) and h.cancel_acked_at is None]

    # The agent's own word on what it is doing and what it can take.
    # It beats while it is working, so the beat alone says nothing
    # about readiness.
    said = body.ready if body is not None else None
    doing_list = list(body.running_tasks or []) if body is not None else []
    if body is not None and body.running_task:
        doing_list.append(body.running_task)
    doing = set(doing_list)
    # Kinds this host says it cannot hold right now. A free slot is
    # not the same as the memory one task of a given kind needs --
    # nuclei wants 185 MB just to compile its templates.
    unaffordable = set(body.unaffordable or []) if body is not None else set()

    # How many it will accept. The project sets a ceiling and the agent
    # reports what its host can stand; the lower wins, because either
    # one saying "no more" is a reason not to send more. An agent that
    # reports nothing is read as one at a time, which is what every
    # agent did before any of this existed.
    pr_obj = await session.get(Project, a.project_id)
    ceiling = _project_ceiling(pr_obj)
    if body is not None and body.capacity is not None:
        a.capacity = max(1, int(body.capacity))
    if body is not None and body.capacity_reason:
        a.capacity_reason = body.capacity_reason[:300]
    # Live pressure fractions for the fleet table tooltip and charts.
    # -1 means the agent measured but could not determine (non-Linux).
    if body is not None:
        if body.cpu_idle is not None:
            a.cpu_idle = body.cpu_idle
        if body.mem_free is not None:
            a.mem_free = body.mem_free
        if body.disk_free is not None:
            a.disk_free = body.disk_free
        # Assigned only when it differs, so a quiet beat stays a beat
        # that writes nothing (see HEARTBEAT_WRITE_EVERY).
        if (body.proxy_allowed is not None
                and a.proxy_allowed != body.proxy_allowed):
            a.proxy_allowed = body.proxy_allowed
        # Append to the history ring buffer (max 60 entries ≈ 15 min).
        if body.cpu_idle is not None or body.mem_free is not None:
            hist = []
            if a.pressure_history:
                try:
                    hist = json.loads(a.pressure_history)
                except (ValueError, TypeError):
                    hist = []
            hist.append({
                "t": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "cpu": body.cpu_idle if body.cpu_idle is not None else -1,
                "mem": body.mem_free if body.mem_free is not None else -1,
                "disk": body.disk_free if body.disk_free is not None else -1,
            })
            a.pressure_history = json.dumps(hist[-60:])
    # Sent back on every heartbeat as `max_parallel`. It used to be the
    # project ceiling, which the agent ignored and which told it
    # nothing about itself; it is the effective per-agent number now,
    # and the agent adopts it. That is what makes a per-ghost override
    # take effect at all -- see the note on `slots_free` below.
    allowed = effective_parallel(a, ceiling)
    if body is not None and body.slots_free is not None and not a.parallel_override:
        # The agent's own count of free slots, which it computed from
        # its own capacity. Honoured when the agent is deciding.
        #
        # NOT honoured while an override is set, and that is the whole
        # reason the override needs saying twice. The agent works out
        # `slots_free` before it has been told the new number, so
        # taking the lower of the two clamps the override straight back
        # to what the agent already believed -- the setting would move
        # in the database, change nothing, and look broken. It is sent
        # down in this same response; by the next heartbeat the agent
        # agrees and this branch stops mattering.
        free = max(0, min(int(body.slots_free), allowed - len(doing)))
    elif said is None:
        free = 0 if doing else 1          # silent agent: one at a time
    else:
        free = max(0, allowed - len(doing)) if said else 0

    # The agent's veto, told apart from it merely being full. Both
    # arrive as `ready: false`; only the veto is about the HOST (memory,
    # disk), and only the veto stops the express lane below. A ghost
    # with every slot busy can still send one replayed request.
    pressured = bool(
        said is False and body is not None
        and len(doing) < max(1, int(body.capacity or allowed)))

    # What this beat decided, kept on the agent for `GET /api/ghosts`.
    # The inputs above were read and thrown away, so a ghost vetoing
    # itself on memory, one the server read as full and one the
    # dispatcher walked past were all the same row: idle, deep queue,
    # nothing to say why.
    skipped: dict[str, int] = {}

    def passed_over(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    def record(handed: int, why_idle: str | None = None,
               **extra) -> None:
        # No timestamp, deliberately: `last_seen` already says how
        # recent the beat was, and a stamp would make every beat a
        # write. Without one, an idle ghost re-saying the same thing
        # leaves the row alone -- SQLAlchemy compares before it emits.
        note = {"ready": said,
                "slots_free": body.slots_free if body is not None else None,
                "unaffordable": sorted(unaffordable),
                "free": free, "handed_out": handed,
                # Read by `pick_ghost`: a ghost holding itself off on
                # memory is not where to send somebody's replay.
                "pressured": pressured,
                "skipped": dict(skipped), **extra}
        if why_idle:
            note["why_idle"] = why_idle
        a.last_dispatch = json.dumps(note, sort_keys=True)

    if held:
        now = datetime.now(UTC)
        released = 0
        for h in held:
            if h.id in doing:
                # It says it is running exactly this. Nothing to decide.
                continue
            if h.status not in _IN_FLIGHT or h.cancel_requested_at is not None:
                # Closed out above, or being cancelled: an operator asked
                # for this to STOP, and releasing it back to the queue
                # would run it again. expire_cancels settles it.
                continue
            since = _aware(h.started_at or h.claimed_at)
            if since is None or (now - since) < ABANDON_AFTER:
                # Inside the grace window. Usually a result POST still
                # in flight on another connection, which must not be
                # raced into a duplicate run.
                continue
            if said is False and not doing:
                # At capacity, but will not say with what. An older
                # agent, so the claim is left alone rather than raced.
                continue
            if await _stop_abandoned_signin(session, h, now):
                continue
            h.status = "queued"
            h.agent_id = None
            h.claimed_at = h.started_at = None
            h.error = (f"released after {int(ABANDON_AFTER.total_seconds())}s: "
                       f"{a.name} checked in "
                       + ("ready for work" if said else "without it")
                       + " while still holding this, so it did not survive "
                         "to finish it")
            released += 1
        if released:
            log.warning("released %d abandoned task(s) from %s", released, a.name)
            await session.commit()
        live = [h.id for h in held if h.status in ("claimed", "running")]
        if live and body is None:
            # A silent agent runs one at a time, so anything it holds
            # means the queue waits here.
            record(0, f"holding {len(live)} task(s), and an agent that "
                      "sends no heartbeat body runs one at a time")
            await session.commit()
            return {"ok": True, "task": None, "holding": live,
                    "slots_free": 0, "max_parallel": allowed,
                    "listeners": want, "debug": bool(a.debug),
                    "proxy_enabled": bool(a.proxy_enabled),
                    "host_shells": host_shells,
                    "jail_shells": jail_shells,
                    "browsers": browsers,
                    "cancel": cancel_ids}
        free = max(0, min(free, allowed - len(live)))

    # Express work waiting for this ghost? Asked only when the slots
    # are full -- otherwise the ordinary pass below takes it first
    # anyway, priority being what it orders by. See `_express`.
    express_waiting = False
    if free <= 0 and not pressured and not (held and body is None):
        express_waiting = (await session.execute(
            select(AgentTask.id).where(
                AgentTask.agent_id == a.id,
                AgentTask.status == "queued",
                _express_sql()).limit(1))).first() is not None

    if free <= 0 and not express_waiting:
        if said is False:
            # The agent's own veto. Its reason travels as
            # `capacity_reason` -- "holding off: 12.0% memory free" --
            # which was stored and never put next to the idle ghost.
            why_idle = "the agent says it is not ready for work" + (
                f": {a.capacity_reason}" if a.capacity_reason else "")
        elif (body is not None and body.slots_free is not None
                and body.slots_free <= 0 and not a.parallel_override):
            why_idle = "the agent reports no free slots"
        else:
            why_idle = f"every slot is in use ({allowed} allowed)"
        record(0, why_idle)
        await session.commit()
        return {"ok": True, "task": None, "holding": sorted(doing),
                "slots_free": 0, "max_parallel": allowed,
                "listeners": want, "debug": bool(a.debug),
                "proxy_enabled": bool(a.proxy_enabled),
                "host_shells": host_shells,
                "jail_shells": jail_shells,
                "browsers": browsers,
                "cancel": cancel_ids}

    # One slot is always left for AI work (a mission's or an agentic
    # session's), so a backlog of scans can never fill a Ghost and leave a
    # session unable to start. A Ghost with one slot has nothing to leave:
    # reserving it would stop all scanning, and going over it would break a
    # limit somebody set for the client's sake. There, AI work is simply next
    # in line when the slot frees. (A session's replay is express, above.)
    scan_slots = max(1, allowed - 1)

    def _ai(t: AgentTask) -> bool:
        return t.mission_id is not None or t.job_id is not None

    def scans_full() -> bool:
        running = sum(1 for h in held if not _ai(h)
                      and h.status in ("claimed", "running")
                      and not _express(h))
        running += sum(1 for c in chosen if not _ai(c)
                       and c.id not in express_ids)
        return running >= scan_slots

    needs_ipv6 = ipv6.Needs(session, a.project_id)

    async def ai_first(*where) -> list[AgentTask]:
        """The dispatch window, with AI work at its head. Asked separately
        because a window full of scans would not otherwise show it."""
        if not a.ipv6_ok:
            where = (*where, ipv6.visible(now))
        ai = (await session.execute(_next_up(
            *where, or_(AgentTask.mission_id.is_not(None),
                       AgentTask.job_id.is_not(None))))).scalars().all()
        rest = (await session.execute(_next_up(*where))).scalars().all()
        seen = {t.id for t in ai}
        return [*ai, *(t for t in rest if t.id not in seen)]

    # Up to `free`, not one. Work addressed to this agent by name
    # comes first: the operator chose it, and a routing policy should
    # not second-guess that.
    chosen: list[AgentTask] = []
    # Heavy work is capped separately from the slot count, because a
    # slot is not a fixed amount of memory. What this agent already
    # holds counts: the cap is about what is running on the host, not
    # about what this one heartbeat hands out.
    heavy_cap = heavy_allowance(allowed)
    heavy_now = sum(1 for h in held
                    if h.kind in HEAVY_KINDS
                    and h.status in ("claimed", "running"))

    def heavy_held() -> int:
        return heavy_now + sum(1 for c in chosen if c.kind in HEAVY_KINDS)

    # Express tasks ride over the slot count, so they are not counted
    # against it. See `_express`.
    express_ids: set[int] = set()

    def slots_used() -> int:
        return len(chosen) - len(express_ids)

    # The project's per-kind ceilings, per ghost: what this agent holds
    # of a kind plus what this beat has handed it already.
    per_kind = kind_limits(pr_obj)

    def at_kind_limit(kind: str) -> bool:
        cap = per_kind.get(kind)
        if not cap:
            return False
        held_k = sum(1 for h in held if h.kind == kind
                     and h.status in ("claimed", "running"))
        return held_k + sum(1 for c in chosen if c.kind == kind) >= cap

    # Ghosts other than this one that could take a task this one was
    # OOM-killed on. Looked up once, and only if such a task comes up.
    _others: list[Agent] | None = None

    async def another_could_take(cand: AgentTask) -> bool:
        nonlocal _others
        if _others is None:
            _others = [o for o in await _eligible_agents(session, a.project_id)
                       if o.id != a.id]
        return any(_has_tool(o, cand.kind)
                   and (o.privileged or not _needs_privilege(cand))
                   for o in _others)

    # One timestamp for every claim this beat makes. See `_claim`.
    claim_at = datetime.now(UTC)

    for cand in await ai_first(AgentTask.agent_id == a.id,
                               AgentTask.status == "queued"):
        exp = not pressured and _express(cand)
        if exp:
            if len(express_ids) >= EXPRESS_PER_BEAT:
                continue
        elif slots_used() >= free:
            # `continue`, not `break`: an express task further down the
            # window still goes. The window is DISPATCH_WINDOW rows.
            continue
        why = await scope_refusal(cand) or await _script_refusal(session, cand)
        if why is not None:
            await drop(cand, why)
            passed_over("refused")
            continue
        if not _has_tool(a, cand.kind):
            # Addressed to this agent, which does not have what it
            # needs. Failed rather than left waiting forever: nothing
            # about this agent is going to change, and a task queued
            # against it is a task that will never run.
            await drop(cand, f"{a.name} does not have {KIND_TOOL[cand.kind]} and "
                       f"could not install it. Queue this against an agent "
                       f"that has it, or to the project pool.")
            passed_over("refused")
            continue
        if not exp and not _ai(cand) and scans_full():
            # After the two refusals above: a task that can never run here
            # fails now rather than waiting for a slot to say so.
            passed_over("reserved_for_ai")
            continue
        if not _has_runner(a, cand.kind):
            # Left queued, not dropped, unlike the missing tool: the
            # fix is a newer build of THIS agent, which is a restart
            # away, and the operator chose this one. Handing it over
            # would only have it fail "no runner" -- see `_has_runner`.
            continue
        if _too_old(a, cand):
            # Left queued: a newer Ghost runs it as asked, and this one
            # would not understand it. See `_too_old`.
            passed_over("too_old")
            continue
        if await ipv6.holds_back(needs_ipv6, a, cand, claim_at):
            passed_over("needs_ipv6")
            continue
        if _needs_privilege(cand) and not a.privileged:
            # Left queued, not dropped, unlike the missing-tool case
            # above: a privileged agent elsewhere in the fleet can run
            # this, and nothing about the task is wrong. Only this one
            # cannot take it.
            passed_over("needs_privilege")
            continue
        if cand.kind in HEAVY_KINDS and heavy_held() >= heavy_cap:
            # Left queued, not dropped: it is a perfectly good task and
            # this agent will take it on a later beat. Slots are counted
            # in tasks and this one costs several.
            passed_over("heavy_cap")
            continue
        if at_kind_limit(cand.kind):
            # The project's per-kind ceiling, which applies to addressed
            # work too: it exists because of what the kind does to one
            # ghost's memory, and that is the same whoever chose it.
            continue
        if cand.kind in unaffordable:
            # The host cannot hold one of these right now. Left
            # queued like the checks above: nothing is wrong with the
            # task, and memory frees up. Addressed work stays
            # addressed -- an operator chose this agent, and quietly
            # moving it elsewhere would be a different decision.
            passed_over("unaffordable")
            continue
        if await host_blocked(cand):
            # This Ghost is being blocked reaching the task's host. Left
            # queued rather than run into the same refusal again -- the
            # block clears on its own after the cooldown, and a requeue
            # has usually already moved this to the pool for a ghost the
            # target has not learned yet.
            continue
        if await _claim(session, a.id, cand, claim_at):
            chosen.append(cand)
            if exp:
                express_ids.add(cand.id)

    examined = 0
    if slots_used() < free:
        # Then the project's pool, each kind in turn, subject to the
        # routing policy. Walked rather than filtered in SQL because "is this
        # agent the primary right now" is a question about live
        # heartbeats, not a column.
        project = await session.get(Project, a.project_id)
        pool = await ai_first(AgentTask.project_id == a.project_id,
                              AgentTask.agent_id.is_(None),
                              AgentTask.status == "queued")
        examined = len(pool)
        for cand in pool:
            if slots_used() >= free:
                break
            if not _ai(cand) and scans_full():
                passed_over("reserved_for_ai")
                continue
            why = (await scope_refusal(cand)
                   or await _script_refusal(session, cand))
            if why is not None:
                await drop(cand, why)
                passed_over("refused")
                continue
            if not _has_tool(a, cand.kind):
                # Left in the pool, not failed: another agent may well
                # have the tool, and this is exactly what pooling is
                # for. It only becomes a problem if none of them do,
                # which the queue depth makes visible.
                passed_over("no_tool")
                continue
            if not _has_runner(a, cand.kind):
                # Its build cannot run this kind. Skipped BEFORE
                # claiming, for the reason `unaffordable` is below:
                # taken and handed back, it returns to the pool for
                # this same ghost to take again. Before this check it
                # was worse -- taken, failed, and passed to the next
                # old ghost until three had killed it.
                continue
            if _too_old(a, cand):
                passed_over("too_old")
                continue
            if await ipv6.holds_back(needs_ipv6, a, cand, claim_at):
                passed_over("needs_ipv6")
                continue
            if _needs_privilege(cand) and not a.privileged:
                # Same reasoning as the tool check: a privileged agent
                # in the pool will take it. Only -sS and masscan land
                # here; -sT and -sV are open to everyone.
                passed_over("needs_privilege")
                continue
            if cand.kind in HEAVY_KINDS and heavy_held() >= heavy_cap:
                # Stays in the pool for an agent with room. This is
                # what pooling is for.
                passed_over("heavy_cap")
                continue
            if at_kind_limit(cand.kind):
                continue
            if (cand.oom_agent_id == a.id
                    and await another_could_take(cand)):
                # It was OOM-killed HERE last time. Another ghost that
                # can run it is online, so leave it for that one; with
                # none, this one is better than nothing.
                continue
            if cand.kind in unaffordable:
                # Same again, and this is the case that matters: a
                # 458 MB host must not take a task needing 185 MB
                # resident when a 4.9 GB one is in the same pool.
                # Skipped BEFORE claiming, because declining after
                # claiming puts it back in the pool for the same host
                # to take again -- a livelock, not a retry.
                passed_over("unaffordable")
                continue
            if await host_blocked(cand):
                # A target is refusing this Ghost on this host. Leave it
                # in the pool for a ghost on a different address; that is
                # exactly what "try another ghost" asks the pool to do.
                continue
            # NOT `cand.agent_id = a.id`. That marks the ORM row dirty,
            # and the next autoflush writes it out as an unconditional
            # UPDATE -- the very write that let two heartbeats both
            # take the same task. Ownership is settled by `_claim`,
            # which only wins a row that is still unclaimed; a row lost
            # to another heartbeat is simply skipped.
            if project is None or not await _may_claim(session, project, a, cand):
                # The routing policy or a country gate said another
                # agent, or none. Counted, because in `primary` mode
                # or under a country list this is the whole answer.
                passed_over("routing")
                continue
            if await _claim(session, a.id, cand, claim_at):
                chosen.append(cand)
            else:
                passed_over("taken_by_another")

    if chosen:
        record(len(chosen), examined=examined)
    else:
        record(0, ("every queued task it was offered was passed over; "
                   "see `skipped`") if skipped else "nothing queued for it",
               examined=examined)

    out = []
    _reverse_candidates: list[str] | None = None
    _extra_words: list[str] | None = None
    # A sentinel rather than None, because None is a real answer here
    # -- "this project sets no User-Agent" -- and using it as "not
    # looked up yet" would re-query on every task in the batch.
    # The project's User-Agent policy (rotate?, static value), looked up
    # once for the batch. _UNSET distinguishes "not looked up" from the
    # real answer "(False, None)" -- no project UA -- so a project
    # without one does not re-query on every task.
    _ua_policy: tuple[bool, str | None] | object = _UNSET
    for t in chosen:
        targs = json.loads(t.args) if t.args else {}
        if t.kind == "reverse_ip" and not targs.get("candidates"):
            # Filled in here rather than stored per task. See _candidates.
            if _reverse_candidates is None:
                _reverse_candidates = await _candidates(session, a.project_id)
            if _reverse_candidates:
                targs = {**targs, "candidates": _reverse_candidates}
        if t.kind == "gobuster" and not targs.get("extra_words"):
            # The project's own paths, appended to whatever wordlist the
            # agent uses. Filled in HERE rather than stored on the task
            # for the same reason as the candidates above: a task
            # queued on Monday should use the list as it stands when it
            # runs, not as it stood when somebody pressed the button.
            if _extra_words is None:
                _extra_words = await _project_words(session, a.project_id)
            if _extra_words:
                targs = {**targs, "extra_words": _extra_words}
        if t.kind == "nmap":
            # Filled in at hand-over like the two above, so a task
            # queued before this existed gets it as well. See
            # `nmap_skip_discovery` for why, and for the opt-out.
            targs = nmap_skip_discovery(targs)
            targs = {**targs, "timeout_seconds": nmaptimeout.limit(targs)}
        if t.kind in UA_KINDS and not targs.get("user_agent"):
            # Filled in at hand-over for the same reason as the two
            # above: the engagement's attribution string as it stands
            # when the scan runs, not as it stood when the task was
            # queued. Changing it should not mean draining the queue.
            #
            # `not targs.get(...)` so an explicit per-task value wins.
            # A dialog that let somebody set one for a single run would
            # be pointless if this overwrote it.
            if _ua_policy is _UNSET:
                _ua_policy = await _project_ua_policy(session, a.project_id)
            _rotate, _static = _ua_policy  # type: ignore[misc]
            if _rotate:
                # A different real browser string PER TASK -- chosen here,
                # not cached with the policy, so two tasks in one
                # hand-over do not share one. None when the pool is
                # missing: fall through to the agent's own attributable
                # default rather than a blank header, never to the static
                # value, which the box exists to ignore.
                _choice = useragents.random_user_agent()
                if _choice:
                    targs = {**targs, "user_agent": _choice}
            elif _static:
                targs = {**targs, "user_agent": _static}
                # The project's own string can hold anything, and the
                # request the tool reports carries it. Recorded on the
                # stored task, which is what decides who reads its output.
                t.args = json.dumps({**(json.loads(t.args or "{}")),
                                     "added_user_agent": True})
        if t.kind == katanaargs.KIND:
            # The engagement's permission to validate secrets, as it
            # stands NOW. See katanaargs.for_handover.
            targs = katanaargs.for_handover(t.kind, targs, await engagement())
        if t.kind == "amass":
            # The project's FQDN-derived brute-force wordlist and the
            # operator's per-source API keys, filled in HERE rather than
            # stored on the task: the wordlist should reflect the targets
            # as they stand now, and the API keys are SECRETS that must
            # not sit in the AgentTask.args column. See amassargs.
            targs = await amassargs.for_handover(session, a.project_id, targs)
        if t.kind in webscans.PACED_KINDS or t.kind in webscans.JWT_KINDS:
            # The rate the project allows now, and a captured token, which
            # like the keys above is never stored on the task.
            targs = await webscans.for_handover(session, await engagement(),
                                                t.kind, targs)
        out.append({"id": t.id, "kind": t.kind, "args": targs})
    await session.commit()
    # `task` singular is kept alongside `tasks`: an agent built before
    # this reads only the first field and would otherwise be handed
    # nothing at all by a server that had moved on without it.
    return {"ok": True, "task": out[0] if out else None, "tasks": out,
            "slots_free": free, "max_parallel": allowed,
            # The address Oddjob currently believes this Ghost calls from.
            # After a background IP cycle this is the NEW one, which is how
            # the Ghost learns its egress moved: it re-probes and re-
            # baselines its block watch so a block on the old address does
            # not follow it onto the new one.
            "outbound_ip": a.outbound_ip,
            "listeners": want, "debug": bool(a.debug),
            "proxy_enabled": bool(a.proxy_enabled),
            "host_shells": host_shells,
            "jail_shells": jail_shells,
            "browsers": browsers,
            # Running tasks an operator has asked this ghost to stop.
            # Resent every beat until acked (`cancel_acked`) or the
            # task's result arrives. A build that predates this ignores
            # the key; CANCEL_ACK_GRACE closes those out.
            "cancel": cancel_ids}


#: How many lines one agent keeps. Oldest are dropped past this.
#:
#: A cap rather than a time window because the failure this exists for
#: is a ghost that has stopped doing anything -- its last hundred lines
#: matter and its age does not. A chatty agent left in debug for a week
#: would otherwise quietly become the largest table in the database.
DEBUG_LOG_KEEP = 2000

#: The longest single line that will be stored. A log line is a log
#: line; a ghost that tries to send a scan's whole output through here
#: gets it clipped rather than refused, because losing the rest of the
#: batch to one long line is worse.
DEBUG_LINE_MAX = 4000

#: Most lines one POST may carry.
DEBUG_BATCH_MAX = 500


class DebugLine(BaseModel):
    at: datetime | None = None
    line: str = ""


class DebugBatch(BaseModel):
    lines: list[DebugLine] = []


@router.post("/debug-lines", response_model=dict)
async def ship_debug(body: DebugBatch, a: Agent = Depends(agent_from_key),
                     session: AsyncSession = Depends(get_session)):
    """A ghost posting its own log.

    A separate path from the operator's `GET /debug`, not the same one
    with a different method, because the gatekeeper allowlist matches
    on path alone. Sharing the path would have let the read past the
    middleware and left it resting on the route's own dependency --
    the authorization would still have held, but one layer thinner,
    and for no better reason than a tidier URL.

    Accepted only while the operator has debug on for this agent. An
    agent that has not yet seen the flag go off keeps posting for a
    beat or two, and those are dropped here rather than stored: the
    switch is what decides whether this engagement keeps a copy of
    what the ghost says, and the agent's view of it is always slightly
    behind.

    Dropping is reported, not silent. `stored` is the count that was
    kept, so an agent -- or an operator reading the response -- can
    tell "you are not in debug" from "nothing arrived".
    """
    if not a.debug:
        return {"ok": True, "stored": 0, "debug": False}
    now = datetime.now(UTC)
    kept = 0
    for item in body.lines[:DEBUG_BATCH_MAX]:
        text = (item.line or "").strip()
        if not text:
            continue
        # The agent's clock, but not a clock from another century: a
        # badly set host must not sort its lines to the top of the
        # view for ever. Anything ahead of now is pulled back.
        at = item.at or now
        if at.tzinfo is None:
            at = at.replace(tzinfo=UTC)
        session.add(AgentDebugLog(agent_id=a.id, project_id=a.project_id,
                                  at=min(at, now), line=text[:DEBUG_LINE_MAX]))
        kept += 1
    if kept:
        # Prune by id, not by `at`: ids are the order the server
        # received them and are unique, where two lines logged in the
        # same millisecond are not, and a prune that cannot break ties
        # can leave the table over its cap for ever.
        cut = (await session.execute(
            select(AgentDebugLog.id)
            .where(AgentDebugLog.agent_id == a.id)
            .order_by(AgentDebugLog.id.desc())
            .offset(DEBUG_LOG_KEEP).limit(1))).scalar_one_or_none()
        if cut is not None:
            await session.execute(
                delete(AgentDebugLog).where(AgentDebugLog.agent_id == a.id,
                                            AgentDebugLog.id <= cut))
    await session.commit()
    return {"ok": True, "stored": kept, "debug": True}


@router.get("/debug", response_model=dict)
async def read_debug(agent_id: int | None = Query(None),
                     limit: int = Query(500, ge=1, le=5000),
                     contains: str | None = Query(None),
                     pr: Project = Depends(require_project("admin")),
                     _: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """What the fleet has been saying, newest first.

    Scoped to the project like everything else, and then **admin on
    top of that**.

    This read was `readonly` on the reasoning that a debug line names
    the hosts an engagement is scanning, so it is no more sensitive
    than the findings. That is true of one line and wrong about the
    stream. A finding is a conclusion somebody chose to record; this
    is the agent's unedited running commentary, and it carries the
    live shape of the engagement -- which hosts are being probed right
    now, in what order, with which tool, and what came back. It also
    carries whatever a scanner library decided to print, which is not
    a set anybody has reviewed.

    The switch that produces it has always been `admin` (`PATCH
    /{agent_id}`, `body.debug`). Collecting it being an
    administrator's decision while reading it was open to every member
    of the engagement is the asymmetry this closes: the person who
    turns it on and the person who can read it are now the same
    person.
    """
    q = select(AgentDebugLog).where(AgentDebugLog.project_id == pr.id)
    if agent_id is not None:
        q = q.where(AgentDebugLog.agent_id == agent_id)
    if contains:
        esc = contains.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        q = q.where(AgentDebugLog.line.ilike(f"%{esc}%", escape="\\"))
    rows = (await session.execute(
        q.order_by(AgentDebugLog.id.desc()).limit(limit))).scalars().all()
    # One pass over the fleet gives both the names to label lines
    # with and who is currently collecting. The second of those lets
    # the view say "nobody was asked" rather than showing an empty
    # list, which looks exactly like a quiet fleet and is not it.
    fleet = (await session.execute(
        select(Agent).where(Agent.project_id == pr.id))).scalars().all()
    names = {ag.id: ag.name for ag in fleet}
    on = sorted(ag.name for ag in fleet if ag.debug)
    return {
        "lines": [{"id": r.id, "agent_id": r.agent_id,
                   "agent": names.get(r.agent_id, "?"),
                   "at": r.at.isoformat() if r.at else None,
                   "line": r.line}
                  for r in rows],
        "debugging": on,
        "keep": DEBUG_LOG_KEEP,
    }


@router.post("/tasks/{task_id}/start", response_model=dict)
async def start_task(task_id: int, a: Agent = Depends(agent_from_key),
                     session: AsyncSession = Depends(get_session)):
    t = await session.get(AgentTask, task_id)
    if t is None or t.agent_id != a.id:
        raise HTTPException(404, "no such task for this agent")
    t.status = "running"
    t.started_at = datetime.now(UTC)
    await session.commit()
    return {"ok": True}


#: Most asset URLs one `assets/held` question may carry. The agent
#: chunks a bigger crawl rather than sending one enormous body: this
#: is a lookup, and a request that takes a second to parse is a
#: request the crawl is waiting on.
MAX_HELD_QUERY = 2000


class HeldQuery(BaseModel):
    """Asset URLs an agent is about to fetch, asking which are new."""
    urls: list[str] = Field(default_factory=list)


@router.post("/assets/held", response_model=dict)
async def assets_held(body: HeldQuery, a: Agent = Depends(agent_from_key),
                      session: AsyncSession = Depends(get_session)):
    """Which of these asset URLs does the project already hold the bytes of?

    Asked by a crawl between finding the bundles a page loads and
    fetching them, so a re-crawl pulls back only what is new.

    **The saving is traffic at somebody else's host, not disk.** A
    second crawl of a site re-requested every bundle it had already
    stored -- the same hundreds of files, unchanged, from the client's
    servers and from whatever CDN fronts them. Nothing here is a
    probe, but it is still the engagement's egress asking a stranger
    for a file it already has, every run, for ever.

    `body` not null rather than the row existing: a row with a
    `fetch_error` is an asset we know about and do NOT have, and
    treating it as held would mean a file that failed once is never
    tried again. Same for a body that was too large to carry -- the
    limit may be raised, and then it is worth asking for.

    Scoped to the agent's own project and nothing wider. An agent on
    someone else's network must not be able to read whether a
    DIFFERENT engagement has fetched a URL; that answer is a fact
    about the other engagement.
    """
    want = [u.strip() for u in body.urls if (u or "").strip()]
    if len(want) > MAX_HELD_QUERY:
        raise HTTPException(
            422, f"{len(want)} urls in one question; the cap is "
                 f"{MAX_HELD_QUERY}. Ask in chunks.")
    if not want or a.project_id is None:
        return {"held": []}
    rows = (await session.execute(
        select(WebAsset.url).where(
            WebAsset.project_id == a.project_id,
            WebAsset.url.in_(want),
            WebAsset.body.is_not(None)))).scalars().all()
    return {"held": list(rows)}


class CallbackProbe(BaseModel):
    """An agent asking whether the world can reach a port it just bound."""
    port: int = Field(ge=1, le=65535)
    proto: str = Field("tcp", pattern="^(tcp|udp)$")


@router.post("/callback/probe", response_model=dict)
async def callback_probe(body: CallbackProbe,
                         a: Agent = Depends(agent_from_key),
                         session: AsyncSession = Depends(get_session)):
    """Dial the agent on a port it is holding, and say whether it answered.

    An out-of-band test binds a port on the Ghost and points a payload
    at it. Hearing nothing then means one of two things and they are
    not the same: the target is not vulnerable, or a cloud security
    group dropped the inbound connection and the test measured
    nothing. This is what tells them apart, and it runs BEFORE the
    payload goes anywhere.

    **This is an SSRF primitive and is built not to be one.**

    The agent does not choose the host. It names a port and nothing
    else; the address dialled is the outbound address this agent
    reported at registration, read from the database here. An agent
    cannot point this server at a third party, because there is no
    field in which to say one.

    The agent does not choose the bytes either. The nonce is minted
    here, sent on the wire, and returned so the agent can recognise
    its own probe among real callbacks and drop it -- reporting our
    own connection as a finding would be the tool finding itself.

    Short timeout and one attempt: this answers "is the path open",
    and an open path answers immediately. Retrying would only make a
    blocked port take longer to report as blocked.
    """
    host = (a.outbound_ip or "").strip()
    if not host:
        raise HTTPException(
            409, f"{a.name} has not reported an outbound address, so there "
                 f"is nothing to dial. It is registered without one — see "
                 f"--public-ip-url.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Recorded by the agent, but this is the value we are about to
        # connect to, so it is checked here rather than trusted to
        # have been checked on the way in.
        raise HTTPException(
            409, f"{a.name}'s recorded outbound address {host!r} is not an "
                 f"address, so it cannot be dialled.") from None

    nonce = "oddjob-probe-" + secrets.token_hex(8)
    sent, detail = await _dial(host, body.port, body.proto, nonce)
    return {"host": host, "port": body.port, "proto": body.proto,
            "nonce": nonce, "sent": sent, "detail": detail}


async def _dial(host: str, port: int, proto: str, nonce: str) -> tuple[bool, str]:
    """One connection, one payload, no retry. -> (did we get it out, why not).

    `sent` is only half the answer and the agent knows it: a UDP
    datagram leaves successfully whether or not anything receives it,
    and even a TCP connect proves the path is open rather than that
    the listener saw the bytes. What settles it is the agent finding
    the nonce in its own hit list, which is why the nonce goes back.
    """
    loop = asyncio.get_running_loop()
    try:
        if proto == "udp":
            def _udp() -> None:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                    sk.settimeout(5)
                    sk.sendto(nonce.encode(), (host, port))
            await asyncio.wait_for(loop.run_in_executor(None, _udp), 8)
            return True, "datagram sent"
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), 8)
        try:
            writer.write(nonce.encode())
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        del reader
        return True, "connected"
    except TimeoutError:
        return False, ("timed out — nothing on the path answered. On a cloud "
                       "instance an inbound security-group rule is the usual "
                       "cause.")
    except OSError as e:
        return False, f"could not connect: {e}"

#: An output big enough that parsing it moved real memory. Below
#: this, trimming costs more than it returns.
TRIM_OUTPUT_BYTES = 4 * 1024 * 1024


@router.get("/tasks/{task_id}/secret", response_model=dict)
async def task_secret(task_id: int, a: Agent = Depends(agent_from_key),
                      session: AsyncSession = Depends(get_session)):
    """The credential an authenticating proof presents.

    **This is the one route that hands a client's credential to a
    Ghost, and every narrowing on it is deliberate.**

    It exists because the alternative is worse. Proving a leaked key
    still works means presenting it, and the value has to reach the
    thing that runs the check somehow. Writing it into the template
    would put it in a row the PoC editor shows; writing it into
    `agent_tasks.args` would put it in the tasks list. Both are read
    far more widely than this, and neither leaves a record of who
    took it.

    What holds it in:

    `agent_from_key`, so it is the agent's own identity and never a
    user session — the same authentication `start` and `result` use.

    **The task, not the proof.** The agent names a task it was
    ASSIGNED (`t.agent_id != a.id` is a 404), so holding an agent key
    is not enough: the server had to have given that agent that task.
    An agent cannot ask about an arbitrary PoC, or about another
    agent's.

    **Only a proof that declared it needs one.** `needs_secret` is
    set when the template was written and checked, and that template
    was refused unless it sends only to `{{BaseURL}}`. So the value
    goes to a check that can only put it back to the host under test.

    **Only while the task is live.** A finished task's key is not
    re-fetchable, so a stale queue entry is not a standing grant.

    An audit entry every time, naming the agent and the finding,
    because "who could have seen this key" has to stay answerable —
    the same requirement that put one on the bulk secrets list.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.agent_id != a.id:
        raise HTTPException(404, "no such task for this agent")
    if t.kind == secretvalidate.KIND:
        return await _validation_secret(session, t, a)
    if t.kind != "poc" or t.status not in ("queued", "running"):
        raise HTTPException(409, "that task is not a running proof")

    try:
        poc_id = int(json.loads(t.args or "{}").get("poc_id") or 0)
    except (ValueError, TypeError):
        poc_id = 0
    poc = await session.get(Poc, poc_id, execution_options=holding.SEE) if poc_id else None
    if poc is None or not poc.needs_secret or poc.vuln_id is None:
        raise HTTPException(
            404, "that proof does not authenticate with a stored credential")

    sec = (await session.execute(
        select(FindingSecret).where(FindingSecret.vuln_id == poc.vuln_id)
        .limit(1))).scalars().first()
    if sec is None:
        raise HTTPException(404, "no credential is stored for that finding")

    # Decrypt before the audit entry, so a row sealed under a key this
    # instance no longer holds fails with a clear 409 and leaves no
    # "released" record for a value the agent never got. When encryption is
    # off this is `sec.secret` unchanged.
    try:
        value = secretcrypto.reveal(sec)
    except secretcrypto.SecretDecryptError as exc:
        raise HTTPException(409, str(exc)) from exc
    await audit.record(
        session, "agent", "finding.secret.release", commit=True,
        project_code=(await session.get(Project, t.project_id)).code,
        detail=(f"released the credential on finding {poc.vuln_id} to agent "
                f"{a.name!r} for proof {poc.id}"))
    return {"secret": value}


async def _validation_secret(session: AsyncSession, t: AgentTask,
                             a: Agent) -> dict:
    """The credential a `secret_validate` task checks, and its detector.

    The second door of `task_secret`, held to the same narrowings and
    two more of its own:

    * live tasks only (`claimed`/`running`), assigned to THIS agent --
      already checked by the caller for the assignment;
    * the finding must be in the task's own engagement;
    * **the authorisation is re-checked now**, not trusted from queue
      time: a task queued under `validate_secrets` and claimed after the
      switch was turned off is refused; the Ghost then reports
      `undetermined` ("not released"), which is what lands on the
      finding, rather than it sitting at `pending`.

    The detector comes back beside the value because the task's args
    deliberately do not carry it -- a rule id like `np.aws.1` reads as a
    hostname to the scope gate's extractor, and the args should name a
    finding and nothing else.
    """
    if t.status not in ("claimed", "running"):
        raise HTTPException(409, "that task is not a running validation")
    pr = await session.get(Project, t.project_id)
    why = secretvalidate.release_refusal(pr, t)
    if why is not None:
        raise HTTPException(403, f"not released: {why}")
    vid = secretvalidate.task_vuln_id(t)
    v = await session.get(Vuln, vid) if vid else None
    tg = await session.get(Target, v.target_id) if v is not None else None
    if v is None or tg is None or tg.project_id != t.project_id:
        raise HTTPException(404, "that validation names no finding in this "
                                 "engagement")
    sec = (await session.execute(
        select(FindingSecret).where(FindingSecret.vuln_id == v.id)
        .limit(1))).scalars().first()
    if sec is None:
        raise HTTPException(404, "no credential is stored for that finding")
    try:
        value = secretcrypto.reveal(sec)
    except secretcrypto.SecretDecryptError as exc:
        raise HTTPException(409, str(exc)) from exc
    await audit.record(
        session, "agent", "finding.secret.release", commit=True,
        project_code=pr.code if pr else None,
        detail=(f"released the credential on finding {v.id} to agent "
                f"{a.name!r} for validation task {t.id} "
                f"(basis: {secretvalidate.task_basis(t)})"))
    # The STORED detector, never the display name: titus validators
    # match the exact rule id (`np.zendesk.1`), and "Zendesk" would make
    # every validation `skipped`. Rule ids are stored verbatim for this
    # reason (app/secretdetector.py). Where a scanner's name for the kind
    # carries no rule id the Ghost knows (trufflehog's
    # `GoogleGeminiAPIKey`), the rule id whose validator checks the same
    # key shape stands in for it (`secretdetector.validation_rule`, #541).
    return {"secret": value,
            "detector": (secretdetector.validation_rule(sec.detector)
                         or sec.detector or "")}


async def _repo_task(session: AsyncSession, task_id: int, a: Agent
                     ) -> tuple[AgentTask, RepositoryPull, Repository, Project]:
    """The pull a running `repo_pull` task of THIS agent is for.

    The authorisation is asked again here, not trusted from queue time: a
    repository taken out of scope since is not read, and its credential
    does not leave this server.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.agent_id != a.id or t.kind != repo_service.KIND:
        raise HTTPException(404, "no such task for this agent")
    pull = (await session.execute(select(RepositoryPull).where(
        RepositoryPull.task_id == t.id))).scalars().first()
    if pull is None:
        raise HTTPException(404, "that repository was deleted")
    if t.status not in ("claimed", "running") or t.cancel_requested_at is not None \
            or pull.status not in ("queued", "fetching"):
        raise HTTPException(409, "that task is not a running pull")
    repo = await session.get(Repository, pull.repository_id)
    pr = await session.get(Project, repo.project_id)
    if pr.id != t.project_id:
        raise HTTPException(404, "no such task for this agent")
    why = roe.refusal(pr, t.kind) or await repo_service.refusal(session, pr, repo)
    if why:
        raise HTTPException(403, f"not released: {why}")
    return t, pull, repo, pr


@router.get("/tasks/{task_id}/repository", response_model=dict)
async def task_repository(task_id: int, a: Agent = Depends(agent_from_key),
                          session: AsyncSession = Depends(get_session)):
    """What a `repo_pull` fetches, and with what. Audited every time.

    Held to what `task_secret` is: the agent's own identity, a task it was
    assigned, only while it runs. The response travels sealed.
    """
    t, pull, repo, pr = await _repo_task(session, task_id, a)
    lim = await repo_service.limits(session)
    try:
        got = await repo_creds.reveal(session, repo)
    except repo_creds.CredentialError as e:
        raise HTTPException(409, str(e)) from None
    pull.status, repo.status = "fetching", "pulling"
    if got:
        await audit.record(
            session, "agent", "repository.credential.release", project_code=pr.code,
            detail=f"released the {got[0]} for repository {repo.id} to agent "
                   f"{a.name!r} for pull {pull.id} (task {t.id})")
    await session.commit()
    await repo_service.changed(pr.code)
    return {"url": repo.url, "ref": pull.ref or "", "full_history": pull.full_history,
            "exposed": repo.access == "exposed_git", "max_bytes": lim["max_bytes"],
            "cred_kind": got[0] if got else "",
            "username": (repo_urls.token_username(repo.provider, got[1])
                         if got and got[0] == "token" else ""),
            "secret": got[2] if got else "", "host_key": repo.ssh_host_key or ""}


class RepoPartIn(BaseModel):
    offset: int = Field(ge=0)
    data: str = Field(max_length=12 * 1024 * 1024)


@router.post("/tasks/{task_id}/repository/part", response_model=dict)
async def task_repository_part(task_id: int, body: RepoPartIn,
                               a: Agent = Depends(agent_from_key),
                               session: AsyncSession = Depends(get_session)):
    """One piece of the pack, in order. Resending a piece is harmless."""
    _, pull, _, _ = await _repo_task(session, task_id, a)
    lim = await repo_service.limits(session)
    try:
        data = base64.b64decode(body.data, validate=True)
    except ValueError:
        raise HTTPException(422, "data is not base64") from None
    if body.offset + len(data) > lim["max_bytes"]:
        raise HTTPException(413, f"the repository is over the "
                                 f"{lim['max_bytes'] >> 20} MB limit")
    path = repo_paths.incoming() / f"{pull.id}.pack"

    def put() -> int:
        have = path.stat().st_size if path.exists() else 0
        if body.offset > have:
            return have
        with open(path, "r+b" if path.exists() else "xb") as fh:
            fh.seek(body.offset)
            fh.write(data)
            fh.truncate()
        return body.offset + len(data)
    return {"have": await asyncio.to_thread(put)}


async def _late_cancelled_result(session: AsyncSession, a: Agent,
                                 t: AgentTask, body: ResultIn) -> dict:
    """A result for a task the server already closed out as cancelled.

    Never imported, never retried, never allowed to reopen the task.
    What differs is whether anything of it is kept:

    * the ghost's own `cancelled`, arriving late (it heard, stopped,
      and its POST was slower than the grace): the partial output is
      attached if the task has none, because it is the account of
      what the stopped scan did see. Still not imported.
    * anything else -- a ghost too old to know what a cancel is,
      reporting the scan it ran to the end regardless -- is DISCARDED,
      as the task's own error said it would be. Logged and audited, so
      "the ghost sent something and we threw it away" is on record.
    """
    pr = await session.get(Project, t.project_id)
    code = pr.code if pr is not None else None
    if body.status == "cancelled":
        kept = False
        if not (t.output or "").strip() and (body.output or "").strip():
            t.output, t.stderr = body.output, body.stderr
            kept = True
        t.cancel_acked_at = t.cancel_acked_at or datetime.now(UTC)
        await audit.record(
            session, "ghost", "ghost.result", username=f"ghost:{a.name}",
            project_code=code,
            detail=f"task {t.id} cancelled (reported after the server had "
                   f"closed it out" + ("; partial output kept, not imported"
                                       if kept else "") + ")")
        await session.commit()
        await broker.publish("agents", action="result", project=code)
        return {"ok": True, "imported": None, "discarded": False}
    log.warning("task %s: discarding a late %s result from %s -- the task "
                "was cancelled and closed out before it arrived",
                t.id, body.status, a.name)
    await audit.record(
        session, "ghost", "ghost.result", username=f"ghost:{a.name}",
        project_code=code,
        detail=f"task {t.id} {body.status} result DISCARDED: the task was "
               f"cancelled and closed out before it arrived")
    await session.commit()
    return {"ok": True, "imported": None, "discarded": True}


async def _log_cancelled_poc(session: AsyncSession, t: AgentTask,
                             a: Agent) -> None:
    """A PoC run an operator stopped -> one `info` log book entry.

    Never fatal, like every automatic entry (`logbook.record_auto`
    swallows its own failures); a task whose proof is gone writes none.
    Caller commits.
    """
    try:
        pid = json.loads(t.args or "{}").get("poc_id")
    except ValueError:
        return
    poc = await session.get(Poc, int(pid)) if pid else None
    if poc is None:
        return
    from .. import logbook
    await logbook.record_auto(
        session, target_id=poc.target_id, project_id=t.project_id,
        key=f"poc-task:{t.id}", source="ghost", actor=f"ghost:{a.name}",
        action=f"PoC run cancelled by operator: {poc.title}"[:logbook.ACTION_MAX],
        outcome="info", technique="poc",
        detail="Stopped before it reported a verdict; it proves nothing "
               "either way.",
        poc_id=poc.id, task_id=t.id, vuln_id=poc.vuln_id,
        )


async def import_scan_result(session: AsyncSession, pr: Project, t: AgentTask,
                             *, actor: str) -> dict | None:
    """Parse a finished scan's output and ingest it, as its own step.

    Factored out of `submit_result` so the same import runs from two
    places with identical behaviour: inline in the result handler on the
    ordinary low-load path, and from the `importwork` worker when the
    handler shed the work under load. The caller owns concurrency (the
    import lock); this function only does the parse-and-write, commits
    its own result, and never raises on a rejected import — a scan that
    ran and could not be filed is still evidence and is kept on the task.
    """
    with missionctx.filing(t.mission_id):
        return await _import_output(session, pr, t, actor=actor)


async def _import_output(session: AsyncSession, pr: Project, t: AgentTask,
                         *, actor: str) -> dict | None:
    from .. import importers
    from .scans import _run
    try:
        # Parsed ONCE, here, and the document handed to both consumers
        # below (#470). They each used to parse it themselves -- the
        # whole crawl decoded twice per result, CPU-bound on the one
        # event loop every other request is waiting on. A document that
        # does not parse is left to `_run`, which raises the 422 it
        # always did, so nothing about a bad result changes.
        #
        # Off the event loop, for the reason `scans._run` gives: one large
        # result parsed inline held up every heartbeat in the fleet.
        try:
            parsed = await asyncio.to_thread(
                importers.parse, t.output, t.import_as,
                target_host=_task_subject(t))
        except importers.ImportError_:
            parsed = None
        # Strict mode with no decisions surveys every unknown host and
        # writes nothing — which is right for a file from the wrong
        # project, but wrong for an estate scoped by CIDR whose scan
        # reports bare addresses the project has never "seen". The scope
        # list answers for the operator here: in-scope hosts are added,
        # out-of-scope ones still come back as a survey. See
        # `_auto_decisions` for the argument.
        res = await _run(session, pr, t.output, t.import_as,
                         actor, mode="strict",
                         decisions=await _auto_decisions(
                             session, pr, t.output, t.import_as,
                             target_host=_task_subject(t), parsed=parsed),
                         target_host=_task_subject(t), parsed=parsed)
        # Dropped before the bookkeeping below, so the parsed document
        # is not held alive across the commit.
        parsed = None
        imported = json.loads(res.model_dump_json())
        # Said in the log as well as carried in the result. This
        # is the unattended path -- a nuclei template release
        # changes the JSON shape, the tool still exits 0, the
        # import still succeeds, and the standing order goes on
        # reporting a clean estate to nobody in particular. The
        # result object is only read by somebody who opens that
        # task.
        if res.parsed_nothing:
            log.warning("task %s: %s", t.id, res.parsed_nothing)
        t.import_result = json.dumps(imported)
        if t.import_as == "screenshot":
            # The pictures are in `web_screenshots` now, so the
            # base64 copy sitting on this row is a SECOND copy of
            # every one of them -- the larger one, because base64
            # is 4/3 of the bytes, and the one nothing reads.
            # Across an estate photographed a page at a time it
            # would be the biggest thing in the database.
            #
            # Only the payload goes. The URLs, statuses, titles,
            # digests and the list of pages that could not be
            # photographed all stay, so the task still says
            # exactly what it did.
            from ..importers import screenshot as _shot
            t.output = _shot.without_images(t.output)
        await session.commit()
        return imported
    except HTTPException as e:
        # The result is kept either way. A scan that ran and could
        # not be imported is still evidence; losing it because the
        # importer disagreed would be the worse outcome.
        t.import_result = json.dumps({"error": str(e.detail)[:500]})
        await session.commit()
        return None


@router.post("/tasks/{task_id}/result", response_model=dict)
async def submit_result(task_id: int, body: ResultIn,
                        a: Agent = Depends(agent_from_key),
                        session: AsyncSession = Depends(get_session)):
    """Results come home, and scan output is imported on arrival.

    Over HTTP rather than the websocket: an nmap XML can be tens of
    megabytes, and a POST can be retried whole. A half-delivered
    result on a dropped frame is not a failure mode worth having.

    The import runs through the ordinary path, so a remote scan lands
    exactly as a local one: same upserts, same scope policy, same
    timeline. Strict mode deliberately — an agent on someone else's
    network should not be able to invent targets in an engagement.
    """
    t = await session.get(AgentTask, task_id)
    if t is None or t.agent_id != a.id:
        raise HTTPException(404, "no such task for this agent")

    # Whatever this result creates, here or in the import, is the mission's.
    # Set for this request only; each request has its own context.
    MISSION_ORIGIN.set(t.mission_id)
    staged_signin = False
    if t.kind == "browser_replay":
        # Serialize terminal/cancel changes with the sealed verdict. An old
        # holder must never reopen a validation or erase a later proposal.
        await session.refresh(t, with_for_update=True)
        if t.agent_id != a.id:
            raise HTTPException(404, "no such task for this agent")
        staged_signin = _staged_signin(t)
        if staged_signin and t.status not in _IN_FLIGHT and t.status != "cancelled":
            return {"ok": True, "imported": None, "discarded": True}
    can_requeue = not staged_signin and t.kind not in NO_REQUEUE_KINDS
    if t.kind == browserkinds.REPLAY:
        body = body.model_copy(update={
            "output": browserkinds.task_output(body.output, _task_args(t)), "stderr": None,
            "summary": browserkinds.task_note(body.status, body.summary),
            "error": browserkinds.task_note(body.status, body.error),
        })
    now = datetime.now(UTC)
    if t.kind == "nmap":
        # Two reports, or a report and the sweep, must not both split it.
        # The ghost's row first, the order a heartbeat takes them in.
        await session.refresh(a, with_for_update={"key_share": True})
        await session.refresh(t, with_for_update=True)
        if t.agent_id != a.id:
            raise HTTPException(404, "no such task for this agent")
    if (t.status == "failed" and (t.error or "").startswith(SPLIT_MARK)
            and body.status != "done"):
        # Already queued again. A first report with finished hosts in it is
        # still kept and imported; anything after that changes nothing.
        a.last_seen = now
        xml, _ = nmaptimeout.salvage(body.output or "")
        kept = bool(xml) and not (t.output or "").strip()
        if kept:
            t.output = xml
            t.import_state = "pending"
        await session.commit()
        if kept:
            from .. import importwork
            importwork.worker.wake()
        return {"ok": True, "imported": None, "discarded": not kept}
    timing_out = _timing_out(t)
    if timing_out and body.status != "done":
        t.cancel_requested_at = t.cancel_acked_at = None
    if t.status == "cancelled" and t.cancel_requested_at is not None:
        # Already closed out by the server: the ghost did not say it had
        # stopped within CANCEL_ACK_GRACE. Answered 200 rather than 404
        # so the ghost's spool counts it delivered and stops resending;
        # a 404 here would read as "the server lost this task" and be
        # kept as an undeliverable result on the host.
        a.last_seen = now
        return await _late_cancelled_result(session, a, t, body)

    t.output, t.stderr = body.output, body.stderr
    if note := loginguess.left_out(t.kind, _task_args(t)):
        body = body.model_copy(update={
            "summary": f"{body.summary or ''}\n{note}".strip()})
    t.summary, t.exit_code, t.error = body.summary, body.exit_code, body.error
    a.last_seen = now

    # An operator asked for this to stop. Two different arrivals:
    #
    # * `done` -- it FINISHED, in the moment between the cancel and the
    #   ghost hearing it. That is a real, complete result and is taken
    #   as one: imported as usual, and the cancel request is cleared so
    #   nothing shows "cancelling" against a finished scan.
    # * anything else -- the ghost's own `cancelled`, or a failure that
    #   the kill caused or that merely got there first. Not retried and
    #   not counted against the task or the ghost: the operator wanted it
    #   stopped, and requeueing would start it again on another ghost.
    cancel_wanted = t.cancel_requested_at is not None
    stopped = (body.status == "cancelled" and not timing_out) or (
        cancel_wanted and body.status != "done")
    finished_anyway = cancel_wanted and body.status == "done"

    requeued = False
    partial = False
    no_runner = (body.status != "done"
                 and NO_RUNNER_MARK in (body.error or "")
                 and can_requeue and not timing_out)
    interrupted = (_interrupted(body.status, body.error)
                   and can_requeue and not timing_out)
    oom = (body.status != "done" and bool(body.oom)
           and can_requeue and not timing_out)
    if stopped:
        t.status = "cancelled"
        t.finished_at = now
        t.cancel_acked_at = t.cancel_acked_at or now
        if body.status == "cancelled":
            t.error = (body.error or "cancelled by operator")[:4000]
        else:
            t.error = (f"cancel requested; the ghost then reported it "
                       f"{body.status}: "
                       f"{body.error or body.summary or 'no reason given'}"
                       )[:4000]
        # Partial output stays on the task (assigned above) for an
        # operator to read or import by hand, and every importer below
        # runs on `done` only -- so nothing from it is filed on its own.
        # That includes the log book's PoC entry: a stopped proof proved
        # nothing, so it is recorded as `info`, never success/failure --
        # the next person should see it was started and why it has no
        # verdict. Same key as a finished run, so it is still one entry.
        if t.kind == "poc":
            await _log_cancelled_poc(session, t, a)
    elif body.status == "done":
        t.status = finished_as(t.kind, body.error)
        t.finished_at = now
        if finished_anyway:
            t.cancel_requested_at = t.cancel_acked_at = None
    elif no_runner:
        # The build cannot run this kind: a fact about the GHOST, not
        # the task, and nothing was sent anywhere. So it is learned
        # against the agent -- dispatch skips the kind for it from now
        # on, see `_has_runner` -- and the task goes back to the pool
        # without spending an attempt. Counting it is what killed
        # sweeps: three old ghosts each failed it once, and a task no
        # ghost had ever run was marked failed for a person to restart.
        #
        # Cannot livelock: the same ghost is refused the kind on its
        # next beat. A build that never sent `runner_kinds` costs one
        # bounce per kind per registration.
        lacks = set(_jlist(a.no_runner_kinds))
        lacks.add(t.kind)
        a.no_runner_kinds = json.dumps(sorted(lacks))
        t.status = "queued"
        t.agent_id = None
        t.claimed_at = t.started_at = t.finished_at = None
        t.error = (f"{a.name} has no runner for {t.kind} (an older build); "
                   f"back in the pool for a ghost that has one")[:4000]
        requeued = True
    elif interrupted:
        # The agent died with this task in flight and is reporting it
        # from its next start. Not an attempt: an OOM kill takes every
        # task in the process, and charging each one is how a shared
        # host failed 213 tasks in 35 minutes, almost none of which
        # were the cause. Counted on its own and bounded more loosely,
        # so a task that is itself what kills agents still stops.
        t.interruptions = (t.interruptions or 0) + 1
        a.interrupted_tasks = (a.interrupted_tasks or 0) + 1
        a.last_interrupted_at = now
        if t.interruptions <= MAX_INTERRUPTIONS:
            t.status = "queued"
            t.agent_id = None
            t.claimed_at = t.started_at = t.finished_at = None
            t.error = (f"interrupted on {a.name} (the agent stopped; "
                       f"{t.interruptions} of {MAX_INTERRUPTIONS} allowed), "
                       f"requeued without spending an attempt: "
                       f"{body.error or ''}")[:4000]
            requeued = True
        else:
            t.status = "failed"
            t.finished_at = now
            t.error = (f"{body.error or INTERRUPTED_MARK} [the agent running "
                       f"it stopped {t.interruptions} times with this task in "
                       f"flight -- it may be what is killing them; restart "
                       f"it by hand to try again]")[:4000]
    elif timing_out or (not (no_runner or interrupted or oom)
                        and _timed_out(t, body.error or "", body.resource)):
        t.output, done_hosts = nmaptimeout.salvage(body.output or "")
        partial = bool(t.output)
        if partial and t.import_as:
            # Owed in the same commit as the output: a restart before the
            # import then loses nothing, and a resend finds it already owed.
            t.import_state = "pending"
        await _requeue_rest(session, t, done_hosts, now, body.error or "time limit")
    elif oom:
        # The kernel killed the scanner for memory. Not an attempt --
        # see _oom_result.
        requeued = _oom_result(t, a, body, now)
    else:
        t.attempts = (t.attempts or 0) + 1
        if (t.attempts <= MAX_RETRIES and _retryable(body.error or "")
                and can_requeue):
            # Back in the queue, and back in the POOL: the agent that
            # just failed is the least likely to succeed, and leaving
            # it addressed there is how a broken host retries its own
            # failure twice more. An operator who addressed it on
            # purpose keeps that; a pooled task stays pooled.
            t.status = "queued"
            t.agent_id = None
            t.claimed_at = t.started_at = t.finished_at = None
            t.error = (f"attempt {t.attempts} on {a.name} failed, requeued: "
                       f"{(body.error or body.summary or 'no reason given')}")[:4000]
            requeued = True
        else:
            t.status = "failed"
            t.finished_at = now
            why = ("not retryable" if not _retryable(body.error or "")
                   else f"{t.attempts} attempts")
            t.error = (f"{(body.error or body.summary or 'failed')} "
                       f"[{why}; restart it by hand to try again]")[:4000]
    if staged_signin and t.status in ("done", "failed", "cancelled"):
        await _discard_signin(session, t)
    # The agent authenticates by key, not as a person, so the actor is
    # the agent's own name -- which is the honest answer to "who sent
    # this" and the one worth having when a result looks wrong.
    await audit.record(session, "ghost", "ghost.result",
                       username=f"ghost:{a.name}",
                       project_code=(await session.get(Project, t.project_id)).code
                       if t.project_id else None,
                       detail=f"task {t.id} {t.status}"
                              + (" (stopped on request; partial output "
                                 "kept, not imported)" if stopped else "")
                              + (" (finished before the cancel reached it)"
                                 if finished_anyway else "")
                              + ((f" (requeued after interruption "
                                  f"{t.interruptions})" if interrupted
                                  else f" (requeued after OOM kill {t.oom_kills})"
                                  if oom else
                                  f" (requeued, attempt {t.attempts})")
                                 if requeued else "")
                              + (f" exit={t.exit_code}" if t.exit_code is not None else "")
                              + (f" import={t.import_as}" if t.import_as else ""))
    if t.kind == repo_service.KIND:
        # Finished either way; the unpacking is the worker's (app/repos/work.py).
        repo_worker.wake()
    if t.kind == secretvalidate.KIND and t.status in ("failed", "cancelled"):
        # Ended with no verdict: the finding must not read `pending` for
        # ever. A requeued attempt stays pending -- it may yet answer.
        try:
            async with session.begin_nested():
                await secretvalidate.apply_failure(session, t)
        except Exception:                        # noqa: BLE001
            log.exception("secret validation failure for task %s", t.id)
    # The run's cost, when the agent measured it. One row per task: an
    # attempt that requeued replaces the last sample so the table holds
    # the most recent measurement of this work rather than a history. A
    # missing `duration_seconds` is filled from the task's own clock,
    # because that is what a CPU figure needs to be read as a rate.
    if body.resource:
        r = body.resource
        existing = (await session.execute(
            select(TaskResourceSample)
            .where(TaskResourceSample.task_id == t.id))).scalars().first()
        if existing is not None:
            await session.delete(existing)
        # _aware on both: subtracting a naive datetime from an aware
        # one raises.
        sa = _aware(t.started_at)
        fa = _aware(t.finished_at)
        dur = (fa - sa) if (sa and fa) else None
        duration = (float(r["duration_seconds"])
                    if isinstance(r.get("duration_seconds"), (int, float))
                    else (dur.total_seconds() if dur else None))
        session.add(TaskResourceSample(
            task_id=t.id, agent_id=a.id,
            cpu_seconds=(float(r["cpu_seconds"])
                         if isinstance(r.get("cpu_seconds"), (int, float))
                         else None),
            mem_peak_bytes=(int(r["mem_peak_bytes"])
                            if isinstance(r.get("mem_peak_bytes"), int)
                            else None),
            net_bytes=(int(r["net_bytes"])
                       if isinstance(r.get("net_bytes"), int) else None),
            duration_seconds=duration,
        ))
    await session.commit()

    imported = None
    # Name discovery does not go through the file importers: there is no
    # file, only a list of names an agent resolved. Handled here so the
    # result of asking an agent to enumerate a domain actually appears
    # in the inventory, which is the entire reason the task was queued.
    if t.status == "done" and t.kind in NAME_KINDS and (t.output or "").strip():
        pr = await session.get(Project, t.project_id)
        try:
            imported = await _import_names(session, pr, t, actor=f"ghost:{a.name}")
            t.import_result = json.dumps(imported)
            await session.commit()
        except Exception as e:                   # noqa: BLE001
            # The names are kept on the task either way. A lookup that
            # ran and could not be filed is still evidence.
            t.import_result = json.dumps({"error": f"{type(e).__name__}: {e}"[:500]})
            await session.commit()

    # A replayed request becomes a web row, here, for the same reason
    # the names above become targets: the result is evidence about the
    # client's estate and the only thing that was ever going to file it
    # is this handler. `t.import_as` is None for this kind — there is
    # no scan file to parse — so nothing further down would touch it.
    #
    # Run on `done` only. A ghost that could not reach the host reports
    # `done` with the failure inside its payload, deliberately: "this
    # host now refuses the connection" is a result worth keeping, and
    # `apply_replay` writes the row for it. A `failed` here means the
    # ghost could not carry out the instruction at all — bad arguments,
    # a runner that is not there — and there is no exchange to record.
    # A proof reporting back. Like the replay below it, the result is
    # evidence about the client's estate and this handler is the only
    # thing that was ever going to file it -- `import_as` is None for
    # this kind because there is no scan file to parse.
    #
    # `done` only, and that is not a formality here: the runner
    # reports `done` with exit 2 when it could not reach the host,
    # because "we could not test" is a result and must not be
    # mistaken for "it did not reproduce". A `failed` means the ghost
    # could not carry out the instruction at all.
    if (t.status == "done" and t.kind in ("nslookup", "dnsx")
            and (t.output or "").strip()):
        # Every record type the lookup answered, kept on the target.
        # dnsx emits the same per-query JSON nslookup does, so one path
        # stores both. app/dnsrecords reads `records` (and the legacy
        # per-type fields) off each entry.
        # Never fatal to the import: the addresses still flow through
        # the lookup review either way. app/dnsrecords.py.
        from .. import dnsrecords
        try:
            # A savepoint, so a failure here undoes only the records and
            # never the task result around it.
            async with session.begin_nested():
                stored = await dnsrecords.store(session, t.project_id, t.output)
            if stored:
                await session.commit()
        except Exception:                        # noqa: BLE001
            log.exception("storing DNS records for task %s", t.id)

    if (t.status == "done" and t.kind == "poc"
            and (t.output or "").strip()):
        try:
            args = json.loads(t.args or "{}")
            if pid := args.get("poc_id"):
                # A retest task carries `retest: True` and goes through
                # the retest handler, which preserves the original and
                # creates a new row. An ordinary PoC run updates the
                # original in place.
                if args.get("retest"):
                    from ..retestwork import apply_result as apply_retest
                    poc = await apply_retest(session, int(pid), t.output,
                                            task_id=t.id, project_id=t.project_id,
                                            actor=f"ghost:{a.name}")
                else:
                    from ..pocwork import apply_result as apply_poc
                    poc = await apply_poc(session, int(pid), t.output,
                                          task_id=t.id, project_id=t.project_id,
                                          actor=f"ghost:{a.name}")
                if poc is not None:
                    await session.commit()
                    code = await _project_code(session, t.project_id)
                    await broker.publish("pocs", action="result", project=code)
                    # The run also wrote a log book entry (pocwork/retestwork).
                    await broker.publish("logbook", action="create", project=code)
        except Exception as e:                   # noqa: BLE001
            # Never fatal to the result import. The task ran, the
            # output is stored, and a proof whose row could not be
            # updated is recoverable; losing the whole result is not.
            t.import_result = json.dumps(
                {"error": f"poc: {type(e).__name__}: {e}"[:500]})
            await session.commit()

    if t.status == "done" and t.kind == secretvalidate.KIND:
        # The verdict onto the finding, and the finding re-scored. Never
        # fatal to the submission, like the proof branch above: the
        # output is stored on the task either way.
        rep = None
        try:
            async with session.begin_nested():
                rep = await secretvalidate.apply_result(
                    session, t, actor=f"ghost:{a.name}")
            t.import_result = json.dumps(
                {"secret_validation": rep} if rep is not None else
                {"error": "the finding this validation named is gone"})
        except Exception as e:                   # noqa: BLE001
            log.exception("secret validation result for task %s", t.id)
            t.import_result = json.dumps(
                {"error": f"secret_validate: {type(e).__name__}: {e}"[:500]})
        await session.commit()
        if rep is not None:
            await broker.publish(
                "vulns", action="update",
                project=await _project_code(session, t.project_id))

    if t.status == "done" and t.kind in ("replay", "browse") and (t.output or "").strip():
        from .web import apply_browse, apply_replay
        file = apply_browse if t.kind == "browse" else apply_replay
        what = t.kind
        try:
            rep = await file(session, t, actor=f"ghost:{a.name}")
            t.import_result = json.dumps(rep)
            await session.commit()
            imported = {**(imported or {}), what: rep}
        except Exception:                        # noqa: BLE001
            # Never fail the submission over it: the raw exchange is on
            # the task either way, which is the evidence. And the
            # detail goes to the log rather than down the wire, for the
            # reason the lookup branch below gives — this response is
            # read by a process on somebody else's network.
            #
            # The rollback expires `t`, so re-reading ANY attribute of
            # it after that point — including the id in this log line —
            # lazy-loads outside the greenlet and 500s the whole
            # submission, which is how one replay against a deleted
            # target looped its result back every thirty seconds for a
            # day. The id is captured before the rollback because an
            # integer does not detach.
            tid = t.id
            await session.rollback()
            log.warning("filing the %s result for task %s failed",
                        what, tid, exc_info=True)
            fresh = await session.get(AgentTask, tid)
            if fresh is not None:
                fresh.import_result = json.dumps(
                    {"error": "could not be filed; see the server log"})
                await session.commit()
            imported = {**(imported or {}),
                        what: {"error": "could not be filed"}}

    # A finished DNS lookup resolves itself, here, rather than waiting
    # for somebody to open the Targets page. Most of what one returns
    # stopped being a decision when addresses became many-to-many — a
    # host with four addresses has four addresses — and what is left
    # genuinely ambiguous is still queued for a person. The rule, and
    # the argument for where the line falls, is in app/lookups.py.
    if t.status == "done" and t.kind in LOOKUP_KINDS and (t.output or "").strip():
        pr = await session.get(Project, t.project_id)
        try:
            rep = await apply_coalesced(session, pr, actor=f"ghost:{a.name}")
            resolved = rep.model_dump() if rep else {"deferred": True}
        except Exception:                        # noqa: BLE001
            # Never fail the result submission over this. The agent has
            # delivered its work and that must land; a lookup that could
            # not be applied is still on the task, and the Targets page
            # will offer it the next time anybody looks.
            # The detail goes to the log, not down the wire. This
            # response is read by a Ghost sitting inside a client's
            # network, and the exception text here can carry a SQL
            # fragment, a column name or a filesystem path — the shape
            # of this server, handed to the least trusted place it
            # talks to. CodeQL called it py/stack-trace-exposure and
            # was right.
            #
            # The agent gets a stable marker instead: enough to know
            # the lookup did not apply and to say so, and useless to
            # anyone who has got hold of a ghost's key.
            # `task_id`, not `t.id`: after a failed flush the object
            # cannot be read at all.
            await session.rollback()
            log.warning("applying lookup results for task %s failed",
                        task_id, exc_info=True)
            # Reload what the rollback expired: reading it below raised,
            # answered 500, and the ghost re-sent the result forever.
            await session.refresh(t)
            await session.refresh(a)
            resolved = {"error": "could not be applied; see the server log"}
        imported = {**(imported or {}), "lookup": resolved}

    if partial and t.import_state == "pending":
        from .. import importwork
        importwork.worker.wake()
        imported = {**(imported or {}), "deferred": True}
    if has_findings(t) and t.import_as and (t.output or "").strip():
        pr = await session.get(Project, t.project_id)
        from .. import importwork
        # Parsing a scan file is the expensive, memory-heavy part of this
        # handler: the body arrives as one string and `_run` +
        # `_auto_decisions` expand it into a document several times its
        # size (and `_auto_decisions` parses it a second time to scope
        # it). One at a time that is fine. But a whole fleet reporting
        # large crawls at once put N of those documents in resident
        # memory together, and the single-worker uvicorn process climbed
        # from ~100 MB to the OOM killer in minutes — see
        # app/importwork.py. So: import inline only when no other import
        # is already running (`begin_if_free` takes the global import
        # lock without waiting on it). Under concurrency, shed the work —
        # mark the task and let the one import worker drain it — rather
        # than hold a second document beside the first. The lock is free
        # on the ordinary low-load path, so a result posted on its own
        # (every test does this) still imports synchronously here.
        if await importwork.begin_if_free():
            try:
                imported = await import_scan_result(
                    session, pr, t, actor=f"ghost:{a.name}")
            finally:
                importwork.end()
        else:
            t.import_state = "pending"
            await session.commit()
            importwork.worker.wake()
            imported = {"deferred": True}

    # A confirmation the version matcher queued (#543): what did not
    # match, or could not run, is recorded on its findings. After the
    # import, so a template that DID match has already taken its finding
    # over. Never fatal to the result -- the work has landed.
    if t.kind == "nuclei_confirm" and t.status in ("done", "failed", "cancelled"):
        from .. import versionmatch
        tid = t.id
        try:
            await versionmatch.on_confirm_result(session, t)
        except Exception:                        # noqa: BLE001
            await session.rollback()
            log.warning("recording the confirmation result of task %s failed",
                        tid, exc_info=True)

    # What a task the model queued came to, onto the hosts it was for.
    await writeback.finished(session, task_id)
    await session.refresh(t)

    code = await _project_code(session, t.project_id)
    await broker.publish("agents", action="result", project=code)
    for ch in ("targets", "services", "vulns", "web"):
        await broker.publish(ch, action="agent", project=code)

    # A big result is the other place this process churns hundreds of
    # megabytes at once: the body arrives as one string, is parsed
    # into a document several times its size, and the whole lot is
    # dropped a moment later. glibc keeps every byte of it -- see
    # app/heap.py, which measures that in this image -- so the next
    # import meets a ceiling made of memory nobody is using.
    #
    # Only for the large ones. Trimming after a 4 KB nslookup result
    # would be a free-list walk on the hot path to reclaim nothing,
    # which is the trade this is trying to avoid, not make.
    if len(body.output or "") >= TRIM_OUTPUT_BYTES:
        heap.trim()
    return {"ok": True, "imported": imported}


# ------------------------------------------------------ proxy tunnel
async def _tunnel_agent(ws: WebSocket, session: AsyncSession,
                        path: str) -> Agent | None:
    """Authenticate a tunnel upgrade. -> the agent, or None to refuse.

    The SAME Ed25519 scheme as every other request from a Ghost,
    signed over this path with an empty body, so there is no second
    way in to get wrong. A WebSocket handshake is an HTTP request and
    carries headers like any other.

    Returns None rather than raising: the socket is not accepted yet,
    so there is nothing to send a status on beyond the handshake, and
    the caller closes it with a code.
    """
    sig = ws.headers.get(agentcrypto.SIG_HEADER, "").strip()
    claimed = ws.headers.get(agentcrypto.AGENT_HEADER, "").strip()
    ts = ws.headers.get(agentcrypto.TS_HEADER, "").strip()
    nonce = ws.headers.get(agentcrypto.NONCE_HEADER, "").strip()
    if not (sig and claimed and ts and nonce):
        return None
    if not agentcrypto.fresh(ts):
        return None
    if not agentcrypto.nonces.check_and_add(nonce):
        return None
    try:
        a = await session.get(Agent, int(claimed))
    except ValueError:
        return None
    if a is None or not a.public_key:
        return None
    # Empty body: a handshake has none, and the agent signs the same
    # shape. The PATH is signed too, and it is the path actually
    # being dialled -- a signature over the proxy tunnel accepted on
    # the shell tunnel would be a signature that proves nothing about
    # which socket the agent meant to open. The constants are spelled
    # out on both sides because of that.
    if not agentcrypto.verify(a.public_key, sig, "GET", path, b"",
                              ts, nonce):
        return None
    return a


#: Must match `socksrelay.TunnelPath` in the agent. The signature
#: covers the path, so a disagreement is a 401 on every tunnel.
TUNNEL_PATH = "/api/ghosts/proxy/tunnel"


#: Must match `socksrelay.ShellPath` in the agent, for the same
#: reason `TUNNEL_PATH` must match `socksrelay.TunnelPath`: the
#: signature covers the path, so a disagreement is a 401 on every
#: shell tunnel.
SHELL_PATH = "/api/ghosts/shell/tunnel"


@router.websocket("/shell/tunnel")
async def shell_tunnel(ws: WebSocket,
                       session: AsyncSession = Depends(get_session)):
    """A Ghost offering the shells it catches.

    Its own socket rather than a second kind of stream on the proxy
    tunnel, deliberately. The two have different lifetimes and
    different failure modes: a SOCKS tunnel dropping should not take
    a live shell with it, and a shell dropping should not interrupt
    somebody's browsing. They share the CODEC and nothing else.

    The same authentication as every other agent route -- enrolled,
    signed, not disabled. There is no separate switch for this the
    way `proxy_enabled` gates proxying: a Ghost only ever holds a
    listener because an operator asked it to, so the decision is
    already made upstream of here.
    """
    agent = await _tunnel_agent(ws, session, SHELL_PATH)
    if agent is None:
        await ws.accept()
        await ws.close(code=1008, reason="tunnel authentication failed")
        return
    if agent.status == "disabled":
        await ws.accept()
        await ws.close(code=1008, reason="this agent is disabled")
        return

    # The auth above opened a read-only transaction; this socket then blocks
    # for the tunnel's whole lifetime. Left open, that transaction sits
    # idle-in-transaction and pins the oldest xmin, stalling autovacuum
    # database-wide. Commit to release it (nothing to write;
    # expire_on_commit=False keeps `agent` usable). on_frame and mark_lost
    # open their own short transactions as frames arrive.
    await session.commit()

    await ws.accept()
    shell_connection = shellhub.hub.register(agent.id, ws.send_bytes, agent.version)
    # The same socket carries live browsers for recordings, which are not
    # shells and must not be filed as them -- see `app/livebrowser.py` for
    # why the relay is apart and what it refuses to be.
    browser_tunnel = livebrowser.live.tunnel_up(agent.id, ws.send_bytes)
    log.info("shell tunnel up for agent %d (%s)", agent.id, agent.name)
    try:
        while True:
            raw = await ws.receive_bytes()
            try:
                frame = proxytunnel.decode(raw)
            except proxytunnel.FrameError as e:
                log.warning("agent %d sent an unreadable shell frame: %s",
                            agent.id, e)
                break
            # A recording's frames are consumed by their own relay. The
            # check is by frame KIND, so a browser's DATA cannot be
            # mistaken for a shell's even if the stream ids collided.
            if livebrowser.consume(browser_tunnel, frame):
                if frame.kind == proxytunnel.BROWSER:
                    rec = livebrowser.live.by_stream(browser_tunnel, frame.stream)
                    if rec is None:
                        await ws.send_bytes(proxytunnel.encode(proxytunnel.CLOSE, frame.stream))
                    elif rec.job_id == proxytunnel.decode_browser(frame) and rec.outgoing == 0:
                        start = json.dumps({"a": "start", "url": rec.origin}) + "\n"
                        await livebrowser.live.write(rec.job_id, start.encode())
                continue
            # Stream numbers on a superseded socket do not address its replacement.
            if shellhub.hub.tunnel(agent.id) is shell_connection:
                await shellwork.on_frame(session, agent, frame)
    except WebSocketDisconnect:
        pass
    except Exception as e:                                   # noqa: BLE001
        log.warning("shell tunnel for agent %d ended: %s", agent.id, e)
    finally:
        # Lost, not closed. The shell on the far end may be perfectly
        # alive and what went is our route to it -- recording that as
        # "closed" would be a claim about the host made on the
        # strength of our own network.
        lost_browsers = livebrowser.live.tunnel_down(browser_tunnel)
        if lost_browsers:
            log.info("shell tunnel down for agent %d: %d recording(s) lost "
                     "their relay", agent.id, len(lost_browsers))
        lost = (shellhub.hub.drop(agent.id)
                if shellhub.hub.tunnel(agent.id) is shell_connection else [])
        if lost:
            await shellwork.mark_lost(session, lost)
        log.info("shell tunnel down for agent %d (%d session(s) lost)",
                 agent.id, len(lost))


@router.websocket("/proxy/tunnel")
async def proxy_tunnel(ws: WebSocket,
                       session: AsyncSession = Depends(get_session)):
    """A Ghost offering to carry proxied streams.

    Refused unless the agent is enrolled, signs correctly, is not
    disabled, and has `proxy_enabled` set. The last one is the switch
    an operator throws: a Ghost that has not been told to proxy is
    refused even with a perfect signature, so turning this on is a
    decision made in Oddjob rather than something an agent can
    arrange for itself.
    """
    agent = await _tunnel_agent(ws, session, TUNNEL_PATH)
    if agent is None:
        # 1008 is "policy violation", the nearest thing a WebSocket
        # close has to 401. The handshake is accepted first because
        # a close code cannot be sent on a refused upgrade.
        await ws.accept()
        await ws.close(code=1008, reason="tunnel authentication failed")
        return
    if agent.status == "disabled":
        await ws.accept()
        await ws.close(code=1008, reason="this agent is disabled")
        return
    if not agent.proxy_enabled:
        await ws.accept()
        await ws.close(code=1008, reason="proxying is not enabled for this ghost")
        return

    # The auth above opened a read-only transaction and this socket never
    # touches the session again, so without this it sits idle-in-transaction
    # for the tunnel's whole lifetime, pinning xmin and stalling autovacuum
    # database-wide. Commit to release it before the blocking loop.
    await session.commit()

    await ws.accept()
    tunnel = proxyhub.hub.register(agent.id, ws.send_bytes)
    log.info("proxy tunnel up for agent %d (%s)", agent.id, agent.name)
    try:
        while True:
            raw = await ws.receive_bytes()
            try:
                tunnel.on_frame(proxytunnel.decode(raw))
            except proxytunnel.FrameError as e:
                # Framing is lost; there is no way to know where the
                # next frame starts, so the tunnel ends rather than
                # risk feeding one stream's bytes to another.
                log.warning("agent %d sent an unreadable frame: %s",
                            agent.id, e)
                break
    except WebSocketDisconnect:
        pass
    except Exception as e:                                   # noqa: BLE001
        log.warning("proxy tunnel for agent %d ended: %s", agent.id, e)
    finally:
        # Guarded with the tunnel object: a Ghost that reconnected
        # while this one was finishing already owns the slot, and
        # evicting it here would drop the live tunnel.
        proxyhub.hub.drop(agent.id, tunnel)
        log.info("proxy tunnel down for agent %d", agent.id)


# ------------------------------------------------- proxy, from the UI
class ProxyToggle(BaseModel):
    enabled: bool


class GrantOut(BaseModel):
    id: int
    username: str
    note: str | None = None
    created_at: str | None = None
    expires_at: str | None = None
    last_used_at: str | None = None
    revoked_at: str | None = None

    @property
    def live(self) -> bool:
        return self.revoked_at is None


class GrantNew(BaseModel):
    note: str | None = Field(None, max_length=300)
    #: Days until it stops working. A proxy credential that lives for
    #: ever is one nobody remembers to take away, so this defaults to
    #: a fortnight rather than to never.
    expires_days: int | None = Field(14, ge=1, le=365)


def _grant_out(g: ProxyGrant) -> GrantOut:
    def iso(d):
        return d.isoformat() if d else None
    return GrantOut(id=g.id, username=g.username, note=g.note,
                    created_at=iso(g.created_at), expires_at=iso(g.expires_at),
                    last_used_at=iso(g.last_used_at),
                    revoked_at=iso(g.revoked_at))


class ProxyToggled(AgentOut):
    """The Ghost, plus why it may not actually carry anything yet.

    A subclass rather than a field on AgentOut: the warning is about
    the act of switching it on, and the fleet list has no act.
    """
    #: Set when proxying was switched ON but something other than this
    #: switch will keep the tunnel down. Advice, not a refusal -- the
    #: setting is stored either way, so the Ghost picks it up the
    #: moment whatever is missing is fixed.
    warning: str | None = None


def proxy_warning(a: Agent, site_enabled: bool) -> str | None:
    """Why a Ghost just switched to proxy will not, or None.

    The two-switch design is right and it is also exactly what made
    this feature look broken: the server switch went on, nothing
    happened, and `proxy_connected: false` read like a transient. So
    the operator is told at the moment they throw the switch, in the
    terms that send them to the right fix.
    """
    if not a.proxy_enabled:
        return None
    why: list[str] = []
    if a.proxy_allowed is None:
        why.append(
            f"{a.name} has never reported proxy support"
            + (f" (it runs {a.version})" if a.version else "")
            + ". Ghost builds without the tunnel client never dial it, so "
              "it will stay disconnected until the Ghost is upgraded and "
              "started with --proxy (or GHOST_PROXY=1).")
    elif a.proxy_allowed is False:
        why.append(
            f"{a.name} is running without --proxy / GHOST_PROXY=1, so it "
            "will not dial the tunnel. Proxying needs both switches; "
            "restart the Ghost with the flag set.")
    if not site_enabled:
        why.append("The proxy listener is off in Site Config (proxy.enabled), "
                   "so there is nothing for a browser to connect to.")
    return " ".join(why) or None


@router.patch("/{agent_id}/proxy", response_model=ProxyToggled)
async def set_proxy(agent_id: int, body: ProxyToggle,
                    pr: Project = Depends(require_project("admin")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Switch proxying on or off for one Ghost.

    **Admin, not user.** This is the difference between a Ghost that
    runs the tasks it is given and one that will carry arbitrary
    traffic into the client's network on anybody's say-so, and that
    is not a routine operation.

    Switching it OFF drops the live tunnel immediately rather than
    waiting for the Ghost to notice. A revocation that takes effect
    at some unspecified later point is not a revocation.

    Switching it ON is never refused for want of a Ghost that can
    carry it -- the setting has to be in place for when it can -- but
    the answer carries a `warning` saying why it will not connect.
    """
    if await proxypolicy.lock_project(session, pr.id) is None:
        raise HTTPException(404, "project not found")
    a = (await session.execute(
        select(Agent).where(Agent.id == agent_id,
                            Agent.project_id == pr.id))).scalar_one_or_none()
    if a is None:
        raise HTTPException(404, "no such ghost on this project")
    a.proxy_enabled = bool(body.enabled)
    if not a.proxy_enabled:
        proxyhub.hub.drop(a.id)
    await audit.record(session, "ui", "ghost.proxy", user=user,
                       project_code=pr.code,
                       detail=f"{a.name}: proxying "
                              f"{'enabled' if a.proxy_enabled else 'disabled'}")
    await session.commit()
    await session.refresh(a)
    from ..routers.settings import load_all
    cfg = await load_all(session)
    return ProxyToggled(
        **_agent_out(a, pr.code).model_dump(),
        warning=proxy_warning(a, bool(cfg.get("proxy.enabled"))))


@router.get("/proxy.pac", response_class=PlainTextResponse)
async def proxy_pac(request: Request,
                    session: AsyncSession = Depends(get_session)):
    """A proxy auto-config file, for pointing a browser at this host.

    **Unauthenticated, and that is deliberate.** A PAC file is
    fetched by the browser's network stack before any session
    exists, so it cannot carry a bearer token. What it discloses is
    this host's own name and port -- which the person fetching it
    already typed -- and nothing about any engagement. The proxy
    itself is what authenticates, on every single CONNECT.

    Firefox has no field for "HTTPS proxy": its dropdown offers
    HTTP, SOCKS4 and SOCKS5, none of which is a TLS-wrapped proxy.
    A PAC returning `HTTPS host:port` is the supported way to say
    it, in Firefox and Chrome both, which is why this exists rather
    than a line of documentation.
    """
    from ..routers.settings import load_all
    cfg = await load_all(session)
    if not cfg.get("proxy.enabled"):
        raise HTTPException(404, "the proxy is not enabled on this Oddjob")
    cert = str(cfg.get("proxy.tls_cert") or "").strip()
    key = str(cfg.get("proxy.tls_key") or "").strip()
    port = int(cfg.get("proxy.port") or 8443)
    # The TLS listener's port, NOT `proxy.port`: that one is plaintext
    # and closes a TLS handshake (see proxyserver.demux). Behind a port
    # mapping the browser needs the PUBLISHED number, which only the
    # deployment knows, so docker-compose.yml passes it in.
    published = os.environ.get("ODDJOB_PROXY_TLS_PUBLIC_PORT", "").strip()
    tls_port = (int(published) if published.isdecimal() and 0 < int(published) < 65536
                else int(cfg.get("proxy.tls_port") or 8444))
    host = (request.url.hostname or "").strip()
    if not (cert and key):
        raise HTTPException(
            404, "this Oddjob has no proxy certificate, so there is no "
                 "HTTPS proxy to point at. Reach the SOCKS listener "
                 f"through a tunnel instead: ssh -N -L {port}:127.0.0.1:"
                 f"{port} {host}")
    # DIRECT is deliberately absent from the fallback. A PAC that
    # says `HTTPS host:port; DIRECT` sends traffic straight at the
    # client's estate from the tester's own address the moment the
    # proxy is unreachable -- silently, and from the wrong egress.
    # Failing closed is the only correct behaviour for a proxy whose
    # whole purpose is where the packet comes from.
    return (
        "// Oddjob ghost proxy. Everything goes through the Ghost; a\n"
        "// failure is a failure, not a quiet fallback to your own\n"
        "// address -- which is the one thing that must not happen on\n"
        "// an engagement.\n"
        f"// SOCKS5, through an SSH tunnel, is port {port}.\n"
        "function FindProxyForURL(url, host) {\n"
        f'  return "HTTPS {host}:{tls_port}";\n'
        "}\n")


# ------------------------------------------- proxy connections, read
#: What the refusal outcomes and the one admission are called.
#: Validated, so a typo is a 422 and not an empty page that reads as
#: "nobody tried".
PROXY_OUTCOMES = ("allowed", "refused_auth", "refused_agent",
                  "refused_scope", "refused_command", "refused_policy", "refused_rate")
PROXY_CONN_MAX = 500
RelayState = Literal["refused", "not_relayed", "transferred", "closed_no_bytes", "unobserved"]


def _proxy_relay_state():
    pc = ProxyConnection
    return case(
        (pc.outcome != "allowed", "refused"),
        (pc.reason.startswith("not relayed:"), "not_relayed"),
        (or_(pc.bytes_up > 0, pc.bytes_down > 0), "transferred"),
        (and_(pc.closed_at.is_not(None), pc.bytes_up == 0, pc.bytes_down == 0),
         "closed_no_bytes"),
        else_="unobserved",
    )


class ProxyConnOut(BaseModel):
    id: int
    at: str
    project_code: str | None = None
    transport: str | None = None
    closed_at: str | None = None
    #: closed_at - at. NULL while open, and on a refusal.
    duration_ms: int | None = None
    agent_id: int | None = None
    agent_name: str | None = None
    grant_id: int | None = None
    grant_username: str | None = None
    grant_note: str | None = None
    host: str
    port: int
    outcome: str
    relay_state: RelayState
    reason: str | None = None
    bytes_up: int | None = None
    bytes_down: int | None = None
    tls_sni: str | None = None
    #: The ClientHello named a different host than the CONNECT did.
    #: The scope gate ruled on `host`; this is the name the TLS
    #: server actually saw. Recorded, not acted on.
    sni_mismatch: bool = False
    #: Best knowledge of whether the contents were ciphertext: an SNI
    #: was seen, or the port is a TLS one. Explains a missing capture
    #: in the Web view; it does not decide anything.
    encrypted: bool = False


class ProxyConnPage(BaseModel):
    rows: list[ProxyConnOut]
    total: int
    limit: int
    offset: int
    #: Said with every page so no reader has to discover it.
    note: str
    next_cursor: str | None = None


def _proxy_conn_out(c: ProxyConnection, agent_name: str | None,
                    username: str | None, note: str | None,
                    project_code: str | None, relay_state: RelayState) -> ProxyConnOut:
    def iso(d):
        return d.isoformat() if d else None
    dur = None
    if c.closed_at is not None and c.at is not None:
        dur = max(0, int((c.closed_at - c.at).total_seconds() * 1000))
    sni = c.tls_sni
    asked = (c.host or "").strip().lower().rstrip(".").strip("[]")
    return ProxyConnOut(
        id=c.id, at=iso(c.at), closed_at=iso(c.closed_at), duration_ms=dur,
        project_code=project_code, transport=c.transport,
        agent_id=c.agent_id, agent_name=agent_name, grant_id=c.grant_id,
        grant_username=username, grant_note=note, host=c.host, port=c.port,
        outcome=c.outcome, reason=c.reason, relay_state=relay_state, bytes_up=c.bytes_up,
        bytes_down=c.bytes_down, tls_sni=sni,
        sni_mismatch=bool(sni) and sni != asked,
        encrypted=bool(sni) or proxycapture.tls_opaque(c.port))


def _proxy_conn_filters(*, agent_id: int | None, grant_id: int | None,
                        outcome: str | None, host: str | None,
                        since: datetime | None, until: datetime | None) -> list:
    PC = ProxyConnection

    if outcome is not None and outcome not in PROXY_OUTCOMES:
        raise HTTPException(422, f"outcome must be one of {', '.join(PROXY_OUTCOMES)}")
    w = []
    if agent_id is not None:
        w.append(PC.agent_id == agent_id)
    if grant_id is not None:
        w.append(PC.grant_id == grant_id)
    if outcome is not None:
        w.append(PC.outcome == outcome)
    if host:
        # Either name: the one asked for, or the one the TLS hello
        # carried. Somebody looking for a vhost does not care which
        # field it turned up in.
        pat = "%" + (host.strip().lower().replace("\\", "\\\\")
                     .replace("%", "\\%").replace("_", "\\_")) + "%"
        w.append(or_(PC.host.ilike(pat, escape="\\"),
                     PC.tls_sni.ilike(pat, escape="\\")))
    # A bare timestamp is read as UTC, which is what every `at` the
    # UI shows is written in.
    if since is not None:
        w.append(PC.at >= (since if since.tzinfo else since.replace(tzinfo=UTC)))
    if until is not None:
        w.append(PC.at <= (until if until.tzinfo else until.replace(tzinfo=UTC)))
    return w


async def _proxy_conn_page(session: AsyncSession, where: list, *,
                           agent_id: int | None, grant_id: int | None,
                           outcome: str | None, host: str | None,
                           since: datetime | None, until: datetime | None,
                           limit: int, offset: int,
                           before: tuple[datetime, int] | None = None) -> ProxyConnPage:
    PC = ProxyConnection
    w = [*where, *_proxy_conn_filters(agent_id=agent_id, grant_id=grant_id, outcome=outcome,
                                     host=host, since=since, until=until)]
    total = (await session.execute(
        select(func.count()).select_from(PC).where(*w))).scalar_one()
    if before is not None:
        w.append(tuple_(PC.at, PC.id) < before)
    rows = (await session.execute(
        select(PC, Agent.name, ProxyGrant.username, ProxyGrant.note, Project.code,
               _proxy_relay_state())
        .outerjoin(Agent, Agent.id == PC.agent_id)
        .outerjoin(ProxyGrant, ProxyGrant.id == PC.grant_id)
        .outerjoin(Project, Project.id == PC.project_id)
        .where(*w)
        .order_by(PC.at.desc(), PC.id.desc())
        .limit(limit + 1).offset(offset))).all()
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1][0]
        next_cursor = f"{last.at.astimezone(UTC).isoformat()}|{last.id}"
    return ProxyConnPage(
        rows=[_proxy_conn_out(*r) for r in rows[:limit]],
        total=int(total), limit=limit, offset=offset,
        note=proxycapture.TLS_OPAQUE_NOTE, next_cursor=next_cursor)


_traffic_project_admin = require_project("admin")


async def _traffic_scope(request: Request, project: str | None = None,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)) -> list:
    if project is None:
        await require_site_admin(user, session)
        return [ProxyConnection.project_id.is_not(None)]
    pr = await _traffic_project_admin(request, user, session)
    return [ProxyConnection.project_id == pr.id]


class TrafficFilters(BaseModel):
    agent_id: int | None = Field(None, gt=0)
    grant_id: int | None = Field(None, gt=0)
    transport: Literal["socks5", "http_connect", "unknown"] | None = Field(
        None, description="Proxy ingress type; unknown matches rows with no recorded type.")
    host: str | None = Field(None, max_length=253,
                             description="Literal substring of requested host or observed TLS SNI.")
    port: int | None = Field(None, ge=0, le=65535)
    outcome: Literal["allowed", "refused_auth", "refused_agent", "refused_scope",
                     "refused_command", "refused_policy", "refused_rate"] | None = None
    relay_state: RelayState | None = Field(
        None, description="Relay evidence, independent of the proxy admission decision.")
    since: datetime | None = None
    until: datetime | None = None
    limit: int = Field(50, ge=1, le=PROXY_CONN_MAX)
    offset: int = Field(0, ge=0)

    def predicates(self) -> list:
        w = []
        if self.transport == "unknown":
            w.append(ProxyConnection.transport.is_(None))
        elif self.transport is not None:
            w.append(ProxyConnection.transport == self.transport)
        if self.port is not None:
            w.append(ProxyConnection.port == self.port)
        if self.relay_state is not None:
            w.append(_proxy_relay_state() == self.relay_state)
        return w

    def connection_filters(self) -> dict:
        return self.model_dump(
            include={"agent_id", "grant_id", "host", "outcome", "since", "until"})


def _traffic_target_key():
    pc = ProxyConnection
    # Old rows didn't have an asset key. Use their requested spelling with
    # DNS case and trailing root dots normalized, not the observed TLS SNI.
    return func.coalesce(pc.asset_key, func.lower(func.rtrim(func.btrim(pc.host, " []"), ".")))


class TrafficSearchFilters(TrafficFilters):
    target: str | None = Field(
        None, min_length=1, max_length=253,
        description="Exact requested target key returned by /traffic/targets.")
    cursor: str | None = Field(None, max_length=64)


@router.get("/traffic", response_model=ProxyConnPage)
async def search_ghost_traffic(
        filters: Annotated[TrafficSearchFilters, Query()],
        where: list = Depends(_traffic_scope),
        session: AsyncSession = Depends(get_session)):
    """Search recorded Ghost proxy connections. Omit project for site-admin fleet view."""
    where.extend(filters.predicates())
    target, cursor = filters.target, filters.cursor
    if target is not None:
        where.append(_traffic_target_key() == target)
    before = None
    if cursor is not None:
        if filters.offset:
            raise HTTPException(422, "cursor and nonzero offset cannot be combined")
        try:
            at, id_text = cursor.split("|")
            parsed, cid = datetime.fromisoformat(at), int(id_text)
            if parsed.utcoffset() != timedelta(0) or not 0 < cid <= 2_147_483_647:
                raise ValueError
            before = (parsed, cid)
        except ValueError as err:
            raise HTTPException(422, "invalid traffic cursor") from err
    return await _proxy_conn_page(
        session, where, **filters.connection_filters(),
        limit=filters.limit, offset=filters.offset, before=before)


class TrafficTargetOut(BaseModel):
    target: str
    project_code: str
    connections: int
    allowed: int = Field(description="Admitted by the proxy; may not have relayed.")
    refused: int
    transferred: int = Field(description="Connections with recorded nonzero relay bytes.")
    ghosts: int
    last_seen: datetime


class TrafficTargetsPage(BaseModel):
    rows: list[TrafficTargetOut]
    total: int
    limit: int
    offset: int


@router.get("/traffic/targets", response_model=TrafficTargetsPage)
async def list_traffic_targets(filters: Annotated[TrafficFilters, Query()],
                               where: list = Depends(_traffic_scope),
                               session: AsyncSession = Depends(get_session)):
    """Summarize matching proxy records by project and requested target, across all ports."""
    pc = ProxyConnection
    key = _traffic_target_key()
    grouped = (select(
        key.label("target"), pc.project_id,
        func.count().label("connections"),
        func.count().filter(pc.outcome == "allowed").label("allowed"),
        func.count().filter(pc.outcome != "allowed").label("refused"),
        func.count().filter(_proxy_relay_state() == "transferred").label("transferred"),
        func.count(func.distinct(pc.agent_id)).label("ghosts"),
        func.max(pc.at).label("last_seen"),
    ).where(*where, *filters.predicates(), *_proxy_conn_filters(**filters.connection_filters()),
            key != "").group_by(pc.project_id, key).subquery())
    page = grouped.c
    rows = (await session.execute(
        select(page.target, Project.code.label("project_code"), page.connections, page.allowed,
               page.refused, page.transferred, page.ghosts, page.last_seen)
        .join(Project, Project.id == page.project_id)
        .order_by(page.last_seen.desc(), page.target, page.project_id)
        .limit(filters.limit).offset(filters.offset))).mappings().all()
    total = await session.scalar(select(func.count()).select_from(grouped))
    return TrafficTargetsPage(rows=[TrafficTargetOut.model_validate(r) for r in rows],
                              total=total or 0, limit=filters.limit, offset=filters.offset)


@router.get("/traffic/{connection_id:int}", response_model=ProxyConnOut)
async def get_ghost_traffic(connection_id: int, where: list = Depends(_traffic_scope),
                            session: AsyncSession = Depends(get_session)):
    """Inspect a single recorded connection by id, with the same scope as search."""
    page = await _proxy_conn_page(
        session, [*where, ProxyConnection.id == connection_id], agent_id=None,
        grant_id=None, outcome=None, host=None, since=None, until=None, limit=1, offset=0)
    if not page.rows:
        raise HTTPException(404, "connection not found")
    return page.rows[0]


class TrafficPolicyOut(proxypolicy.ProxyPolicy):
    revision: int = 0


@router.get("/traffic/policy", response_model=TrafficPolicyOut)
async def get_traffic_policy(pr: Project = Depends(_traffic_project_admin)):
    return TrafficPolicyOut.model_validate(pr.ghost_proxy_policy or {})


@router.put("/traffic/policy", response_model=TrafficPolicyOut)
async def set_traffic_policy(policy: proxypolicy.ProxyPolicy,
                             revision: int = Query(ge=0),
                             pr: Project = Depends(_traffic_project_admin),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Replace proxy admission controls; never expands the project's scope."""
    pr = await proxypolicy.lock_project(session, pr.id)
    if pr is None:
        raise HTTPException(404, "project not found")
    if revision != (pr.ghost_proxy_policy or {}).get("revision", 0):
        raise HTTPException(409, "Proxy controls changed. Reopen the editor to review them.")
    saved = TrafficPolicyOut(**policy.model_dump(), revision=revision + 1)
    pr.ghost_proxy_policy = saved.model_dump()
    await audit.record(session, "ui", "ghost.proxy.policy", user=user,
                       project_code=pr.code, detail=policy.model_dump_json())
    await session.commit()
    return saved


@router.get("/proxy/connections", response_model=ProxyConnPage)
async def list_proxy_connections(
        agent_id: int | None = None, grant_id: int | None = None,
        outcome: str | None = None,
        host: str | None = Query(None, max_length=253),
        since: datetime | None = None, until: datetime | None = None,
        limit: int = Query(100, ge=1, le=PROXY_CONN_MAX),
        offset: int = Query(0, ge=0),
        pr: Project = Depends(require_project("admin")),
        _: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """Every connection the proxy allowed or refused on this project.

    Newest first. Each row is one CONNECT: who held the credential,
    which Ghost, where to, the decision, and -- once the relay has
    ended -- how long it lasted, how many bytes each way and the TLS
    server name the client sent.

    **Admin, like the grants.** This is the audit trail of a
    capability only a project admin can switch on or hand out, and a
    refused row carries the credential username that was tried. The
    same people who can see and mint the credentials can see what
    they were used for; a `user` who cannot see the grants does not
    get to read their use back through here.

    Rows with no project -- credentials that resolved to nothing --
    are NOT here, by construction: they belong to no engagement, so
    no project role can be the right to read them. A site admin reads
    them at `/proxy/connections/unscoped`.
    """
    return await _proxy_conn_page(
        session, [ProxyConnection.project_id == pr.id], agent_id=agent_id,
        grant_id=grant_id, outcome=outcome, host=host, since=since,
        until=until, limit=limit, offset=offset)


@router.get("/proxy/connections/unscoped", response_model=ProxyConnPage)
async def list_unscoped_proxy_connections(
        outcome: str | None = None,
        host: str | None = Query(None, max_length=253),
        since: datetime | None = None, until: datetime | None = None,
        limit: int = Query(100, ge=1, le=PROXY_CONN_MAX),
        offset: int = Query(0, ge=0),
        _: User = Depends(require_site_admin),
        session: AsyncSession = Depends(get_session)):
    """Proxy attempts that belong to no project. SITE ADMIN only.

    A credential that did not resolve (unknown username, wrong
    password) and a SOCKS command refused before any credential was
    read have no engagement to be filed against, so `project_id` is
    NULL. They are the brute-force and probing half of the record, and
    they are installation-wide: showing them to a project's users
    would show every engagement's operators one another's typos and
    whoever is hammering the port.
    """
    return await _proxy_conn_page(
        session, [ProxyConnection.project_id.is_(None)], agent_id=None, grant_id=None,
        outcome=outcome, host=host, since=since, until=until,
        limit=limit, offset=offset)


@router.get("/{agent_id}/proxy/grants", response_model=list[GrantOut])
async def list_grants(agent_id: int,
                      pr: Project = Depends(require_project("admin")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """The credentials issued for this Ghost. Never the secrets."""
    rows = (await session.execute(
        select(ProxyGrant)
        .where(ProxyGrant.agent_id == agent_id,
               ProxyGrant.project_id == pr.id)
        .order_by(ProxyGrant.id.desc()))).scalars().all()
    return [_grant_out(g) for g in rows]


@router.post("/{agent_id}/proxy/grants", response_model=dict)
async def make_grant(agent_id: int, body: GrantNew,
                     pr: Project = Depends(require_project("admin")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Issue a credential. The password is returned ONCE.

    Only the hash is stored, as with an agent's enrollment key. If
    the operator loses it they make another and revoke this one --
    which is the behaviour you want from a secret that opens a route
    into an engagement.
    """
    a = (await session.execute(
        select(Agent).where(Agent.id == agent_id,
                            Agent.project_id == pr.id))).scalar_one_or_none()
    if a is None:
        raise HTTPException(404, "no such ghost on this project")

    username, password, hashed = await proxyauth.issue_grant()
    expires = None
    if body.expires_days:
        expires = datetime.now(UTC) + timedelta(days=body.expires_days)
    g = ProxyGrant(agent_id=a.id, project_id=pr.id, username=username,
                   password_hash=hashed, created_by=user.id,
                   note=(body.note or None), expires_at=expires)
    session.add(g)
    # The password is NOT in the audit line. The whole point of
    # storing a hash is undone by writing the plaintext somewhere
    # that is kept for longer.
    await audit.record(session, "ui", "ghost.proxy.grant", user=user,
                       project_code=pr.code,
                       detail=f"{a.name}: issued proxy credential {username}")
    await session.commit()
    await session.refresh(g)
    return {"grant": _grant_out(g).model_dump(),
            "username": username,
            # Shown once. There is no endpoint that returns it again.
            "password": password}


@router.delete("/{agent_id}/proxy/grants/{grant_id}", response_model=GrantOut)
async def revoke_grant(agent_id: int, grant_id: int,
                       pr: Project = Depends(require_project("admin")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Revoke a credential, and cut what it is already holding.

    A timestamp rather than a delete, so the audit trail still has
    something to point at when somebody asks what that credential
    reached.

    `decide` runs once per CONNECT, so a timestamp alone only stops
    the NEXT connection. A credential revoked because it leaked would
    have gone on relaying over every tunnel it had already
    established -- indefinitely, since a CONNECT has no expiry of its
    own. The live streams go too.
    """
    if await proxypolicy.lock_project(session, pr.id) is None:
        raise HTTPException(404, "project not found")
    g = (await session.execute(
        select(ProxyGrant)
        .where(ProxyGrant.id == grant_id,
               ProxyGrant.agent_id == agent_id,
               ProxyGrant.project_id == pr.id))).scalar_one_or_none()
    if g is None:
        raise HTTPException(404, "no such credential")
    if g.revoked_at is None:
        g.revoked_at = datetime.now(UTC)
        # Counted and said, because "revoked" and "revoked, and three
        # connections were cut" are different facts and the second is
        # the one that answers "was it still being used".
        cut = proxyhub.hub.drop_grant(g.agent_id, g.id)
        await audit.record(session, "ui", "ghost.proxy.revoke", user=user,
                           project_code=pr.code,
                           detail=f"revoked proxy credential {g.username}"
                                  + (f"; cut {cut} live connection(s)"
                                     if cut else ""))
    await session.commit()
    await session.refresh(g)
    return _grant_out(g)
