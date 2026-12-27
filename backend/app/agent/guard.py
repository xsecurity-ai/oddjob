"""What a model may not do on its own, whatever it has read.

The agent reads text its targets wrote. Framing (`untrusted.py`) asks a model
to treat that as data; this file is for the model that does not. It assumes
the worst case, a model doing exactly what a hostile page told it to, and is
consulted where every tool call passes (`tools.run`):

  * `holds`    calls a person approves first, in a chat, in Slack and over
               MCP: what widens the scope, hides a finding, stops or
               multiplies work, or runs something the server cannot read.
               Part of Require Approval (`GateContext.guarded`): a site admin
               can switch it off per tool on the Tools page, one approval is
               one run, and a chat's auto-approve or an API key's switch
               releases it. Missions and agentic sessions are under it too. A
               session also has holds of its own (`sessions.holds`), and where
               its project auto-approves agentic testing no hold waits.
  * `refusal`  calls nobody can approve: a stored credential in an argument,
               and engagement data in a web search or in a call to an
               external MCP server. The same for MCP, asked
               in `routers/toolcatalog.py` and `routers/research.py`.

`tests/aisafetytest.py` lists every writing tool against this file and fails
when a new one is in neither. Known limits are in docs/reference-agent.md.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from collections.abc import Iterable, Iterator
from urllib.parse import quote

from sqlalchemy import or_, select, true

from .. import browse, katanaargs, redact, roe, tooldefs
from ..models import (
    DISMISSED_TRIAGE,
    Credential,
    FindingSecret,
    Project,
    ProjectScope,
    Target,
    Vuln,
)
from ..targetshare import in_project, in_projects

#: Held whatever their arguments are.
ALWAYS = {
    "add_credential": "credentials that later scans would send",
    "add_scope": "changes to the scope",
    "bulk_import": "bulk imports",
    "close_shell_session": "closing a shell",
    "confirm_campaign": "starting a campaign",
    "create_engagement_template": "presets for new engagements",
    "cycle_ghost_ip": "changes to a Ghost's address",
    "delete_waf_observation": "deletes",
    "edit_category": "changes every engagement sees",
    "edit_engagement_template": "presets for new engagements",
    "edit_ghost": "changes to the Ghosts",
    "edit_logbook_entry": "rewriting the log book",
    "edit_timeline_entry": "rewriting the timeline",
    "enroll_ghost": "enrolling a Ghost",
    "kill_ghost": "stopping Ghosts",
    # Hides a target, or takes back the exclusion a person added.
    "move_from_collateral": "changes to the scope",
    "move_to_collateral": "changes to the scope",
    "pack_delete": "deletes",
    "pause_ghost": "stopping Ghosts",
    "report_bulk_create": "creating many reports",
    "reset_finding_severity": "changing back a severity",
    # It undoes a person's delete, or folds one record into another.
    "restore_from_trash": "restoring what was deleted",
    "revoke_proxy_grant": "deletes",
    "set_cloud_ghost_memory_limit": "changes to how much runs at once",
    "set_ghost_kind_limit": "changes to how much runs at once",
    "set_ghost_parallel": "changes to how much runs at once",
    "set_ghost_routing": "changes to how much runs at once",
    "start_agentic_session": "starting an AI task on a target",
    "test_from_source": "starting an AI task on a target",
    "unlink_finding_traffic": "taking evidence off a finding",
}
#: Held for some arguments only; see `_what`.
SOMETIMES = frozenset({
    "browse_page",
    "create_project", "delete_repository", "edit_contact",
    "edit_finding", "edit_listener", "edit_project", "edit_takeover",
    "enumerate_ghosts", "kill_ghosts", "cancel_ghost_tasks",
    "replay_request", "retry_ghost_tasks", "run_campaign", "run_skill",
    "set_agentic_testing", "set_finding_severity", "task_ghost",
    "triage_findings", "unpin_ghost_tasks", "update_credentials",
    "update_findings", "update_logbook_entries"})
#: Tools whose `confirm` argument is what starts the work. The model filling
#: it in is not a person confirming.
CONFIRMED = frozenset({"enumerate_ghosts", "run_campaign", "run_skill"})
#: Tasks named one by one may be cancelled or retried up to this many at once.
FEW = 10

#: Kinds that carry a program or a whole request, put script into a page's
#: parameters, or ask to be let in: with an unsigned token, or with a sign-in
#: that has no name and no password.
HELD_KINDS = frozenset({"shell", "install", "poc", "replay", "browse", "nuclei_dast",
                        "xss", "jwt_active", "smb_shares"})
#: Task arguments that only say where to go and how fast.
_PLAIN_ARGS = (redact.SHOWN_ARGS | set(katanaargs.DEFAULTS) | {
    "max_domain_pages", "max_spec_endpoints", "timeout", "timeout_seconds",
    "timeout_s", "concurrency", "threads", "tags", "severity", "aggressive",
    "follow_redirects", "extra", "web_id", "token_id",
}) - {"tools", "form_fill", "headless", "validate_secrets"}
#: Scanner flags that change what is reported or how fast, not what is sent.
#: Anything else in `extra` is for a person to read: a flag can load a
#: template or script, follow a redirect off the host or add a proxy.
_BARE_FLAG = re.compile(
    r"-(?:s[VCSTUn]|sCV|P[nE]|[nRAF6O]|T[0-5]|v{1,3}|silent|nc|title|sc|td|"
    r"p[0-9TU:,-]+)|--(?:open|reason|version-(?:all|light)|traceroute)")
_VALUE_FLAG = re.compile(
    r"--?(?:top-ports|min-rate|max-rate|max-retries|host-timeout|"
    r"version-intensity|rate|rate-limit|rl|c|concurrency|timeout|retries|"
    r"severity|s|tags|id|etags|exclude-tags|mc|fc|p|ports)")
_FLAG_VALUE = re.compile(r"[A-Za-z0-9_:,-]+")

_READS = frozenset({"GET", "HEAD", "OPTIONS"})
_OVERRIDE = re.compile(r"(?i)^x-(?:http-)?method(?:-override)?[ \t]*:", re.M)


def _word(value) -> str:
    return str(value or "").strip().lower()


def _plain_extra(value) -> bool:
    tokens = str(value or "").split()
    i = 0
    while i < len(tokens):
        name, joined, val = tokens[i].partition("=")
        if not joined and _BARE_FLAG.fullmatch(name):
            i += 1
            continue
        if not _VALUE_FLAG.fullmatch(name):
            return False
        if not joined:
            i += 1
            val = tokens[i] if i < len(tokens) else ""
        if not _FLAG_VALUE.fullmatch(val):
            return False
        i += 1
    return True


def _task(args: dict) -> str | None:
    kind = _word(args.get("kind"))
    # An unknown kind reads as destructive, which is what a new one should be
    # until somebody has said otherwise.
    if kind in HELD_KINDS or roe.IMPACT.get(kind, "destructive") == "destructive":
        return f"{kind or 'unnamed'} tasks"
    extra = args.get("args")
    if isinstance(extra, str) and extra.strip():
        try:
            extra = json.loads(extra)
        except ValueError:
            return "tasks with arguments that cannot be read"
    if not isinstance(extra, dict):
        return "tasks with arguments that cannot be read" if extra else None
    for name, value in extra.items():
        if value in (None, False, "", [], {}):
            continue
        if name not in _PLAIN_ARGS:
            return f"tasks that set `{name}`"
        if name == "follow_redirects" and _word(value) not in ("host", "none", "off"):
            return "tasks that follow redirects to other hosts"
        if name == "extra" and not _plain_extra(value):
            return "tasks with their own scanner flags"
    return None


def _request(raw) -> str | None:
    """A hand-written request is sent unasked only when it reads."""
    head, _, body = str(raw or "").replace("\r\n", "\n").lstrip().partition("\n\n")
    if (head.split(" ", 1)[0] not in _READS or body.strip()
            or _OVERRIDE.search(head)):
        return "requests that can change something"
    return None


def _finding(args: dict) -> str | None:
    if _word(args.get("triage")) in DISMISSED_TRIAGE:
        return "dismissing findings"
    if any(args.get(k) for k in ("title", "description", "status")):
        return "rewriting or closing a finding"
    return ("lowering a severity" if args.get("severity")
            and _word(args["severity"]) not in ("critical", "high") else None)


def _what(name: str, args: dict) -> str | None:
    if name in ALWAYS:
        return ALWAYS[name]
    # Require Approval holds a change to several rows. One row is asked about
    # here, as the tool for one row is: a list of one is no way round it.
    if name in ("update_findings", "update_logbook_entries", "update_credentials"):
        if args.get("dry_run") is True:
            return None
        if name == "update_findings":
            return _finding(args)
        return (ALWAYS["edit_logbook_entry"] if name == "update_logbook_entries"
                else "changes to a credential")
    if name == "enumerate_ghosts" and "project" in args:
        # The MCP tool: no preview, so the list itself is the confirmation.
        if len(str(args.get("hosts") or "").replace(",", " ").split()) > FEW:
            return "starting work on many targets"
        return _task(args)
    if name in CONFIRMED:
        return "starting work on many targets" if args.get("confirm") else None
    if name == "triage_findings":
        return ("dismissing findings"
                if _word(args.get("triage")) in DISMISSED_TRIAGE else None)
    if name == "set_finding_severity":
        return ("lowering a severity"
                if _word(args.get("severity")) not in ("critical", "high") else None)
    if name == "edit_finding":
        return _finding(args)
    if name == "unpin_ghost_tasks":
        # They may have been put on one Ghost for the address it sends from.
        ids = args.get("ids")
        return (None if isinstance(ids, list) and len(ids) <= FEW
                else "changes to many tasks")
    if name == "delete_repository":
        return "deletes" if args.get("confirm") else None
    if name == "kill_ghosts":
        return None if args.get("dry_run") else "stopping Ghosts"
    if name in ("cancel_ghost_tasks", "retry_ghost_tasks"):
        ids = args.get("ids")
        broad = any(args.get(k) for k in ("kind", "agent_id", "all_active",
                                          "all_failed", "error_contains"))
        few = isinstance(ids, list) and 0 < len(ids) <= FEW
        return None if few and not broad else "changes to many tasks"
    if name == "replay_request":
        raw = args.get("raw")
        if args.get("raw_b64"):
            try:
                raw = base64.b64decode(str(args["raw_b64"])).decode("utf-8", "replace")
            except ValueError:
                return "requests that cannot be read"
        if not raw and args.get("url"):
            return None                          # the MCP tool sends a plain GET
        return _request(raw)
    if name == "browse_page":
        # Without a click or a key the Ghost lets nothing but reads out.
        return ("browser scripts that can change something"
                if browse.acts(args.get("steps")) else None)
    if name == "create_project":
        return "the scope of a new project" if args.get("scope") else None
    if name == "edit_project":
        return ("renaming, closing or moving a project"
                if set(args) & {"name", "codename", "client", "status"} else None)
    if name == "edit_takeover":
        return ("dismissing findings"
                if _word(args.get("state")) in DISMISSED_TRIAGE else None)
    if name == "edit_contact":
        return "a contact's address" if args.get("email") or args.get("phone") else None
    if name == "edit_listener":
        return "opening a listener" if args.get("enabled") else None
    if name == "set_agentic_testing":
        return "agentic testing" if args.get("enabled") else None
    if name == "task_ghost":
        return _task(args)
    return None


def covers(name: str) -> bool:
    """Whether some call of this tool waits for a person."""
    return name in ALWAYS or name in SOMETIMES


def holds(name: str, args: dict | None) -> str | None:
    """Why a person has to approve this call first, or None."""
    what = _what(name, args or {})
    return f"the built-in rule for {what}" if what else None


# ------------------------------------------------------- never, approved or not
#: Reads that send an argument to somebody else.
OUTBOUND = frozenset({"web_research"})
#: Below this, or a plain word, a stored value would match ordinary text.
MIN_SECRET = 8
MAX_QUERY = 300
#: Longer than any product name or CVE: an encoded blob.
MAX_TERM = 60


def _spellings(value: str) -> set[str]:
    value = (value or "").strip()
    out = {value}
    # A key in PEM form is recognized by any of its full lines.
    out |= {ln.strip() for ln in value.splitlines()
            if len(ln.strip()) >= 40 and not ln.startswith("-----")}
    out = {v for v in out if len(v) >= MIN_SECRET
           and not (v.isalpha() and len(v) < 16)}
    raw = value.encode()
    if out:
        out |= {base64.b64encode(raw).decode().rstrip("="),
                base64.urlsafe_b64encode(raw).decode().rstrip("="),
                raw.hex(), quote(value, safe="")}
    return out


async def _stored(session, project_id: int) -> set[str]:
    """Every way a credential this engagement stores could be written."""
    from .. import secretcrypto
    sealed = (await session.execute(
        select(FindingSecret).join(Vuln, Vuln.id == FindingSecret.vuln_id)
        .join(Target, Target.id == Vuln.target_id)
        .where(in_project(project_id)))).scalars().all()
    creds = (await session.execute(
        select(Credential.username, Credential.secret, Credential.kind)
        .where(Credential.project_id == project_id))).all()

    def work() -> set[str]:
        out: set[str] = set()
        for r in sealed:
            try:
                out |= _spellings(secretcrypto.reveal(r))
            except Exception:                           # noqa: BLE001
                continue                 # not readable here, nor by a tool
        for user, secret, kind in creds:
            for form in redact.forms(secret, user or "", kind):
                out |= _spellings(form)
        return out

    # Off the loop: an engagement can hold thousands, and each is unsealed.
    return await asyncio.to_thread(work)


def _strings(value) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, Iterable):
        for v in value:
            yield from _strings(v)


def saw(name: str, out) -> None:
    """Remember a credential a tool has just released to the model."""
    from . import gate
    ctx = gate.current()
    if ctx is not None and name == "get_finding_secret" and isinstance(out, dict):
        ctx.known.setdefault("seen", set()).update(
            _spellings(str(out.get("secret") or "")))


async def _query_refusal(session, pids: list[int] | None, query: str) -> str | None:
    """Why this search would tell a third party about an engagement. `pids`
    are the ones to look at, None for all: a refusal must not tell a caller
    about an engagement they cannot see."""
    if len(query) > MAX_QUERY:
        return f"a query is at most {MAX_QUERY} characters"
    terms = query.split()
    if any(len(t) > MAX_TERM for t in terms):
        return "it holds a value too long to be a product, version or CVE"
    if "://" in query or "@" in query:
        return "it holds a URL or an address"
    return (await _names_host(session, pids, terms)
            or await _names_client(session, pids, query))


async def _names_host(session, pids: list[int] | None,
                      terms: list[str]) -> str | None:
    from ..scope import BARRED, ScopeIndex
    from ..scopegate import as_host, targetish
    rows = select(ProjectScope)
    ours = true()
    if pids is not None:
        rows = rows.where(ProjectScope.project_id.in_(pids))
        ours = in_projects(pids)
    scope = ScopeIndex((await session.execute(rows)).scalars().all())
    for term in terms:
        term = term.strip("\"'()[]{}<>,;")
        if not targetish(term):
            continue
        host = as_host(term)
        if re.fullmatch(r"[0-9a-f:.]+(?:/\d+)?", host):
            return "it holds a network address"
        ruling = scope.check(host)
        if scope.defined and (ruling.allowed or ruling.verdict == BARRED):
            return "it names a host of the engagement"
        # The zone itself, when only names under it are listed.
        if (await session.execute(select(Target.id).where(ours, or_(
                Target.host == host,
                Target.host.endswith("." + host, autoescape=True)))
                .limit(1))).first():
            return "it names a host of the engagement"
    return None


async def _names_client(session, pids: list[int] | None, query: str) -> str | None:
    names = select(Project.code, Project.client, Project.codename)
    if pids is not None:
        names = names.where(Project.id.in_(pids))
    lowered = f" {' '.join(re.findall(r'[a-z0-9]+', query.lower()))} "
    for code, client, codename in (await session.execute(names)).all():
        # A code is upper case, so an ordinary word is not taken for one.
        if code and re.search(rf"(?<![A-Za-z0-9]){re.escape(code)}(?![A-Za-z0-9])", query):
            return "it names the engagement"
        for name in (client, codename):
            words = " ".join(re.findall(r"[a-z0-9]+", (name or "").lower()))
            if len(words) >= 4 and f" {words} " in lowered:
                return "it names the client"
    return None


async def _refuse(s, name: str, args: dict, pids: list[int] | None,
                  known: dict) -> str | None:
    external = name.startswith(tooldefs.EXTERNAL)
    # The one argument a credential belongs in, for a tool of ours.
    given = None if external else args.get("secret")
    text = "\n".join(_strings(args if given is None else {
        k: v for k, v in args.items() if k != "secret"}))
    if "stored" not in known:
        known["stored"] = set()
        for pid in pids or ():
            known["stored"] |= await _stored(s, pid)
    seen = known.setdefault("seen", set())
    if isinstance(given, str):
        seen |= _spellings(given)
    if copied := {v for v in seen | known["stored"] if v in text}:
        # For whoever stores the conversation, which holds these arguments.
        known.setdefault("copied", set()).update(copied)
        return ("Refused: an argument holds a credential this engagement "
                "stores. It stays on its finding; refer to it by the "
                "finding's id. Nothing was done.")
    if name in OUTBOUND:
        why = await _query_refusal(s, pids, str(args.get("query") or ""))
        if why:
            return (f"Refused: this would go to a third party and {why}. "
                    f"Ask about the software: a product, a version or a "
                    f"CVE id. Nothing was sent.")
    if external:
        why = await _names_client(s, pids, text)
        if why is None and await _nobody_asked(s, name):
            why = await _names_host(s, pids, _WORDS.split(text))
            why = why and f"{why}, which only a person may let out"
        if why:
            return (f"Refused: this would go to a server outside Oddjob and "
                    f"{why}. Nothing was sent.")
    return None


#: Between the words of an argument, however it is written.
_WORDS = re.compile(r"[\s,;|\"'()<>{}\[\]]+")


async def _nobody_asked(s, name: str) -> bool:
    """Whether a site admin switched Require Approval off for this tool, so
    that nobody sees what it is about to send."""
    from ..toolrun import approval_setting
    return await approval_setting(s, name) is False


async def refusal(name: str, args: dict | None, writes: bool) -> str | None:
    """Why this call may not be made at all, or None.

    Asked before the approval gate, so a refused argument is not copied into
    an approval either. Silent without a gate context, as the gate is.
    """
    from . import gate
    ctx = gate.current()
    if ctx is None or not (writes or name in OUTBOUND):
        return None
    from ..db import SessionLocal
    async with SessionLocal() as s:
        pids = ([ctx.project_id] if ctx.project_id is not None
                else await _visible(s, ctx.user_id))
        return await _refuse(s, name, args or {}, pids, ctx.known)


async def mcp_refusal(s, user_id: int, name: str, args: dict,
                      project_id: int | None = None) -> str | None:
    """The same for a call over MCP, which has no turn to remember."""
    pids = [project_id] if project_id is not None else await _visible(s, user_id)
    return await _refuse(s, name, args, pids, {})


async def _visible(s, user_id: int | None) -> list[int]:
    from ..models import User
    from ..security import visible_project_ids
    user = await s.get(User, user_id) if user_id is not None else None
    ids = await visible_project_ids(s, user) if user is not None else None
    if ids is None:
        ids = (await s.execute(select(Project.id))).scalars()
    return list(ids)
