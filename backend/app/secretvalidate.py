"""On-demand validation of ONE secret finding (issue #444).

Live validation used to exist only at crawl time, for the whole crawl,
behind `Project.validate_secrets` -- which engagements leave off by
default. So most secret findings were never checked, and once a finding
existed there was no way to check THAT one later, after the operator had
read the rules of engagement or got the client's OK for it.

This is that path. A person asks for one finding to be validated; a
`secret_validate` task is queued for a project Ghost; the Ghost fetches
the credential over its own identity (`GET /api/ghosts/tasks/{id}/secret`,
the route that already releases a key to an authenticating proof) and
runs the SAME allow-listed, GET-only titus validator the crawl uses
(ghost/internal/tasks/secret_validate.go). The verdict comes home, is
recorded on `finding_secrets`, and the finding is re-scored.

**What keeps it narrow, and why each is here:**

* **Authorisation is the engagement's, or a person's, never the
  caller's say-so alone.** Validating sends a client's credential to the
  third party that issued it, logged against the credential's owner. So
  it needs `Project.validate_secrets` (the ROE switch the crawl reads,
  `roe.secret_validation_refusal`) OR an explicit per-request
  confirmation from a `user`-role operator -- and the confirmation is
  written to the audit log with who and when BEFORE the task exists.
* **The value never comes back to the caller.** Not in the response,
  not in the task args (the tasks list shows those), not in the task
  output (the Ghost scrubs it), not in the audit entry. The MCP tool
  that drives this is a trigger only; `get_finding_secret` stays off
  MCP for the reason `oddjob_mcp.AGENT_ONLY` gives.
* **No SSRF.** The task carries a finding id and nothing else -- no
  host, no URL. The Ghost picks the validator by the stored detector and
  every validator is pinned to one hard-coded provider host; a dial to
  anything else is cancelled before a packet leaves (`runValidator`).
* **The generic task routes refuse this kind** (`routers/agents`), so the
  only way to queue one is through `request` here, which is the gate.

**Automatic verification (issue #541).** `queue_auto` is the second
door, used only by `app/secretautoverify.py`: every secret finding whose
detector has an allow-listed validator is checked once, on its own, with
no person asking -- on create/import and for the backlog. **It does NOT
consult `Project.validate_secrets`**, deliberately, at the repository
owner's decision: the switch still gates the crawl-time validation and
the manual route above, but automatic verification of a stored finding
runs in every project. Everything else holds: the same allow-listed,
GET-only, host-pinned validators on a Ghost; the value never in args,
responses, output or logs; one outstanding check per project at a time;
the engagement's dates and technique ceiling (`roe.refusal`); a basis of
`auto` written into the task and the audit log. A live verdict sets the
finding's triage to true positive in the validator's name -- unless a
person has already triaged it (`auto_triage`).
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import audit, holding, roe
from .models import AgentTask, FindingSecret, Project, Target, User, Vuln
from .secretdetector import canonical_detector
from .taskqueue import PRIORITY_HIGH
from .timeline import record
from .vulnquery import (
    SEVERITY_OPERATOR,
    TRIAGE_NOTE_MAX,
    record_triage,
    scanner_says,
)

#: The Ghost task kind. Must match `Runners` in ghost/internal/tasks.
KIND = "secret_validate"

#: What a validator can answer, as the Ghost reports it.
VERDICTS = ("valid", "invalid", "undetermined", "skipped")
#: Stored while a task is queued or running.
PENDING = "pending"
#: The filter word for "a secret finding nobody has validated". Not
#: stored: NULL in `validation_status` is what it means.
NOT_RUN = "not_run"
#: Every value the vulns-list filter accepts.
FILTER_VALUES = (*VERDICTS, PENDING, NOT_RUN)

#: Who asked, as recorded: the engagement's own switch, or a person
#: confirming this one request.
BASIS_ROE = "roe"
BASIS_OPERATOR = "operator"
#: The automatic pass (#541). Authorised by the platform's standing
#: decision, not the per-project switch -- see the module docstring.
BASIS_AUTO = "auto"

#: Who the automatic pass is, as recorded on the finding and in the log.
AUTO_ACTOR = "auto-verify"

#: `triage_by` prefix for a verdict a validator reached, not a person.
#: How `auto_triage` tells its own earlier verdict (which it may refresh)
#: from a person's (which it must never touch).
VALIDATOR_TRIAGE_PREFIX = "validator:"

#: Live? -- the column's three answers, from the stored status. `pending`
#: and `not_run` are said as themselves: neither is a verdict.
_LIVE = {"valid": "yes", "invalid": "no", "undetermined": "unknown",
         "skipped": "unknown"}

#: A live key of one of these kinds is an account on a cloud, a source
#: host or a payment system: critical, not merely high. Matched on the
#: detector (titus rule id, e.g. `np.aws.1`) as a substring. Deliberately
#: short -- a keyword that over-matches would promote a read-only map key
#: to critical, and `high` is already "confirmed live".
CRITICAL_KINDS = ("aws", "azure", "gcp", "google-cloud", "google cloud",
                  "github", "gitlab",
                  "cloudflare", "digitalocean", "databricks", "heroku",
                  "stripe", "1password", "slack-admin", "okta")

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: The state words the crawl importer appends to a secret finding's
#: title (importers/crawl.py `_secrets`). Re-scoring replaces whichever
#: is there so the list does not say "(unvalidated)" beside a verdict.
_TITLE_STATES = (" (confirmed live)", " (found, not live)", " (unvalidated)")


class Refused(Exception):
    """A request this gate will not queue. `status` is the HTTP code."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def rescore(current: str, verdict: str, detector: str | None) -> str:
    """The severity a verdict implies. Unchanged when it implies nothing.

    valid   -> high, or critical for a cloud/admin kind -- and never
               LOWER than it already was (a scanner's critical stands).
    invalid -> low: found and published, still worth recording, not
               urgent. An `info` finding (public by design) stays info;
               a dead key is no reason to raise one.
    anything else (undetermined, skipped) -> unchanged: the validator
               said nothing, and moving severity on nothing is the
               failure the three-answer rule exists to prevent.
    """
    cur = (current or "info").lower()
    if verdict == "valid":
        # Both spellings: the stored rule id (`np.aws.1`) and its display
        # name (`AWS`, `Google Cloud`), so a kind matches whichever form
        # the row holds -- free-text spellings are stored canonical.
        det = f"{detector or ''} {canonical_detector(detector) or ''}".lower()
        want = "critical" if any(k in det for k in CRITICAL_KINDS) else "high"
        return cur if _SEV_RANK.get(cur, 0) >= _SEV_RANK[want] else want
    if verdict == "invalid":
        return cur if cur == "info" else "low"
    return cur


def retitle(title: str, verdict: str) -> str:
    """The title with its state suffix matching the verdict."""
    word = {"valid": " (confirmed live)",
            "invalid": " (found, not live)"}.get(verdict)
    if word is None:
        return title
    for s in _TITLE_STATES:
        if title.endswith(s):
            return (title[: -len(s)] + word)[:1000]
    return title


def contacted(sec: FindingSecret) -> list[str]:
    try:
        v = json.loads(sec.validation_contacted or "[]")
    except ValueError:
        return []
    return [str(x) for x in v] if isinstance(v, list) else []


def state_of(sec: FindingSecret | None) -> str | None:
    """The filter word for one finding: None when it is not a secret."""
    if sec is None:
        return None
    return sec.validation_status or NOT_RUN


def live_of(sec: FindingSecret | None) -> str | None:
    """yes | no | unknown | pending | not_run. None when not a secret."""
    st = state_of(sec)
    if st is None:
        return None
    return _LIVE.get(st, st)


def summary(sec: FindingSecret | None) -> dict | None:
    """What the API shows about a validation. Never the value."""
    if sec is None:
        return None
    return {"status": state_of(sec), "live": live_of(sec),
            # The one kind name (#541) and the scanner's own words for it.
            "type": canonical_detector(sec.detector),
            "detector_rule": sec.detector,
            "validator": sec.validator,
            "contacted": contacted(sec),
            "message": sec.validation_message,
            "validated_at": sec.validated_at,
            "requested_at": sec.validation_requested_at,
            "requested_by": sec.validation_requested_by}


async def _live_task(session: AsyncSession, project_id: int,
                     vuln_id: int) -> AgentTask | None:
    """A validation of this finding already queued or running, if any.

    Matched on the args text because the finding id is all they hold.
    The project filter keeps the scan to one engagement's few tasks of
    this kind.
    """
    rows = (await session.execute(
        select(AgentTask).where(
            AgentTask.project_id == project_id, AgentTask.kind == KIND,
            AgentTask.status.in_(("queued", "claimed", "running"))))).scalars()
    for t in rows:
        try:
            if int(json.loads(t.args or "{}").get("vuln_id") or 0) == vuln_id:
                return t
        except (ValueError, TypeError, AttributeError):
            continue
    return None


async def request(session: AsyncSession, *, vuln: Vuln, target: Target,
                  project: Project, user: User, confirm: bool,
                  source: str = "ui") -> dict:
    """Queue validation of one finding's credential. -> what happened.

    The caller has already checked visibility and the `user` role on the
    target. This checks everything about the ENGAGEMENT, records the
    authorisation, and queues. Raises `Refused`.
    """
    sec = (await session.execute(select(FindingSecret).where(
        FindingSecret.vuln_id == vuln.id))).scalar_one_or_none()
    if sec is None:
        raise Refused(404, "this finding has no stored credential to "
                           "validate")

    # The authorisation. The engagement's switch, or this operator
    # confirming this request -- never neither.
    roe_says = roe.secret_validation_refusal(project)
    if roe_says is not None and not confirm:
        raise Refused(403, roe_says + ". To validate this one finding "
                      "anyway, confirm that the client has permitted it "
                      "(`confirm: true`); the confirmation is recorded "
                      "against your name.")
    basis = BASIS_ROE if roe_says is None else BASIS_OPERATOR

    # Dates and technique ceiling, the same refusal every task gets.
    why = roe.refusal(project, KIND)
    if why is not None:
        raise Refused(403, f"a {KIND} task on {project.code} was refused: "
                           f"{why}")

    existing = await _live_task(session, project.id, vuln.id)
    if existing is not None:
        return {"vuln_id": vuln.id, "task_id": existing.id,
                "status": PENDING, "basis": basis, "already_queued": True}

    now = datetime.now(UTC)
    # The audit entry first, in the same transaction as the task: a
    # validation with no record of who allowed it must not exist.
    await audit.record(
        session, source, "finding.secret.validate.request", user=user,
        project_code=project.code,
        detail=(f"asked for the credential on finding {vuln.id} "
                f"({sec.detector or 'unknown detector'}) on "
                f"{target.host or target.id} to be validated against its "
                f"issuer; basis: "
                + ("the engagement's rules of engagement permit secret "
                   "validation" if basis == BASIS_ROE else
                   f"operator confirmation by {user.username} at "
                   f"{now.isoformat(timespec='seconds')}")))
    t = AgentTask(
        agent_id=None, project_id=project.id, requested_by=user.id,
        kind=KIND, import_as=None, priority=PRIORITY_HIGH, status="queued",
        # The finding id and the basis. No host, no URL, no detector, and
        # above all no value: the tasks list shows these args.
        args=json.dumps({"vuln_id": vuln.id, "basis": basis}))
    session.add(t)
    sec.validation_status = PENDING
    sec.validation_requested_at = now
    sec.validation_requested_by = user.username[:200]
    await record(session, target.id, "vuln",
                 f"secret validation requested: {vuln.title}"[:400],
                 detail=f"basis: {basis}", actor=user, source=source)
    await session.flush()
    return {"vuln_id": vuln.id, "task_id": t.id, "status": PENDING,
            "basis": basis, "already_queued": False}


def task_vuln_id(t: AgentTask) -> int | None:
    try:
        return int(json.loads(t.args or "{}").get("vuln_id") or 0) or None
    except (ValueError, TypeError, AttributeError):
        return None


def task_basis(t: AgentTask) -> str | None:
    try:
        return str(json.loads(t.args or "{}").get("basis") or "") or None
    except (ValueError, TypeError, AttributeError):
        return None


def release_refusal(project: Project | None, t: AgentTask) -> str | None:
    """Why the Ghost must NOT be handed the credential for this task.

    Re-checked at release, not only at queue time: the ROE switch can be
    turned off between the two, and a task queued under it must not run
    on the strength of a permission since withdrawn. An operator
    confirmation is carried in the args the queue gate wrote (the
    generic task routes refuse this kind, so nothing else writes them).
    """
    if project is None:
        return "no such engagement"
    basis = task_basis(t)
    if basis == BASIS_OPERATOR:
        return None
    if basis == BASIS_AUTO:
        # The automatic pass is not gated on `validate_secrets` (module
        # docstring). The engagement's dates and ceiling still are.
        return roe.refusal(project, KIND)
    if basis == BASIS_ROE:
        return roe.secret_validation_refusal(project)
    return "this validation task carries no authorisation"


async def _finding(session: AsyncSession, t: AgentTask
                   ) -> tuple[Vuln, Target, FindingSecret] | None:
    vid = task_vuln_id(t)
    v = (await session.get(Vuln, vid, execution_options=holding.SEE)
         if vid else None)
    if v is None:
        return None
    tg = await session.get(Target, v.target_id)
    # Same engagement as the task, or nothing: a task must never touch
    # another client's finding.
    if tg is None or tg.project_id != t.project_id:
        return None
    sec = (await session.execute(select(FindingSecret).where(
        FindingSecret.vuln_id == v.id))).scalar_one_or_none()
    if sec is None:
        return None
    return v, tg, sec


async def apply_result(session: AsyncSession, t: AgentTask,
                       actor: str) -> dict | None:
    """File a finished validation onto its finding. Caller commits."""
    found = await _finding(session, t)
    if found is None:
        return None
    v, tg, sec = found
    try:
        body = (json.loads(t.output or "{}") or {}).get("secret_validation") or {}
    except (ValueError, AttributeError):
        body = {}
    status = str(body.get("status") or "")
    if status not in VERDICTS:
        status = "undetermined"
    hosts = [str(h)[:255] for h in (body.get("contacted") or [])][:20]
    refused = [str(h)[:255] for h in (body.get("refused") or [])][:20]
    sec.validation_status = status
    sec.validator = (str(body.get("validator") or "") or None)
    if sec.validator:
        sec.validator = sec.validator[:128]
    sec.validation_contacted = json.dumps(hosts)
    sec.validation_message = (str(body.get("message") or "")[:500] or None)
    sec.validated_at = datetime.now(UTC)

    before = v.severity
    # Scored from the tool's own reading where there is one, so an
    # operator's override is not what the verdict rescales. Applied
    # through `scanner_says`: a severity a person set stands even against
    # a live verdict (#526) -- the verdict is on the timeline line below
    # and in `scanner_severity`, and the person can hand the severity
    # back to the tools (DELETE /api/vulns/{id}/severity) if it changes
    # their mind.
    scored = rescore(v.scanner_severity or v.severity, status, sec.detector)
    scanner_says(v, scored)
    v.title = retitle(v.title, status)

    line = (f"secret validation: {status}"
            + (f" by {sec.validator}" if sec.validator else "")
            + (f", contacting {', '.join(hosts)}" if hosts else "")
            + (f"; REFUSED dial to {', '.join(refused)}" if refused else ""))
    if before != v.severity:
        line += f"; severity {before} → {v.severity}"
    elif v.severity_source == SEVERITY_OPERATOR and scored != v.severity:
        line += (f"; would score {scored}, operator-set severity "
                 f"{v.severity} kept")
    if status == "valid":
        moved = auto_triage(v, sec.validator or "unnamed validator", hosts)
        if moved == "set":
            line += "; triage → true positive"
        elif moved == "kept":
            line += f"; triage {v.triage} kept (set by {v.triage_by or 'a person'})"
    await record(session, tg.id, "vuln", f"{v.title}: {line}"[:400],
                 detail=sec.validation_message, actor=actor, source="ghost")
    pr = await session.get(Project, t.project_id)
    await audit.record(
        session, "agent", "finding.secret.validate", username=actor,
        project_code=pr.code if pr else None,
        detail=(f"finding {v.id} ({sec.detector or 'unknown detector'}): "
                f"{line}")[:2000])
    return {"vuln_id": v.id, "status": status, "validator": sec.validator,
            "contacted": hosts, "severity": v.severity}


def _triaged_by_person(v: Vuln) -> bool:
    """True when a person has reached a verdict on this finding.

    `triage_by` names whoever last set it; a validator's name carries
    `VALIDATOR_TRIAGE_PREFIX`. A row with no `triage_by` but a verdict
    other than the default was triaged before who-and-when were recorded
    (#533) -- by a person, since no tool set triage then.
    """
    by = v.triage_by or ""
    # A validator's own, or the AI triage pass's (app/agent/triage.py): a
    # verdict from the issuer outranks a model's reading.
    if by.startswith((VALIDATOR_TRIAGE_PREFIX, "ai:")):
        return False
    if by:
        return True
    return (v.triage or "needs_investigating") != "needs_investigating"


def auto_triage(v: Vuln, validator: str, contacted: list[str],
                now: datetime | None = None) -> str:
    """A live verdict -> triage true positive, in the validator's name.

    -> "set" (moved or note refreshed), "same" (already said), or "kept"
    (a person's triage stands -- never overwritten, the #526 rule for
    severity applied to triage). Only ever called for `valid`: a dead
    key says nothing about whether the finding is a true positive (it
    was a real key once), so `invalid` leaves triage alone.
    """
    if _triaged_by_person(v):
        return "kept"
    note = (f"Automatically verified live by the allow-listed validator "
            f"{validator}"
            + (f" (contacted {', '.join(contacted)})" if contacted else "")
            + ": the issuer accepted the credential.")
    moved, noted = record_triage(
        v, "true_positive", note[:TRIAGE_NOTE_MAX],
        f"{VALIDATOR_TRIAGE_PREFIX}{validator}"[:128], now)
    return "set" if (moved or noted) else "same"


async def queue_auto(session: AsyncSession, *, vuln: Vuln, target: Target,
                     project: Project, sec: FindingSecret) -> int | None:
    """Queue the automatic check of one finding. -> task id, or None.

    Only `app/secretautoverify.py` calls this, and only for a finding
    whose detector `secretdetector.validation_rule` says the Ghost can
    validate. Not gated on `validate_secrets` (module docstring); gated
    on the engagement's dates and technique ceiling like every task.
    Caller commits.
    """
    if roe.refusal(project, KIND) is not None:
        return None
    if await _live_task(session, project.id, vuln.id) is not None:
        return None
    now = datetime.now(UTC)
    await audit.record(
        session, "agent", "finding.secret.validate.auto",
        username=AUTO_ACTOR, project_code=project.code,
        detail=(f"queued automatic verification of the credential on "
                f"finding {vuln.id} ({sec.detector or 'unknown detector'}) "
                f"on {target.host or target.id} against its issuer; basis: "
                f"automatic verification (not gated on the project's "
                f"validate_secrets switch)"))
    t = AgentTask(
        agent_id=None, project_id=project.id, requested_by=None,
        kind=KIND, import_as=None, priority=PRIORITY_HIGH, status="queued",
        args=json.dumps({"vuln_id": vuln.id, "basis": BASIS_AUTO}))
    session.add(t)
    sec.validation_status = PENDING
    sec.validation_requested_at = now
    sec.validation_requested_by = AUTO_ACTOR
    await session.flush()
    return t.id


def mark_no_validator(sec: FindingSecret) -> None:
    """Record, without a round trip, that nothing can check this kind.

    The same answer the Ghost gives (`skipped`), said by the server
    because it already knows: queueing a task only to hear "no permitted
    validator" would spend a Ghost slot and leave the finding reading
    "validating" meanwhile. Nothing was sent anywhere, so `contacted` is
    an empty list rather than unknown.
    """
    sec.validation_status = "skipped"
    sec.validator = None
    sec.validation_contacted = "[]"
    sec.validation_message = (
        f"no allow-listed validator for this kind of secret "
        f"({canonical_detector(sec.detector) or 'unknown detector'}); "
        f"nothing was sent")[:500]
    sec.validated_at = datetime.now(UTC)


async def apply_failure(session: AsyncSession, t: AgentTask) -> None:
    """A validation task that ended without a verdict. Caller commits.

    The finding must not sit at `pending` for ever: a task that failed
    or was cancelled answered nothing, and `undetermined` with the reason
    is what that is.
    """
    found = await _finding(session, t)
    if found is None:
        return
    _, _, sec = found
    if sec.validation_status != PENDING:
        return
    sec.validation_status = "undetermined"
    sec.validation_message = f"the validation task {t.status}: see the task"
    sec.validated_at = datetime.now(UTC)
