"""The test-account lifecycle, in one place both front doors call.

The API and the in-product agent are two front doors onto one product,
and the way they disagree is by each having a slightly different idea of
the same rule -- see the `_via` note in `app/agent/tools.py`, written
after eighteen tools ended up on one surface and not the other. So the
rules about a test account live here, and:

* `routers/credentials.py` calls these from the Credentials tab;
* `agent/tools.py` calls the SAME functions, so a model asking for a
  session gets exactly what the dialog would have got, refusals included.

Nothing in this module returns a secret except `redeem`, which is the
single audited path that hands a session to its named holder.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from . import audit, browserkinds, credseal, credsession
from .credsession import (
    STATE_AUTHENTICATED,
    STATE_NOT_AUTHENTICATED,
    STATE_UNKNOWN,
    Flow,
    FlowError,
)
from .models import (
    Agent,
    AgentTask,
    BrowserJob,
    Project,
    Target,
    TestAccount,
    TestAccountSecret,
    TestSession,
    TestSessionHandle,
    User,
)

#: How long a handle stays spendable. Short on purpose: the caller is
#: asking for a sign-in it is about to use, and a handle that outlives the
#: moment is a credential with a nicer name.
HANDLE_TTL = timedelta(minutes=10)

#: How long a session is offered before it is re-obtained. A session whose
#: cookies say they expire sooner than this is not offered at all -- the
#: point of renewal is to hand over something that will still work.
SERVE_WITHIN = timedelta(minutes=5)


class Refused(Exception):
    """A refusal with a sentence an operator or a model can act on.

    `status` is the HTTP code the router turns it into, so the tool reply
    and the API error carry the same number and the same words.
    """

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


# ------------------------------------------------------------ reading


def account_out(
    a: TestAccount,
    secrets_names: list[str],
    session: TestSession | None,
    *,
    has_trace: bool,
    has_signin_trace: bool,
    validation: str,
    validation_task_id: int | None,
    replay_active: bool,
) -> dict:
    """One account as every surface shows it. No value is ever included.

    `secrets_names` is the list of names the flow refers to and a value
    exists for -- which is what the UI needs to say "this account is
    missing `signup.password`" without being told what it is.
    """
    repeatable = False
    extracted = []
    if a.flow:
        try:
            flow = Flow.from_dict(a.flow)
            names = set(flow.secret_names())
            extracted = [name for name in secrets_names if name in names]
            if a.kind == "signin":
                flow.validate()
                repeatable = names.issubset(secrets_names)
        except (ValueError, TypeError, AttributeError):
            pass
    if a.retired_at is not None:
        readiness = "retired"
    elif repeatable:
        readiness = "runnable"
    elif has_signin_trace:
        readiness = "trace_only"
    elif a.kind == "signup" and (a.flow or a.signup_flow or has_trace):
        readiness = "signup_only"
    else:
        readiness = "unrecorded"
    return {
        "id": a.id,
        "label": a.label,
        "origin": a.origin,
        "kind": a.kind,
        "state": a.state,
        "state_detail": a.state_detail,
        "checked_at": _iso(a.checked_at),
        "retired_at": _iso(a.retired_at),
        "target_id": a.target_id,
        "recorded": bool(a.flow or a.signup_flow or has_trace),
        "has_trace": has_trace,
        "repeatable": repeatable,
        "can_renew": (
            readiness == "runnable"
            and validation in ("none", "passed")
            and not replay_active
            and credseal.key_available()
        ),
        "replay_active": replay_active,
        "readiness": readiness,
        "validation": validation,
        "validation_task_id": validation_task_id,
        "allow_invalid_tls": bool(a.allow_invalid_tls),
        "secrets": extracted,
        "session": (
            None
            if session is None
            else {
                "state": session.state,
                "obtained_at": _iso(session.obtained_at),
                "expires_at": _iso(session.expires_at),
            }
        ),
        "created_at": _iso(a.created_at),
    }


async def _account_traces(session: AsyncSession, account: TestAccount):
    return (
        await session.execute(
            select(BrowserJob.recording_kind, BrowserJob.replay_task_id).where(
                BrowserJob.project_id == account.project_id,
                BrowserJob.account_id == account.id,
                BrowserJob.kind == "record",
                BrowserJob.state == "done",
                BrowserJob.trace_sealed.is_not(None),
            )
        )
    ).all()


async def _account_validation(
    session: AsyncSession, account: TestAccount, traces=None
) -> tuple[str, int | None]:
    if account.kind != "signin" or not account.flow:
        return "none", None
    try:
        data = json.loads(account.flow)
    except ValueError:
        return "none", None
    if not isinstance(data, dict):
        return "none", None
    if "validation_task_id" in data:
        task_id = data["validation_task_id"]
    else:
        # Older derivations linked their task only from BrowserJob.
        if traces is None:
            traces = await _account_traces(session, account)
        latest = sorted(
            (
                job.replay_task_id
                for job in traces
                if job.recording_kind == "signin" and job.replay_task_id
            ),
            reverse=True,
        )
        task_id = None
        for previous_id in latest:
            task = await session.get(AgentTask, previous_id)
            if task and _task_args(task).get("candidate") is not True:
                task_id = previous_id
                break
        if task_id is None and account.candidate_task_id is not None:
            # An attempt may replace the recording's link, but it cannot
            # erase the verdict that belonged to an older active flow.
            older = (
                await session.execute(
                    select(AgentTask.id, AgentTask.args)
                    .where(
                        AgentTask.project_id == account.project_id,
                        AgentTask.kind == "browser_replay",
                        AgentTask.id < account.candidate_task_id,
                    )
                    .order_by(AgentTask.id.desc())
                )
            ).all()
            for previous in older:
                args = _task_args(previous)
                if (
                    args.get("account_id") == account.id
                    and args.get("force_fresh") is True
                    and args.get("candidate") is not True
                ):
                    task_id = previous.id
                    break
    if task_id is None:
        return "none", None
    if type(task_id) is int:
        task = await session.get(AgentTask, task_id)
        if task and task.project_id == account.project_id and task.kind == "browser_replay":
            args = _task_args(task)
            if args.get("account_id") == account.id and args.get("force_fresh") is True:
                return _validation_state(task), task.id
    return "unknown", None


async def account_view(session: AsyncSession, account: TestAccount) -> dict:
    jobs = await _account_traces(session, account)
    validation, task_id = await _account_validation(session, account, jobs)
    pending = (
        await session.get(AgentTask, account.candidate_task_id)
        if account.candidate_task_id
        else None
    )
    out = account_out(
        account,
        await secret_names(session, account.id),
        await live_session(session, account.id),
        has_trace=bool(jobs),
        has_signin_trace=any(job.recording_kind == "signin" for job in jobs),
        validation=validation,
        validation_task_id=task_id,
        replay_active=bool(await _active_replay(session, account)),
    )
    out["candidate_validation"] = _validation_state(pending)
    out["candidate_task_id"] = pending.id if pending else None
    return out


async def secret_names(session: AsyncSession, account_id: int) -> list[str]:
    rows = (
        (
            await session.execute(
                select(TestAccountSecret.name)
                .where(TestAccountSecret.account_id == account_id)
                .order_by(TestAccountSecret.name)
            )
        )
        .scalars()
        .all()
    )
    return list(rows)


async def live_session(session: AsyncSession, account_id: int) -> TestSession | None:
    """The most recent session worth offering, or None.

    "Worth offering" means `valid` and not about to expire. A session
    whose own cookies die inside `SERVE_WITHIN` is treated as absent, so a
    caller renews now rather than an hour into its work.
    """
    row = (
        await session.execute(
            select(TestSession)
            .where(TestSession.account_id == account_id, TestSession.state == "valid")
            .order_by(TestSession.obtained_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    if row.expires_at is not None and row.expires_at <= _now() + SERVE_WITHIN:
        return None
    return row


async def list_accounts(
    session: AsyncSession, project_id: int, search: str | None = None
) -> list[dict]:
    stmt = select(TestAccount).where(TestAccount.project_id == project_id)
    if search:
        like = f"%{search.strip().lower()}%"
        stmt = stmt.where(TestAccount.label.ilike(like) | TestAccount.origin.ilike(like))
    rows = (await session.execute(stmt.order_by(TestAccount.label))).scalars().all()
    return [await account_view(session, a) for a in rows]


# ------------------------------------------------------------- saving


def recording_id(value: object, field: str) -> int | None:
    if value is not None and (type(value) is not int or not 0 < value <= 2**31 - 1):
        raise Refused(422, f"{field} must be a positive integer")
    return value


async def save_recording(
    session: AsyncSession,
    pr: Project,
    user: User,
    *,
    label: str,
    origin: str,
    kind: str,
    flow: dict,
    values: dict[str, dict],
    target_id: int | None = None,
    account_id: int | None = None,
    allow_invalid_tls: bool | None = None,
) -> TestAccount:
    """Store a flow a live browser produced, with its values sealed.

    `values` is `{name: {"value": str, "origin": "supplied"|"minted"}}`,
    which is the ONLY place a plaintext value appears in this module and
    it is gone before the function returns. The caller is the recorder,
    which is the one thing that has just seen them.

    The flow is validated as a `RECORDED_LIVE` flow before anything is
    written, so a hand-authored recipe cannot be stored as a recording --
    that is the difference between this feature and a script editor, and
    it is enforced rather than documented.
    """
    if kind not in ("signup", "signin"):
        raise Refused(422, f"a flow is a signup or a signin, not {kind!r}")
    label, o, parsed = _validate_recording(label, origin, kind, flow, values)
    target_id = recording_id(target_id, "target_id")
    account_id = recording_id(account_id, "account_id")
    if target_id is not None:
        target = await session.get(Target, target_id)
        if target is None or target.project_id != pr.id:
            raise Refused(404, "no such target in this project")

    account = None
    if account_id is not None:
        account = await session.get(
            TestAccount, account_id, with_for_update=True, populate_existing=True
        )
        if account is None or account.project_id != pr.id:
            raise Refused(404, f"no test account {account_id} in {pr.code}")
        if account.origin != o or account.retired_at is not None:
            raise Refused(409, "the existing account is retired or belongs to another origin")
        await _no_active_replay(session, account)
    if account is None:
        account = TestAccount(
            project_id=pr.id, label=label, origin=o, kind=kind, target_id=target_id
        )
        session.add(account)
    else:
        account.label, account.origin, account.kind = label, o, kind
        account.target_id = target_id or account.target_id
    if allow_invalid_tls is not None:
        # The recording's own TLS decision travels with it: a signin recorded
        # through a self-signed certificate is useless if the account then
        # verifies it on the first replay. An operator restores verification
        # with PATCH /api/credentials/accounts/{id}/tls.
        account.allow_invalid_tls = bool(allow_invalid_tls)
    account.flow = json.dumps({**parsed.as_dict(), "validation_task_id": None})
    if kind == "signup":
        account.signup_flow = account.flow
    account.origins = json.dumps(parsed.origins)
    # Nothing has been replayed yet, so the honest state is "unrecorded"
    # even though the flow exists: the recording proved a human could sign
    # in, not that a replay can.
    for old in (
        (
            await session.execute(
                select(TestSession).where(
                    TestSession.account_id == account.id, TestSession.state == "valid"
                )
            )
        )
        .scalars()
        .all()
    ):
        old.state = "expired"
    account.state = "unrecorded"
    account.state_detail = "recorded; not yet replayed, so it has no verified session"
    account.checked_at = None
    account.retired_at = None
    await session.flush()

    await _replace_values(session, account, parsed, values)

    # A target's timeline is shared across projects, even if the target
    # is shared only later. Record account activity only in its own audit.
    await audit.record(
        session,
        "ui",
        "testaccount.record",
        user=user,
        project_code=pr.code,
        detail=f"{account.label} ({account.kind}) on {account.origin}: {len(parsed.steps)} step(s)",
    )
    return account


def _validate_recording(
    label, origin, kind, flow, values, *, old_label=None
) -> tuple[str, str, Flow]:
    if not isinstance(label, str) or "\x00" in label:
        raise Refused(422, "the account label must be text without NUL characters")
    label = label.strip()
    if len(label) > 200:
        raise Refused(422, "the account label is too long")
    if not label:
        raise Refused(422, "a test account needs a label somebody can recognise it by")
    o = credsession.origin_of(origin)
    if o is None:
        raise Refused(422, f"{origin!r} is not an http(s) origin")
    parsed = Flow.from_dict(flow)
    if parsed.recorded_by != credsession.RECORDED_LIVE:
        raise Refused(422, "only a live recording can be saved")
    from urllib.parse import unquote

    visible_metadata = unquote(
        json.dumps(parsed.as_dict(), ensure_ascii=False) + (label if label != old_label else "")
    )
    # A value that appears in the flow's own metadata or in the label would
    # be stored twice -- once sealed, once in the clear -- and `flow` is a
    # column list endpoints and tools read whole.
    for spec in values.values():
        if (
            isinstance(spec, dict)
            and isinstance(spec.get("value"), str)
            and len(spec["value"]) >= 4
            and spec["value"] in visible_metadata
        ):
            raise Refused(
                422,
                "a selected value appeared in recorded metadata; choose a different field or label",
            )
    try:
        parsed.validate(require_secrets=kind == "signin")
    except FlowError as e:
        raise Refused(422, str(e)) from e
    if parsed.origins != [o] or any(
        s.get("url") and credsession.origin_of(str(s["url"])) != o for s in parsed.steps
    ):
        raise Refused(422, "the recording includes an origin outside its account")
    accounted = set(parsed.secret_names())
    for name in accounted:
        if name not in values:
            raise Refused(
                422,
                f"the flow needs `{name}` and no value was captured "
                f"for it; a flow stored without its values can never "
                f"be replayed",
            )
    if not credseal.key_available():
        raise Refused(
            409,
            "no report blob key is configured, so those values would "
            "have to be stored in the clear. Set Site Config -> Report "
            "attachment encryption key, then try again. Nothing was "
            "stored.",
        )

    return label, o, parsed


async def _replace_values(
    session: AsyncSession, account: TestAccount, parsed: Flow, values: dict[str, dict]
) -> None:
    existing = {
        r.name: r
        for r in (
            await session.execute(
                select(TestAccountSecret).where(TestAccountSecret.account_id == account.id)
            )
        )
        .scalars()
        .all()
    }
    accounted = set(parsed.secret_names())
    for name, spec in values.items():
        if name not in accounted:
            continue
        if not credsession.name_ok(name):
            raise Refused(422, f"{name!r} is not a name a flow may use")
        value = (spec or {}).get("value")
        if not isinstance(value, str) or not value:
            raise Refused(422, f"no value was captured for `{name}`")
        sealed, nonce, version = credseal.seal_value(account.id, name, value)
        row = existing.pop(name, None)
        if row is None:
            row = TestAccountSecret(account_id=account.id, name=name)
            session.add(row)
        row.sealed, row.nonce, row.key_version = sealed, nonce, version
        row.origin = spec.get("origin") or credsession.ORIGIN_SUPPLIED
        row.updated_at = _now()
    # A value no longer referenced by the flow is deleted rather than
    # kept: a password nothing uses is a credential nobody is looking
    # after.
    for gone in existing.values():
        await session.delete(gone)
    await session.flush()


async def save_native_recording(
    session: AsyncSession,
    pr: Project,
    user: User,
    *,
    label: str,
    origin: str,
    kind: str | None,
    target_id: int | None,
    account_id: int | None,
    allow_invalid_tls: bool,
) -> TestAccount:
    """Link the trace without changing an existing account's active sign-in.

    A native trace is evidence, not an authenticated flow. Keep the active
    version even when an operator captures an entirely different sign-in.
    Only a successful fresh replay can replace it.
    """
    if kind not in (None, "signup", "signin"):
        raise Refused(422, f"a recording is a signup or a signin, not {kind!r}")
    kind = kind or ("signup" if account_id is None else "signin")
    if not isinstance(label, str) or "\x00" in label:
        raise Refused(422, "the account label must be text without NUL characters")
    label = label.strip()
    if not label:
        raise Refused(422, "a test account needs a label somebody can recognise it by")
    if len(label) > 200:
        raise Refused(422, "the account label is too long")
    o = credsession.origin_of(origin)
    if o is None:
        raise Refused(422, f"{origin!r} is not an http(s) origin")
    target_id = recording_id(target_id, "target_id")
    account_id = recording_id(account_id, "account_id")
    if target_id is not None:
        target = await session.get(Target, target_id)
        if target is None or target.project_id != pr.id:
            raise Refused(404, "no such target in this project")
    account = None
    if account_id is not None:
        account = await session.get(
            TestAccount, account_id, with_for_update=True, populate_existing=True
        )
        if account is None or account.project_id != pr.id:
            raise Refused(404, f"no test account {account_id} in {pr.code}")
        if account.origin != o or account.retired_at is not None:
            raise Refused(409, "the existing account is retired or belongs to another origin")
        return account
    else:
        account = TestAccount(
            project_id=pr.id,
            label=label,
            origin=o,
            kind=kind,
            target_id=target_id,
            allow_invalid_tls=bool(allow_invalid_tls),
        )
        session.add(account)
    account.state = "unrecorded"
    account.state_detail = "recorded with a trace; no sign-in has been derived from it yet"
    account.checked_at = None
    await session.flush()
    await audit.record(
        session,
        audit.current_actor(),
        "testaccount.record",
        user=user,
        project_code=pr.code,
        detail=f"{account.label} ({account.kind}) on "
        f"{account.origin}: {kind} recording stored, "
        f"flow not derived",
    )
    return account


# ------------------------------------------------------------ replaying


def _task_args(task) -> dict:
    try:
        args = json.loads(task.args or "{}")
    except ValueError:
        return {}
    return args if isinstance(args, dict) else {}


async def _active_replay(session: AsyncSession, account: TestAccount) -> AgentTask | None:
    # Only queued/running browser tasks for this engagement, normally a
    # handful. Their args are JSON text, not a second account relation.
    rows = (
        await session.execute(
            select(AgentTask).where(
                AgentTask.project_id == account.project_id,
                AgentTask.kind == "browser_replay",
                AgentTask.status.in_(("queued", "claimed", "running")),
            )
        )
    ).scalars()
    for task in rows:
        if _task_args(task).get("account_id") == account.id:
            return task
    return None


async def _no_active_replay(session: AsyncSession, account: TestAccount) -> None:
    task = await _active_replay(session, account)
    if task:
        raise Refused(409, f"replay task {task.id} is already active for this account")


def _runnable_flow(account: TestAccount) -> Flow:
    try:
        flow = Flow.from_dict(account.flow)
        flow.validate()
        return flow
    except (ValueError, TypeError, AttributeError) as e:
        raise Refused(409, "the account's stored sign-in flow is not runnable") from e


async def request_replay(
    session: AsyncSession,
    pr: Project,
    user: User | None,
    account: TestAccount,
    *,
    agent: Agent | None,
    actor: str,
) -> Flow:
    """Decide whether this account may be replayed. -> its validated flow.

    The queueing itself is the caller's: this decides WHETHER it may
    happen and what the task is told, which is the part the two front
    doors must not answer differently.
    What the agent is told, and what it is not:

    * `url` -- so `scopegate.task_hosts` reads it and the scope gate rules
      on the application before any packet moves. A task whose only host
      is under a key the gate does not read is the bug `browserkinds`
      exists to prevent.
    * `step_count` -- so the runner can refuse a mismatched flow without
      being sent its content. **The steps are not in `args`**: they name
      secrets, and `args` is rendered in full by the tasks list.
    * The values arrive over the sealed session endpoint, at run time.

    A `signup` flow is refused here, not on the Ghost. Running a signup
    again creates a second account on a client's application; the row's
    kind is the record that it was spent, and no replay of it is queued.
    """
    # Two operators can ask at once. Serialize the decision and the caller's
    # task insertion so only one browser attempts this sign-in at a time.
    await session.refresh(account, with_for_update=True)
    if account.retired_at is not None:
        raise Refused(409, f"{account.label} was retired; it has no flow to run")
    if account.kind == "signup":
        raise Refused(
            409,
            f"{account.label} was created by a signup flow, which may "
            f"only run once. Sign in to it and record a signin flow to "
            f"make it renewable",
        )
    if not account.flow:
        raise Refused(
            409,
            "this account has no runnable sign-in flow; "
            "derive and validate a saved sign-in recording first",
        )
    flow = _runnable_flow(account)
    if not set(flow.secret_names()).issubset(await secret_names(session, account.id)):
        raise Refused(
            409,
            "the account's sign-in flow is missing recorded values; "
            "derive it again from its recording",
        )
    if not credseal.key_available():
        raise Refused(
            409,
            "no report blob key is configured, so the "
            "recorded values cannot be opened for a replay",
        )
    await _no_active_replay(session, account)
    validation, _ = await _account_validation(session, account)
    if validation not in ("none", "passed"):
        raise Refused(
            409,
            "fresh validation has not authenticated this sign-in; "
            "prepare and test the recording again before renewing",
        )
    # A session cookie's server-side expiry is not visible locally. The
    # assigned browser must verify the held jar and replay only on failure.
    # The caller builds the task; this returned the validated flow so the
    # step count it passes on came from the flow that will actually run.
    return flow


async def plan_for(session: AsyncSession, t: AgentTask, account: TestAccount) -> dict:
    """What the sealed plan carries for one replay task.

    Read HERE, under the account row lock, rather than at the runner from
    a value the task stored at queue time: the operator may have changed
    `allow_invalid_tls` between queueing and running, and the plan is the
    moment the decision is frozen. Two things ride with it and are read
    the same way:

    * `allow_invalid_tls` -- the account's setting, default verify.
    * `force_fresh` -- the trace-derived validation rule. A flow built
      from a trace has never run, so its first replay must NOT restore a
      held cookie jar: a restored jar that happens to work would report
      success for a flow nobody had exercised, which is the one thing a
      validation run must not do.
    """
    await session.refresh(account, with_for_update=True)
    try:
        args = json.loads(t.args or "{}")
    except ValueError:
        args = {}
    if not isinstance(args, dict):
        args = {}
    return {
        "allow_invalid_tls": bool(getattr(account, "allow_invalid_tls", False)),
        "force_fresh": args.get("force_fresh") is True,
    }


async def prepare_candidate(
    session: AsyncSession,
    pr: Project,
    job: BrowserJob,
    *,
    label,
    account_id,
    steps,
    account_names,
    auto: bool,
):
    """Validate evidence and select the account under lock; don't edit its active version."""
    from . import deriveflow, recordertrace

    if job.state != "done" or job.recording_kind == "signup":
        raise Refused(
            409, "preparation requires a saved sign-in recording; signup cannot be replayed"
        )
    try:
        doc = recordertrace.open_document(job)
    except recordertrace.TraceError as e:
        raise Refused(404, str(e)) from e
    if job.account_id is not None and account_id not in (None, job.account_id):
        raise Refused(422, "use the account linked to this recording")
    account_id = recording_id(
        account_id if account_id is not None else job.account_id, "account_id"
    )
    account = await _account_in(session, pr, account_id) if account_id is not None else None
    if account is not None:
        if account.origin != job.origin:
            raise Refused(409, "the existing account belongs to another origin")
        await _no_active_replay(session, account)
        if label is None:
            label = account.label
    if label is None:
        raise Refused(422, "a recording without a linked account needs a label")
    if auto:
        steps = deriveflow.propose_signin(doc, origin=job.origin)
    flow, plain = deriveflow.flow_from_trace(
        doc, steps, origin=job.origin, account_names=account_names, auto=auto
    )
    values = {
        name: {"value": value, "origin": credsession.ORIGIN_SUPPLIED}
        for name, value in plain.items()
    }
    label, origin, parsed = _validate_recording(
        label, job.origin, "signin", flow, values, old_label=account.label if account else None
    )
    if account is None:
        account = TestAccount(
            project_id=pr.id,
            label=label,
            origin=origin,
            kind="signin",
            state="unrecorded",
            allow_invalid_tls=bool(job.allow_invalid_tls),
        )
        session.add(account)
        await session.flush()
    return account, parsed, {"flow": parsed.as_dict(), "values": values, "label": label}


def clear_candidate(account: TestAccount) -> None:
    # Keep the task link for history; erase the temporary secrets.
    account.candidate_sealed = account.candidate_nonce = account.candidate_key_version = None


async def promote_candidate(
    session: AsyncSession, account: TestAccount, t: AgentTask, candidate: dict
) -> None:
    """Apply only after sealed authentication proof, in the same transaction as the session."""
    if account.kind == "signup" and not account.signup_flow:
        account.signup_flow = account.flow
    flow = Flow.from_dict(candidate["flow"])
    account.kind = "signin"
    account.label = candidate["label"]
    account.flow = json.dumps({**flow.as_dict(), "validation_task_id": t.id})
    account.origins = json.dumps(flow.origins)
    await _replace_values(session, account, flow, candidate["values"])


async def discard_task_candidate(session: AsyncSession, task: AgentTask) -> None:
    if _task_args(task).get("candidate") is not True:
        return
    # Task transitions serialize with the sealed decision. Do not wipe a
    # newer proposal if a late result arrives for an older task.
    account = (
        await session.execute(
            select(TestAccount).where(TestAccount.candidate_task_id == task.id).with_for_update()
        )
    ).scalar_one_or_none()
    if account is not None:
        clear_candidate(account)


async def _account_in(session: AsyncSession, pr: Project, account_id: int | None) -> TestAccount:
    account = await session.get(
        TestAccount, account_id or 0, with_for_update=True, populate_existing=True
    )
    if account is None or account.project_id != pr.id:
        raise Refused(404, f"no test account {account_id} in {pr.code}")
    if account.retired_at is not None:
        raise Refused(409, f"{account.label} is retired")
    return account


async def record_result(
    session: AsyncSession,
    account: TestAccount,
    *,
    state: str,
    detail: str,
    agent_id: int | None,
    cookies: list[dict] | None = None,
) -> TestSession | None:
    """File what a replay found. -> the session, when one was obtained.

    The three states are `credsession`'s, and **only `authenticated`
    produces a session**: an `unknown` result is a replay that did not
    settle, and storing its cookies would hand an agent something nobody
    verified. The account's own state carries the reason either way, so
    "it stopped working on Tuesday" is answerable from the row.
    """
    if state == STATE_AUTHENTICATED and not cookies:
        state = STATE_UNKNOWN
        detail = "the replay reported an authenticated page with no cookies to keep"
    account.state = state
    account.state_detail = (detail or "")[:1000]
    account.checked_at = _now()
    account.last_agent_id = agent_id
    if state != STATE_AUTHENTICATED:
        for old in (
            (
                await session.execute(
                    select(TestSession).where(
                        TestSession.account_id == account.id, TestSession.state == "valid"
                    )
                )
            )
            .scalars()
            .all()
        ):
            old.state = "expired"
        await session.flush()
        return None
    # One live session per account: the previous one is superseded, and
    # keeping it would leave a second cookie set that still works, which
    # is one more thing to revoke.
    for old in (
        (
            await session.execute(
                select(TestSession).where(
                    TestSession.account_id == account.id, TestSession.state == "valid"
                )
            )
        )
        .scalars()
        .all()
    ):
        old.state = "expired"
    row = TestSession(
        account_id=account.id,
        project_id=account.project_id,
        sealed=b"",
        state="valid",
        agent_id=agent_id,
        obtained_at=_now(),
    )
    session.add(row)
    await session.flush()
    sealed, nonce, version = credseal.seal_session(row.id, cookies)
    row.sealed, row.nonce, row.key_version = sealed, nonce, version
    row.expires_at = _earliest_expiry(cookies)
    await session.flush()
    return row


def _earliest_expiry(cookies: list[dict]) -> datetime | None:
    """The soonest any cookie dies, or None when none says.

    None means "session cookies", which is not "valid forever": it is the
    application's way of saying it did not write an expiry, and the browser
    drops them when it closes. Treated as unknown rather than infinite.
    """
    best: datetime | None = None
    for c in cookies:
        exp = c.get("expires")
        if not isinstance(exp, (int, float)) or exp <= 0:
            continue
        d = datetime.fromtimestamp(float(exp), UTC)
        if best is None or d < best:
            best = d
    return best


# -------------------------------------------------------------- handles


async def issue_handle(
    session: AsyncSession,
    s: TestSession,
    *,
    agent_id: int | None,
    project_id: int,
    user_id: int | None = None,
) -> dict:
    if project_id != s.project_id or (agent_id is None) == (user_id is None):
        raise Refused(403, "a session grant needs exactly one project-scoped holder")
    if agent_id is not None:
        agent = await session.get(Agent, agent_id)
        if agent is None or agent.project_id != project_id or agent.status == "disabled":
            raise Refused(403, "no such active Ghost on this project")
    token = secrets.token_urlsafe(32)
    session.add(
        TestSessionHandle(
            session_id=s.id,
            agent_id=agent_id,
            user_id=user_id,
            project_id=project_id,
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            expires_at=_now() + HANDLE_TTL,
        )
    )
    await session.flush()
    return {
        "handle": token,
        "account_id": s.account_id,
        "expires_in": int(HANDLE_TTL.total_seconds()),
    }


async def redeem(
    session: AsyncSession,
    project_id: int,
    handle: str,
    *,
    agent_id: int | None,
    holder: str,
    user_id: int | None = None,
    origin: str | None = None,
    account_id: int | None = None,
) -> dict:
    token_hash = hashlib.sha256(handle.encode()).hexdigest()
    permit = (
        await session.execute(
            select(TestSessionHandle)
            .where(
                TestSessionHandle.token_hash == token_hash,
                TestSessionHandle.project_id == project_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if permit is None:
        raise Refused(404, "no such session handle")
    if permit.agent_id != agent_id or permit.user_id != user_id:
        raise Refused(403, "the session grant belongs to another holder")
    if permit.expires_at <= _now() or permit.redeemed_at is not None:
        raise Refused(410, "this session grant expired or was spent")
    s = await session.get(TestSession, permit.session_id)
    if (
        s is None
        or s.project_id != project_id
        or s.state != "valid"
        or (s.expires_at is not None and s.expires_at <= _now())
    ):
        raise Refused(409, "this session is no longer valid")
    if account_id is not None and s.account_id != account_id:
        raise Refused(403, "this session grant belongs to another account")
    account_origin = await _account_origin(session, s)
    if origin is None or credsession.origin_of(origin) != account_origin:
        raise Refused(403, "this session grant belongs to another origin")
    cookies = credseal.open_session(s) if agent_id is not None else None
    permit.redeemed_at = _now()
    await audit.record(
        session,
        "ui" if agent_id is None else "ghost",
        "testaccount.session.redeem",
        username=holder[:120],
        detail=f"spent grant for session {s.id} on account {s.account_id}",
    )
    await session.flush()
    if agent_id is None:
        return {"account_id": s.account_id, "origin": account_origin}
    return {"cookies": cookies, "origin": account_origin}


async def _account_origin(session: AsyncSession, s: TestSession) -> str:
    a = await session.get(TestAccount, s.account_id)
    return a.origin if a else ""


# ------------------------------------------------------------ TLS setting


async def set_allow_invalid_tls(
    session: AsyncSession, pr: Project, user: User, account: TestAccount, *, allow_invalid_tls: bool
) -> TestAccount:
    """Turn TLS verification off for ONE origin, or back on. -> the row.

    Per account rather than per installation: a test application with a
    self-signed certificate is the reason this exists, and switching
    verification off everywhere to reach one of them is the mistake this
    avoids. The account lock is taken, so an operator cannot change it
    while a replay of the same account is being planned against the old
    value -- and `request_replay` reads it under the same lock, into the
    sealed plan, so a replay that has already started cannot have its
    verification setting changed under it. Its setting is the one in its
    plan.

    Stored as a plain boolean: this is a decision, not a secret. It is
    audited because "we stopped checking certificates for that app" is
    something a reviewer should be able to find without diffing rows.
    """
    if type(allow_invalid_tls) is not bool:
        raise Refused(422, "allow_invalid_tls must be true or false")
    await session.refresh(account, with_for_update=True)
    if account.project_id != pr.id:
        raise Refused(404, f"no test account {account.id} in {pr.code}")
    was = bool(account.allow_invalid_tls)
    account.allow_invalid_tls = allow_invalid_tls
    await session.flush()
    if was != allow_invalid_tls:
        await audit.record(
            session,
            audit.current_actor(),
            "testaccount.tls",
            user=user,
            project_code=pr.code,
            detail=f"{account.label} ({account.origin}): certificate "
            f"verification {'DISABLED' if allow_invalid_tls else 'restored'}",
        )
    return account


# ------------------------------------------------- native recorder traces
#
# A trace is stored on the BrowserJob that recorded it, sealed
# (`recordertrace`). Everything below reads or writes that document, and
# every rule about what may be DERIVED from one lives in `deriveflow`.


def recording_out(
    job: BrowserJob,
    account: TestAccount | None,
    replay: AgentTask | None = None,
    *,
    has_trace: bool | None = None,
) -> dict:
    """One recording as the list and the tools show it. Never the trace."""
    validation = _validation_state(replay)
    return {
        "id": job.id,
        "origin": job.origin,
        "kind": job.recording_kind or ("signup" if not job.account_id else "signin"),
        "state": job.state,
        "started_at": _iso(job.created_at),
        "closed_at": _iso(job.closed_at),
        "requested_by": job.requested_by,
        "account_id": job.account_id,
        "account_label": account.label if account else None,
        "has_trace": bool(job.trace_sealed) if has_trace is None else has_trace,
        "trace_events": job.trace_events,
        "trace_bytes": job.trace_bytes,
        "trace_dropped": job.trace_dropped,
        "trace_at": _iso(job.trace_at),
        "allow_invalid_tls": bool(job.allow_invalid_tls),
        "validation": validation,
        "validation_detail": _validation_detail(replay, validation),
        "replay_task_id": replay.id if replay else None,
    }


def _validation_state(t: AgentTask | None) -> str:
    """Where a derived flow stands. FIVE answers, because they are different.

    * `none` -- no fresh replay was requested.
    * `pending` -- queued, claimed or running; nothing is known yet.
    * `passed` -- the fresh run reported `authenticated`.
    * `failed` -- the fresh run reported `not_authenticated`: the application
      answered, and it said no. That is the only state that may claim the
      flow does not work.
    * `unknown` -- a terminal task that did not settle either way: `unknown`
      from the run itself (a one-time code the replay stopped for, an
      ambiguous page), a Ghost failure, a cancelled or requeued task, or an
      output nobody can read. `recordertrace` and `credsession` both treat
      "could not determine" as its own answer; collapsing it into `failed`
      here would blame the flow for a run that never reached a verdict.

    `replay_task_id` on the recording is what a reader follows for the
    reason either way.
    """
    if t is None:
        return "none"
    if _task_args(t).get("candidate") is True:
        if t.browser_validation_state == STATE_AUTHENTICATED:
            return "passed"
        if t.browser_validation_state == STATE_NOT_AUTHENTICATED:
            return "failed"
        if t.browser_validation_state == STATE_UNKNOWN:
            return "unknown"
        return "pending" if t.status in ("queued", "claimed", "running") else "unknown"
    if t.status in ("queued", "claimed", "running"):
        return "pending"
    if t.status != "done":
        # failed, cancelled, interrupted, requeued: the run did not finish,
        # which is not an answer about the account.
        return "unknown"
    try:
        got = json.loads(t.output or "null")
    except ValueError:
        return "unknown"
    if not isinstance(got, dict):
        return "unknown"
    state = got.get("state")
    if state == STATE_AUTHENTICATED:
        return "passed"
    if state == STATE_NOT_AUTHENTICATED:
        return "failed"
    return "unknown"


def _validation_detail(t: AgentTask | None, validation: str) -> str | None:
    if t is None or validation in ("none", "pending", "passed"):
        return None
    # Task output is not metadata. Reuse the agent-facing facts projection
    # and only publish fixed diagnoses or a vetted HTTP status number.
    result = browserkinds.agent_result(t.output) if t.status == "done" else None
    facts = (result or {}).get("facts", {})
    if facts.get("mfa"):
        return "The application asked for MFA or a one-time code."
    if facts.get("error"):
        return facts["error"]
    if facts.get("status") in (401, 403):
        return f"The application denied access (HTTP {facts['status']})."
    if facts.get("password_field"):
        return "The application still showed a password field."
    if facts.get("positive") is False:
        return "The expected signed-in marker was not observed."
    if facts.get("session_cookie") is False:
        return "The browser did not find a session cookie."
    return (
        "The replay did not authenticate the account."
        if validation == "failed"
        else "The replay did not establish whether the account authenticated."
    )


async def recording_validation(session: AsyncSession, job: BrowserJob) -> AgentTask | None:
    """The fresh replay this recording's derived flow queued, if any.

    Found by the link the derivation wrote (`BrowserJob.replay_task_id`),
    whose args also carry `recording_id` -- so a re-derivation replaces the
    link rather than accumulating guesses, and a reader can confirm the task
    on the row really is about this recording.
    """
    if not job.replay_task_id:
        return None
    return await session.get(AgentTask, job.replay_task_id)


async def list_recordings(
    session: AsyncSession,
    project_id: int,
    search: str | None = None,
    limit: int = 100,
    *,
    account_id: int | None = None,
    offset: int = 0,
) -> dict:
    """Metadata, newest first; an account's history contains saved jobs only."""
    stmt = (
        select(BrowserJob, BrowserJob.trace_sealed.is_not(None))
        .options(defer(BrowserJob.trace_sealed))
        .where(BrowserJob.project_id == project_id, BrowserJob.kind == "record")
    )
    if account_id is not None:
        stmt = stmt.where(BrowserJob.account_id == account_id, BrowserJob.state == "done")
    if search:
        like = f"%{search.strip().lower()}%"
        stmt = stmt.where(BrowserJob.origin.ilike(like, escape="\\"))
    limit = max(1, min(limit, 200))
    rows = (
        await session.execute(stmt.order_by(BrowserJob.id.desc()).offset(offset).limit(limit + 1))
    ).all()
    next_offset = offset + limit if len(rows) > limit else None
    rows = rows[:limit]
    accounts: dict[int, TestAccount] = {}
    ids = {j.account_id for j, _ in rows if j.account_id}
    if ids:
        accounts = {
            a.id: a
            for a in (
                await session.execute(
                    select(TestAccount).where(
                        TestAccount.project_id == project_id, TestAccount.id.in_(ids)
                    )
                )
            )
            .scalars()
            .all()
        }
    items = []
    for j, has_trace in rows:
        items.append(
            recording_out(
                j,
                accounts.get(j.account_id or 0),
                await recording_validation(session, j),
                has_trace=has_trace,
            )
        )
    return {
        "items": items,
        "returned": len(items),
        "offset": offset,
        "limit": limit,
        "next_offset": next_offset,
    }


async def get_recording(
    session: AsyncSession, pr: Project, job_id: int, actor: str
) -> tuple[BrowserJob, dict]:
    """One recording WITH its trace. -> (job, document).

    The caller has already decided the caller may see it (the route checks
    `user`; the agent tool checks its own role and scope). This reads the
    sealed document and audits the read: a full trace holds field values
    from a client's application, so "who opened it" has to stay
    answerable.
    """
    from . import recordertrace

    try:
        job_id = recording_id(job_id, "recording_id")
    except Refused as e:
        raise e
    job = (
        await session.execute(
            select(BrowserJob)
            .where(
                BrowserJob.id == job_id, BrowserJob.project_id == pr.id, BrowserJob.kind == "record"
            )
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    # Any recording with a stored trace is readable: an operator who closed
    # the dialog mid-recording still left the trace, and the flow can be
    # derived from it. A recording with no trace says so by its own
    # refusal ("this recording has no trace").
    if job is None or job.project_id != pr.id or job.kind != "record":
        raise Refused(404, f"no recording {job_id} on {pr.code}")
    try:
        doc = recordertrace.open_document(job)
    except recordertrace.TraceError as e:
        raise Refused(404, str(e)) from e
    await audit.record(
        session,
        audit.current_actor(),
        "testaccount.trace.read",
        username=actor[:120],
        project_code=pr.code,
        detail=f"read the trace of recording {job.id} "
        f"({job.origin}, {len(doc.get('events') or [])} event(s))",
    )
    return job, doc


async def save_trace(
    session: AsyncSession,
    job: BrowserJob,
    *,
    events: list[dict],
    facts: dict,
    cookies: list[dict],
    dropped: int = 0,
) -> None:
    """Seal the browser’s completed trace in the recording save transaction."""
    from . import recordertrace

    if job.trace_sealed:
        return
    kind = job.recording_kind or ("signup" if not job.account_id else "signin")
    doc = recordertrace.document(
        origin=job.origin,
        kind=kind,
        events=events,
        dropped=dropped,
        facts=facts,
        cookies=cookies,
        at=_now(),
    )
    doc, cut = recordertrace.trim(doc)
    sealed, nonce, version = recordertrace.seal_document(job.id, doc)
    job.trace_sealed, job.trace_nonce, job.trace_key_version = sealed, nonce, version
    job.trace_events, job.trace_bytes = len(doc.get("events") or []), recordertrace.size(doc)
    job.trace_dropped, job.trace_at = cut, _now()
