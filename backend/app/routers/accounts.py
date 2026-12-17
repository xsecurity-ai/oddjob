"""Provisioned test accounts: the Credentials tab, and the replay's agent.

Two front doors onto one product, and neither of them rules on anything:
every decision about whether a recording may be stored, whether a replay
may be queued, what a handle may be spent for and what a page's facts
mean lives in `app/credaccounts.py` and `app/credsession.py`. This module
authenticates, scopes, writes the two rows a decision results in (a
`BrowserJob` for the recorder, an `AgentTask` for the replay) and turns a
`Refused` into the same sentence with its own status code.

`app/agent/tools.py` calls the same functions for the in-product agent,
which is the whole reason the rules are not here: two front doors that
each keep their own copy of a rule are two products that disagree.

# Why the recorder is a job row and the replay is a task

A recording is a person driving a browser for as long as they take, over
the Ghost's shell tunnel (`app/livedrive.py`, `app/livebrowser.py`). It is
not one-shot, so it is not an `AgentTask`; the `BrowserJob` row is what
the dialog polls and what carries the owner token that stops a second
operator driving somebody else's browser.

A replay is one run that reports, so it IS an `AgentTask` -- and it gets
the queue's scope gate and the engagement's technique ceiling for free,
which is the reason `_assert_task_in_scope` is called here rather than a
second version of it being written. What the task carries is `url`,
`account_id` and `step_count`, never a step and never a value: `args` is
a column the task list renders in full.

# The flow is fetched one step at a time, sealed

`GET /api/ghosts/tasks/{id}/session/{n}` is `task_secret`'s shape for a
recorded flow. Everything about it is deliberate:

* the task must have been assigned to THIS agent, which is what makes an
  agent key worth less than an agent key plus a task;
* the task must still be live, so a stale queue entry is not a standing
  grant;
* the step goes back sealed, and bound to the nonce of the request that
  asked for it (the existing sealed agent channel), so a captured reply is not a
  captured password;
* every read is audited, so "who could have seen this value" stays
  answerable.

# Status codes

`credaccounts.Refused` carries the status its own surface shows, so the
tool reply and the API error say the same thing. Nothing is invented
here: a refusal this module has to make up is a refusal that belongs in
`credaccounts` instead.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, credaccounts, credseal, credsession, deriveflow
from ..db import get_session
from ..events import broker
from ..models import (
    Agent,
    AgentTask,
    BrowserJob,
    Project,
    TestAccount,
    TestAccountSecret,
    TestSession,
    TestSessionHandle,
    User,
)
from ..security import get_current_user, require_project
from ..taskqueue import PRIORITY_NORMAL
from .agents import _assert_task_in_scope, agent_from_key

router = APIRouter(prefix="/api/credentials/accounts", tags=["credentials"])

#: The agent-facing half. A SECOND router rather than a route on the one
#: above, because the prefix differs: `/api/ghosts/tasks/{id}/plan` is
#: what the Ghost calls (ghost/internal/client/client.go), and it cannot
#: be spelled under `/api/credentials/accounts`. `main.py` registers it
#: next to `agents.router`.
#:
#: Its paths do not collide with `routers/agents.py`: that router has
#: `/tasks/{task_id}/secret` and `/tasks/{task_id}/result`, and this adds
#: `/tasks/{task_id}/plan` and `/tasks/{task_id}/session/{n}`.
task_router = APIRouter(prefix="/api/ghosts/tasks", tags=["agents"])


def _now() -> datetime:
    return datetime.now(UTC)


# ------------------------------------------------------------- refusals


def _refused(exc: credaccounts.Refused) -> HTTPException:
    """A service-layer refusal as the HTTP error it names.

    The status is the service layer's, never invented here: the tool
    reply and this error give the same number and the same sentence,
    because both come from `credaccounts.Refused`.
    """
    return HTTPException(exc.status, exc.detail)


async def _account(session: AsyncSession, account_id: int, pr: Project) -> TestAccount:
    try:
        credaccounts.recording_id(account_id, "account_id")
    except credaccounts.Refused as e:
        raise _refused(e) from e
    a = await session.get(TestAccount, account_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, f"no test account {account_id} in {pr.code}")
    return a


# --------------------------------------------------------------- reading


@router.get("", response_model=list[dict])
async def list_accounts(
    q: str | None = Query(None, description="label or origin contains"),
    pr: Project = Depends(require_project("readonly")),
    session: AsyncSession = Depends(get_session),
):
    """Every test account on the project. Never a value.

    `secrets` is the NAMES a value exists for, which is what lets the tab
    say "this account is missing `signup.password`" without being told
    what is in it -- see `credaccounts.account_out`.
    """
    return await credaccounts.list_accounts(session, pr.id, q)


# ------------------------------------------------------------- recording


@router.post("/record")
async def start_recording(
    body: dict,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Open a recording: one job row, one job-scoped owner token.

    The token is returned ONCE, here, and only its sha256 is stored (see
    `BrowserJob.owner_token_hash` and `livedrive._serve`): it is what
    stops a second operator attaching to somebody else's live browser,
    not a credential the server ever needs back.

    Three things are refused BEFORE a row exists, because each of them
    means the browser could not be opened and a row would be a promise
    the tab then has to break:

    * no blob key -- the recording's values would have to be stored in
      the clear at save time, and finding that out after an operator has
      typed a password into a browser is finding it out too late;
    * not an http(s) URL -- there is no browser for anything else;
    * no Ghost that could run one -- an online-and-enabled Ghost on this
      project, because a browser lives on the Ghost and nowhere else.
    """
    raw_origin = body.get("origin")
    origin = credsession.origin_of(raw_origin) if isinstance(raw_origin, str) else None
    if origin is None or len(origin) > 400 or "\x00" in raw_origin:
        raise HTTPException(
            422, "the application must be an http(s) origin without user information"
        )
    kind = body.get("kind", "signup")
    if kind not in ("signup", "signin"):
        raise HTTPException(422, "kind is `signup` or `signin`")
    label = body.get("label", "")
    if label is None:
        label = ""
    if not isinstance(label, str) or "\x00" in label or len(label) > 200:
        raise HTTPException(422, "label must be text of at most 200 characters without NUL")
    # Strictly boolean. `1`, `"true"` and `[]` are refused rather than
    # coerced: this one field decides whether a client's certificate is
    # checked, and "the caller meant to say false" is not a thing a truthy
    # value can be read as safely.
    allow_invalid_tls = body.get("allow_invalid_tls", False)
    if type(allow_invalid_tls) is not bool:
        raise HTTPException(422, "allow_invalid_tls must be true or false")
    try:
        account_id = credaccounts.recording_id(body.get("account_id"), "account_id")
        credaccounts.recording_id(body.get("target_id"), "target_id")
    except credaccounts.Refused as e:
        raise _refused(e) from e
    if not credseal.key_available():
        raise HTTPException(
            409,
            "no report blob key is configured, so the values this "
            "recording captures would have to be stored in the clear. "
            "Set Site Config -> Report attachment encryption key, then "
            "record. Nothing was started.",
        )
    await _assert_task_in_scope(session, pr, "browser_record", {"url": origin})
    ghost = await _recorder_ghost(session, pr)
    if ghost is None:
        raise HTTPException(
            409,
            f"no Ghost on {pr.code} could run a browser: one has to be "
            f"online (a heartbeat in the last ten minutes) and not "
            f"disabled. A recording drives Chromium on a Ghost, so "
            f"there is nothing to record against until one is up -- see "
            f"Project -> Ghosts.",
        )

    if account_id is not None:
        # A `signin` recording for an existing SIGNUP account is permitted
        # and is the reason the recorder exists: the signup created the
        # account once, and the repeatable sign-in is recorded separately.
        # The signup's own recording stays `kind=signup` and is never
        # derivable; this one becomes the account's runnable flow.
        account = await _account(session, account_id, pr)
        if account.retired_at is not None:
            raise HTTPException(409, "the account is retired")
        if account.origin != origin:
            raise HTTPException(403, "the account belongs to another origin")
        if body.get("allow_invalid_tls") is None:
            # Recording a sign-in for an existing account inherits the
            # account's own TLS decision unless the caller says otherwise:
            # the operator already made it, and a recording that quietly
            # verified a certificate the account's replays do not is the
            # case where the recording succeeds and the replay cannot.
            allow_invalid_tls = bool(account.allow_invalid_tls)
    token = secrets.token_urlsafe(32)
    job = BrowserJob(
        project_id=pr.id,
        agent_id=ghost.id,
        requested_by=user.id,
        kind="record",
        state="starting",
        origin=origin,
        account_id=account_id,
        recording_kind=kind,
        allow_invalid_tls=allow_invalid_tls,
        note=(label or None),
        owner_token_hash=hashlib.sha256(token.encode()).hexdigest(),
    )
    session.add(job)
    await session.flush()
    await audit.record(
        session,
        "ui",
        "testaccount.record.start",
        user=user,
        project_code=pr.code,
        detail=f"{kind} recording job {job.id} on {origin} "
        f"via ghost {ghost.name!r}"
        + (" with certificate verification DISABLED" if allow_invalid_tls else ""),
    )
    await session.commit()
    await broker.publish("credentials", action="record", project=pr.code)
    # The path `app/livedrive.py` answers, spelled here so the dialog does
    # not have to keep a second copy of it. Quoted: the token is
    # url-safe but the origin and code are free text.
    ws_path = f"/api/credentials/live?project={quote(pr.code)}&job={job.id}"
    desktop_ws_path = (
        f"/api/credentials/desktop?project={quote(pr.code)}&job={job.id}&viewer=desktop"
    )
    return {
        "job": job.id,
        "token": token,
        "origin": origin,
        "agent_id": ghost.id,
        "kind": kind,
        "label": label,
        "allow_invalid_tls": allow_invalid_tls,
        "ws_path": ws_path,
        "desktop_ws_path": desktop_ws_path,
    }


async def _recorder_ghost(session: AsyncSession, pr: Project) -> Agent | None:
    """A Ghost on this project that could open a browser right now.

    Enabled, enrolled for sealed traffic and seen recently. The live
    tunnel may reconnect after the row has been created.
    """
    return (
        await session.execute(
            select(Agent)
            .where(
                Agent.project_id == pr.id,
                Agent.status != "disabled",
                Agent.kex_public_key.is_not(None),
                Agent.last_seen.is_not(None),
                Agent.last_seen >= _now() - timedelta(minutes=10),
            )
            .order_by(Agent.last_seen.desc(), Agent.priority, Agent.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


# -------------------------------------------------------------- sessions
#
#: FastAPI matches in declaration order, so the literal path below has to
#: be declared BEFORE any `/{account_id}/...` pattern: otherwise "session"
#: is read as an account id, the int conversion fails, and a URL the server
#: clearly understands answers 422. CLAUDE.md records this shape for
#: `/ghosts/tasks/resources`.
@router.post("/session/redeem")
async def redeem_session(
    body: dict,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Spend a user grant by asking a scoped Ghost to verify/use the session.

    This route never returns cookies. Only a live assigned Ghost may
    receive them over its sealed channel.

    Refused for a handle in another project (404, a fact about what the
    caller may see), for a holder who is not the one it was issued to,
    for an expired lease and for one already spent. The last two are the
    same refusal on purpose.
    """
    if body.get("origin") is not None and not isinstance(body["origin"], str):
        raise HTTPException(422, "origin must be an http(s) origin")
    try:
        out = await credaccounts.redeem(
            session,
            pr.id,
            str(body.get("handle") or ""),
            agent_id=None,
            user_id=user.id,
            holder=user.username,
            origin=body.get("origin"),
        )
    except credaccounts.Refused as e:
        raise _refused(e) from e
    return await renew_session(
        out["account_id"],
        agent_id=body.get("agent_id"),
        visit_path=body.get("visit_path"),
        user=user,
        pr=pr,
        session=session,
    )


# ---------------------------------------------------------------- replay


async def _queue_replay(
    session: AsyncSession,
    pr: Project,
    user: User,
    account: TestAccount,
    flow,
    *,
    agent_id: int | None,
    visit_path: str | None,
    force_fresh: bool = False,
    recording_id: int | None = None,
    candidate: bool = False,
) -> AgentTask:
    """Insert the replay task for a flow that has already been validated.

    One place, called by `renew_session` and by the trace-derived flow's
    validation, so the arguments a Ghost is given cannot drift between them.
    `force_fresh` and `recording_id` are what make a derivation's replay
    honest: the runner must not restore a held cookie jar (a restored jar
    that happened to work would report success for a flow nobody ran), and
    the recording it came from is named so its own row can say how far the
    validation got.
    """
    # Dispatch needs to scope the origin, not expose a recorded URL's
    # private path/query or the requested protected page in task metadata.
    args: dict = {"url": account.origin, "account_id": account.id, "step_count": len(flow.steps)}
    if force_fresh:
        args["force_fresh"] = True
    if recording_id is not None:
        args["recording_id"] = recording_id
    if candidate:
        args["candidate"] = True
    # The same call the pooled create in routers/agents.py makes, in the
    # same order: scope first, then the kind's own argument defaults.
    await _assert_task_in_scope(session, pr, "browser_replay", args)
    if agent_id is not None:
        ghost = await session.get(Agent, agent_id)
        if ghost is None or ghost.project_id != pr.id or ghost.status == "disabled":
            raise HTTPException(404, "no such active Ghost on this project")
    t = AgentTask(
        agent_id=agent_id,
        project_id=pr.id,
        requested_by=user.id,
        kind="browser_replay",
        args=json.dumps(args),
        browser_visit_path=visit_path,
        import_as=None,
        priority=PRIORITY_NORMAL,
        status="queued",
    )
    session.add(t)
    await session.flush()
    return t


@router.post("/{account_id}/renew")
async def renew_session(
    account_id: int,
    agent_id: int | None = Query(None),
    visit_path: str | None = Query(None),
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Queue a replay of the recorded sign-in. -> task id and the account.

    `credaccounts.request_replay` decides whether it may happen at all
    (retired, never recorded, a spent signup, an unopenable flow, a
    session that is still live) and returns the validated flow; the step
    count passed to the task therefore came from the flow that will run.

    `_assert_task_in_scope` is the queue's own gate, reused rather than
    reimplemented: the engagement's dates, its technique ceiling and the
    scope allowlist all rule on the URL before any packet moves. Its
    refusal is raised unchanged, because editing the scope list fixes one
    and nothing fixes an expired engagement.
    """
    account = await _account(session, account_id, pr)
    try:
        credaccounts.recording_id(agent_id, "agent_id")
    except credaccounts.Refused as e:
        raise _refused(e) from e
    if visit_path is not None and not _visit_path_ok(visit_path):
        raise HTTPException(
            422,
            "visit_path must be a plain absolute path on the account origin, "
            "without query, fragment, credentials or dot segments",
        )
    try:
        flow = await credaccounts.request_replay(
            session, pr, user, account, agent=None, actor=user.username
        )
    except credaccounts.Refused as e:
        raise _refused(e) from e

    t = await _queue_replay(
        session, pr, user, account, flow, agent_id=agent_id, visit_path=visit_path
    )
    await audit.record(
        session,
        audit.current_actor(),
        "testaccount.renew",
        user=user,
        project_code=pr.code,
        detail=f"queued replay {t.id} of {account.label} "
        f"({len(flow.steps)} step(s)) at "
        f"{account.origin}",
    )
    await session.commit()
    await broker.publish("agents", action="task", project=pr.code)
    return {"task_id": t.id, "account": await credaccounts.account_view(session, account)}


def _visit_path_ok(value: object) -> bool:
    # Never give a URL parser a chance to reinterpret an authority, query,
    # escaped separator, userinfo or backslash as a different destination.
    return (
        isinstance(value, str)
        and len(value) <= 512
        and re.fullmatch(r"/[A-Za-z0-9._~/-]*", value) is not None
        and "//" not in value
        and all(part not in (".", "..") for part in value.split("/"))
    )


def _start_url(account: TestAccount, flow: credsession.Flow) -> str:
    """Where the replay begins: the flow's own start, else its first goto.

    A flow's `start_url` is written when the recorder is pointed at a
    page that is not where the steps begin (a deep link, say). Falling
    back to the account's origin keeps `args["url"]` an http(s) URL for
    the scope gate even for a flow whose first step is a `fill`.
    """
    if flow.start_url and credsession.origin_of(flow.start_url):
        return flow.start_url
    for s in flow.steps:
        if s.get("kind") == "goto" and credsession.origin_of(str(s.get("url") or "")):
            return str(s["url"])
    return account.origin


# ---------------------------------------------- the account's session


@router.post("/recordings/{recording_id}/review")
async def review_signin(
    recording_id: int,
    response: Response,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Read-only review with the configured agent; never submit to the application."""
    from .. import credreview

    try:
        job_id = credaccounts.recording_id(recording_id, "recording_id")
    except credaccounts.Refused as e:
        raise _refused(e) from e
    job = (
        await session.execute(
            select(BrowserJob).where(
                BrowserJob.id == job_id, BrowserJob.project_id == pr.id, BrowserJob.kind == "record"
            )
        )
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(404, "no such recording in this project")
    await audit.record(
        session,
        audit.current_actor(),
        "testaccount.trace.review",
        user=user,
        project_code=pr.code,
        detail=f"requested agent review of recording {job.id}",
        commit=True,
    )
    out = await credreview.review(session, pr, job, user_id=user.id)
    response.headers["Cache-Control"] = "no-store"
    return out


@router.post("/recordings/{recording_id}/signin")
async def save_signin_flow(
    recording_id: int,
    body: dict,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Queue the same fresh validation for explicit and deterministic trace references.

    A current active flow, its values and its held session are not replaced
    by this transaction. Only an authenticated sealed fresh result can do that.
    """
    if not getattr(body, "get", None):
        raise HTTPException(422, "a body is required")
    auto = body.get("auto", False)
    if type(auto) is not bool:
        raise HTTPException(422, "auto must be a boolean")
    if auto and ("steps" in body or "account_names" in body):
        raise HTTPException(
            422, "automatic derivation cannot be combined with explicit trace steps or names"
        )
    label = body.get("label")
    account_id = body.get("account_id")
    steps = body.get("steps")
    account_names = body.get("account_names") or {}
    if not isinstance(account_names, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in account_names.items()
    ):
        raise HTTPException(422, "account_names must be an object of name -> trace field")
    try:
        # A correctable refusal must not expire the actor or project in an
        # in-product agent session that may immediately try another tool.
        async with session.begin_nested():
            job = (
                await session.execute(
                    select(BrowserJob)
                    .where(
                        BrowserJob.id == credaccounts.recording_id(recording_id, "recording_id"),
                        BrowserJob.project_id == pr.id,
                        BrowserJob.kind == "record",
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if job is None:
                raise HTTPException(404, f"no recording {recording_id} in {pr.code}")
            account, flow, candidate = await credaccounts.prepare_candidate(
                session,
                pr,
                job,
                label=label,
                account_id=account_id,
                steps=steps,
                account_names=account_names,
                auto=auto,
            )
            t = await _queue_replay(
                session,
                pr,
                user,
                account,
                flow,
                agent_id=None,
                visit_path=None,
                force_fresh=True,
                recording_id=job.id,
                candidate=True,
            )
            (account.candidate_sealed, account.candidate_nonce, account.candidate_key_version) = (
                credseal.seal_candidate(account.id, t.id, candidate)
            )
            account.candidate_task_id = t.id
            job.replay_task_id = t.id
            job.account_id = account.id
            await audit.record(
                session,
                audit.current_actor(),
                "testaccount.flow.derive",
                user=user,
                project_code=pr.code,
                detail=f"{'automatically derived' if auto else 'derived'} "
                f"{len(flow.steps)} step(s) from "
                f"recording {job.id} into {account.label}; "
                f"fresh validation queued as task {t.id}",
            )
    except credaccounts.Refused as e:
        raise _refused(e) from e
    except (credsession.FlowError, deriveflow.DeriveError) as e:
        raise HTTPException(422, str(e)) from e
    except credseal.SealedStoreError as e:
        raise HTTPException(409, str(e)) from e
    await session.commit()
    await broker.publish("credentials", action="account", project=pr.code)
    await broker.publish("agents", action="task", project=pr.code)
    return {
        "task_id": t.id,
        "account": await credaccounts.account_view(session, account),
        "validation": "pending",
        "detail": (
            "the proposed flow is staged and a fresh-browser replay is "
            "queued with force_fresh. It is not known to work "
            "until that task reports; read ghost_task_status for "
            f"task {t.id}."
        ),
        "recording_id": job.id,
    }


@router.post("/{account_id}/session")
async def open_session(
    account_id: int,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """A handle for a live session, or the reason there is none.

    A handle, never cookies. Both issue and redemption require `user`;
    redemption requests an origin-scoped verification by a Ghost.

    No live session is a 200 with `session: null` and the account's own
    state and reason: "valid until Tuesday" and "nobody has verified
    this" are both answers, and an error would blur them.
    """
    account = await _account(session, account_id, pr)
    if account.retired_at is not None:
        raise HTTPException(409, f"{account.label} is retired")
    s = await credaccounts.live_session(session, account.id)
    if s is None:
        return {"session": None, "state": account.state, "detail": account.state_detail}
    handle = await credaccounts.issue_handle(
        session, s, agent_id=None, user_id=user.id, project_id=pr.id
    )
    await session.commit()
    return {
        "session": {
            **handle,
            "state": s.state,
            "obtained_at": s.obtained_at.isoformat() if s.obtained_at else None,
            "expires_at": s.expires_at.isoformat() if s.expires_at else None,
        },
        "origin": account.origin,
        "account": {"id": account.id, "label": account.label},
    }


@router.patch("/{account_id}/tls")
async def set_account_tls(
    account_id: int,
    body: dict,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Turn certificate verification off for ONE account's origin, or back on.

    A narrow route on purpose -- one boolean, one account, `user` on its
    own project -- because this is the only setting in the product that
    decides whether a client's certificate is checked, and a general
    account PATCH would make it one field among many that somebody could
    set by accident.

    The account lock is taken by `credaccounts.set_allow_invalid_tls`, the
    same lock `request_replay` holds while it reads the setting into the
    sealed plan: a replay that has started keeps the value it was planned
    with, and a queued one is planned after this commits. A change
    therefore cannot land between a task being planned and its browser
    opening.

    Answers with the account's metadata, so a caller sees what it changed
    without a second read.
    """
    if "allow_invalid_tls" not in body:
        raise HTTPException(422, "allow_invalid_tls is required (true or false)")
    account = await _account(session, account_id, pr)
    try:
        await credaccounts.set_allow_invalid_tls(
            session, pr, user, account, allow_invalid_tls=body["allow_invalid_tls"]
        )
    except credaccounts.Refused as e:
        await session.rollback()
        raise _refused(e) from e
    await session.commit()
    await broker.publish("credentials", action="tls", project=pr.code)
    return await credaccounts.account_view(session, account)


# ------------------------------------------------------------ recordings
#
# The native trace a recording's browser observed. Listed as metadata
# everywhere (it is a client application's traffic, so the list says how
# much there is, not what), and read whole only by the route below and by
# the agent tools -- both of which require `user` and both of which audit
# the read.


@router.get("/recordings", response_model=dict)
async def list_recordings(
    q: str | None = Query(None, description="origin contains"),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    account_id: int | None = Query(None, ge=1, le=2**31 - 1),
    pr: Project = Depends(require_project("readonly")),
    session: AsyncSession = Depends(get_session),
):
    """Recordings on this engagement, newest first. Metadata only, no trace."""
    if account_id is not None:
        await _account(session, account_id, pr)
    return await credaccounts.list_recordings(
        session, pr.id, q, limit, account_id=account_id, offset=offset
    )


@router.get("/recordings/{recording_id}", response_model=dict)
async def get_recording(
    recording_id: int,
    response: Response,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """One recording WITH the trace its browser observed.

    `user`, not `readonly`: the trace holds field values, request bodies
    and page text from a client's application, and a readonly grant is
    meant to be handed out more freely than a sign-in. The read is
    audited whether it succeeds or not.
    """
    try:
        job, doc = await credaccounts.get_recording(session, pr, recording_id, actor=user.username)
        account = await session.get(TestAccount, job.account_id) if job.account_id else None
        out = {
            **credaccounts.recording_out(
                job, account, await credaccounts.recording_validation(session, job)
            ),
            "trace": doc,
        }
    except credaccounts.Refused as e:
        await session.rollback()
        raise _refused(e) from e
    await session.commit()
    response.headers["Cache-Control"] = "no-store"
    return out


@router.post("/{account_id}/retire")
async def retire_account(
    account_id: int,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("user")),
    session: AsyncSession = Depends(get_session),
):
    """Withdraw an account: no replays, no sessions, history kept.

    `retired_at` is what does the work -- `request_replay` and
    `live_session` both read it -- so retiring is one column and the
    sessions are expired to match rather than deleted, because "this
    session existed and we killed it" is what somebody will want to know.
    """
    account = await _account(session, account_id, pr)
    await session.refresh(account, with_for_update=True)
    credaccounts.clear_candidate(account)
    if account.retired_at is None:
        account.retired_at = _now()
    live = (
        (
            await session.execute(
                select(TestSession).where(
                    TestSession.account_id == account.id, TestSession.state == "valid"
                )
            )
        )
        .scalars()
        .all()
    )
    for s in live:
        s.state = "expired"
    # Handles issued for those sessions die with them, so a handle quoted
    # into a conversation is not honoured after the account is withdrawn.
    if live:
        ids = [s.id for s in live]
        for h in (
            (
                await session.execute(
                    select(TestSessionHandle).where(TestSessionHandle.session_id.in_(ids))
                )
            )
            .scalars()
            .all()
        ):
            h.expires_at = min(h.expires_at, _now())
    await session.flush()
    await audit.record(
        session,
        "ui",
        "testaccount.retire",
        user=user,
        project_code=pr.code,
        detail=f"{account.label} retired; {len(live)} session(s) expired",
    )
    await session.commit()
    await broker.publish("credentials", action="retire", project=pr.code)
    return await credaccounts.account_view(session, account)


@router.delete("/{account_id}", status_code=204)
async def delete_account(
    account_id: int,
    user: User = Depends(get_current_user),
    pr: Project = Depends(require_project("admin")),
    session: AsyncSession = Depends(get_session),
):
    """Remove an account and everything sealed under it.

    Admin, not `user`: the secrets and sessions cascade with this row,
    and destroying sealed material is not an edit to a row. Retiring keeps
    the account's history; there is no restore action.
    """
    account = await _account(session, account_id, pr)
    label = account.label
    # BrowserJob history may outlive the account's FK. Strip its encrypted
    # bytes and envelope so an old recording URL cannot reveal its trace.
    # Match the same lock order as capture and preparation (job, then account).
    linked = BrowserJob.project_id == pr.id, BrowserJob.account_id == account.id
    await session.execute(
        select(BrowserJob.id).where(*linked).order_by(BrowserJob.id).with_for_update()
    )
    await session.refresh(account, with_for_update=True)
    await session.execute(
        update(BrowserJob)
        .where(*linked)
        .values(trace_sealed=None, trace_nonce=None, trace_key_version=None)
    )
    await session.delete(account)
    await audit.record(
        session,
        "ui",
        "testaccount.delete",
        user=user,
        project_code=pr.code,
        detail=f"deleted test account {label!r} and its sealed values and sessions",
    )
    await session.commit()
    await broker.publish("credentials", action="delete", project=pr.code)


# ============================================================ agent-facing
#
# Two routes, the `task_secret` shape. `agent_from_key` is the agent's own
# identity, so holding an agent key is never enough on its own: the task
# has to have been ASSIGNED to that agent, which is what the server (not
# the agent) decided.


@task_router.get("/{task_id}/plan", response_model=dict)
async def replay_plan(
    task_id: int,
    request: Request,
    a: Agent = Depends(agent_from_key),
    session: AsyncSession = Depends(get_session),
):
    """Sealed metadata and a holder-bound grant, never a fill value."""
    if not getattr(request.state, "sealed_body", None):
        raise HTTPException(403, "a sealed browser request is required")
    t = await _live_replay(session, task_id, a)
    args = _args(t)
    account, flow, _ = await _replay_account(session, t)
    settings = await credaccounts.plan_for(session, t, account)
    held = None
    if not settings["force_fresh"]:
        # A fresh validation is what proves a derived flow: restoring a jar
        # that happened to still work would report success for a sign-in
        # nobody ran, which is the one thing it must not do.
        held = await credaccounts.live_session(session, account.id)
    grant = None
    if held is not None:
        grant = await credaccounts.issue_handle(
            session, held, agent_id=a.id, project_id=t.project_id
        )
    await audit.record(
        session,
        "ghost",
        "testaccount.plan",
        username=f"ghost:{a.name}",
        project_code=await _code(session, t.project_id),
        commit=True,
        detail=f"ghost {a.name!r} read the plan for replay task {t.id}",
    )
    return {
        "url": _start_url(account, flow),
        "account_id": account.id,
        "step_count": len(flow.steps),
        "steps": flow.steps,
        "grant": grant and grant["handle"],
        "visit_path": t.browser_visit_path or args.get("visit_path"),
        "force_fresh": settings["force_fresh"],
        "allow_invalid_tls": settings["allow_invalid_tls"],
    }


@task_router.get("/{task_id}/session/{n}", response_model=None)
async def replay_step(
    task_id: int,
    n: int,
    request: Request,
    a: Agent = Depends(agent_from_key),
    session: AsyncSession = Depends(get_session),
):
    """One step of a replay's flow, with its value, sealed.

    **This is the second route in the product that hands material to a
    Ghost**, and every narrowing `task_secret` has applies. What is extra
    here is the seal provided by the agent-channel middleware.

    `value` is the plaintext ONLY for a `fill` whose `secret` names a
    sealed value, and it is opened here rather than sent in a list
    because a `fill` step is the one place a replay has to type
    something. A step that names a secret we hold no value for is refused
    outright: a replay that types nothing and reports "not authenticated"
    blames the account for our own missing value.
    """
    if not getattr(request.state, "sealed_body", None):
        raise HTTPException(403, "a sealed browser request is required")
    t = await _live_replay(session, task_id, a)
    account, flow, candidate = await _replay_account(session, t)
    if n < 0 or n >= len(flow.steps):
        raise HTTPException(404, f"that flow has no step {n}; it has {len(flow.steps)}")
    step = flow.steps[n]
    out = {
        "kind": step.get("kind") or "",
        # `url` for a `goto`. Omitted at first, and the replay then
        # refused to leave the app at step 1 because it was asked to
        # navigate to the empty string -- a step missing the one field
        # that makes it a step, reported as "outside this account's
        # application", which reads as a scope refusal and is not.
        "url": str(step.get("url") or ""),
        "selector": str(step.get("selector") or ""),
        "value": "",
        "expect": str(step.get("expect") or ""),
        "name": str(step.get("name") or ""),
        "from": str(step.get("from") or ""),
        "ms": step.get("ms") if isinstance(step.get("ms"), int) else 0,
        "secret": str(step.get("secret") or ""),
    }
    if out["kind"] == "fill" and out["secret"]:
        if candidate is not None:
            spec = candidate["values"].get(out["secret"])
            if spec is None:
                raise HTTPException(409, "the staged sign-in has no value for this step")
            out["value"] = spec["value"]
        else:
            row = (
                await session.execute(
                    select(TestAccountSecret).where(
                        TestAccountSecret.account_id == account.id,
                        TestAccountSecret.name == out["secret"],
                    )
                )
            ).scalar_one_or_none()
            if row is None:
                raise HTTPException(404, "the active sign-in has no value for this step")
            try:
                out["value"] = credseal.open_value(row)
            except credseal.SealedStoreError as e:
                await audit.record(
                    session,
                    "ghost",
                    "testaccount.session.step",
                    username=f"ghost:{a.name}",
                    project_code=await _code(session, t.project_id),
                    detail=f"value could not be opened for replay task {t.id}, step {n}",
                    commit=True,
                )
                raise HTTPException(409, str(e)) from e

    await audit.record(
        session,
        "ghost",
        "testaccount.session.step",
        username=f"ghost:{a.name}",
        project_code=await _code(session, t.project_id),
        commit=True,
        detail=(
            f"ghost {a.name!r} read step {n} ({out['kind']}"
            + (f" of `{out['secret']}`" if out["secret"] else "")
            + f") of replay task {t.id}; "
            + ("a value was opened" if out["value"] else "no value")
        ),
    )
    return out


async def _live_replay(session: AsyncSession, task_id: int, a: Agent) -> AgentTask:
    """The task, if it is this agent's live replay. 404 like task_secret.

    The wording mirrors `task_secret` on purpose: an agent told "no such
    task for this agent" cannot tell an id from another engagement from
    an id that never existed, and does not need to.
    """
    t = await session.get(AgentTask, task_id, with_for_update=True, populate_existing=True)
    if not a.kex_public_key:
        raise HTTPException(403, "browser credentials require a sealed Ghost channel")
    if t is None or t.agent_id != a.id or t.project_id != a.project_id:
        raise HTTPException(404, "no such task for this agent")
    if t.kind != "browser_replay":
        raise HTTPException(404, "that task has no recorded flow")
    if t.status not in ("running", "claim", "claimed") or t.cancel_requested_at is not None:
        raise HTTPException(
            409, "that replay is no longer live, so its flow is no longer fetchable"
        )
    return t


def _args(t: AgentTask) -> dict:
    try:
        got = json.loads(t.args or "{}")
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


async def _code(session: AsyncSession, project_id: int) -> str | None:
    pr = await session.get(Project, project_id)
    return pr.code if pr else None


async def _replay_account(
    session: AsyncSession, t: AgentTask
) -> tuple[TestAccount, credsession.Flow, dict | None]:
    args = _args(t)
    account = await session.get(
        TestAccount, int(args.get("account_id") or 0), with_for_update=True, populate_existing=True
    )
    if account is None or account.project_id != t.project_id or account.retired_at is not None:
        raise HTTPException(404, "no live account for this task")
    if credsession.origin_of(str(args.get("url") or "")) != account.origin:
        raise HTTPException(403, "the task does not name this sign-in origin")
    candidate = None
    if args.get("candidate") is True:
        try:
            candidate = credseal.open_candidate(account, t.id)
        except credseal.SealedStoreError as e:
            raise HTTPException(409, str(e)) from e
    elif account.kind != "signin":
        raise HTTPException(403, "the task does not name a repeatable sign-in")
    try:
        flow = credsession.Flow.from_dict(
            candidate["flow"] if candidate is not None else account.flow
        )
    except credsession.FlowError as e:
        raise HTTPException(409, "the task's stored flow is not runnable") from e
    if len(flow.steps) != args.get("step_count"):
        raise HTTPException(409, "the account flow changed after this task was queued")
    return account, flow, candidate


@task_router.post("/{task_id}/browser-session")
async def browser_session(
    task_id: int,
    body: dict,
    request: Request,
    a: Agent = Depends(agent_from_key),
    session: AsyncSession = Depends(get_session),
):
    """Material goes only through the sealed channel, never a task result/spool."""
    t = await _live_replay(session, task_id, a)
    if not getattr(request.state, "sealed_body", None):
        raise HTTPException(403, "a sealed browser-session request is required")
    account, _, candidate = await _replay_account(session, t)
    if body.get("action") == "redeem":
        if _args(t).get("force_fresh") is True:
            raise HTTPException(409, "a fresh validation cannot use a held session")
        try:
            out = await credaccounts.redeem(
                session,
                t.project_id,
                str(body.get("handle") or ""),
                agent_id=a.id,
                holder=f"ghost:{a.id}",
                origin=account.origin,
                account_id=account.id,
            )
        except credaccounts.Refused as e:
            raise _refused(e) from e
        await session.commit()
        return out
    if body.get("action") != "file":
        raise HTTPException(422, "unknown session operation")
    facts = credsession.AuthFacts.from_dict(body.get("facts"))
    if facts.origin != account.origin:
        raise HTTPException(403, "browser facts belong to another origin")
    # Sealed transport authenticates the Ghost, but a page can still have
    # influenced older runners' strings. Never file a private page URL.
    if facts.final_url:
        facts.final_url = credsession.origin_of(str(facts.final_url))
    if facts.error:
        from ..browserkinds import _replay_error

        _, facts.error = _replay_error({"error": facts.error, "origin": account.origin}, None)
    state, reason = credsession.judge(facts)
    cookies = body.get("cookies") or []
    if not isinstance(cookies, list) or len(cookies) > 100:
        raise HTTPException(422, "invalid cookie jar")
    if state == credsession.STATE_AUTHENTICATED and not cookies:
        state = credsession.STATE_UNKNOWN
        reason = "the browser reported an authenticated page with no cookies to keep"
    held = None
    if candidate is not None:
        if state == credsession.STATE_AUTHENTICATED:
            await credaccounts.promote_candidate(session, account, t, candidate)
        t.browser_validation_state = state
        credaccounts.clear_candidate(account)
    if candidate is None or state == credsession.STATE_AUTHENTICATED:
        held = await credaccounts.record_result(
            session,
            account,
            state=state,
            detail=reason,
            agent_id=a.id,
            cookies=cookies if state == credsession.STATE_AUTHENTICATED else None,
        )
        state = account.state
    await session.commit()
    await broker.publish(
        "credentials", action="session", project=await _code(session, t.project_id)
    )
    return {"state": state, "session_id": held.id if held else None}
