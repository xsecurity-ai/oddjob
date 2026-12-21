"""Operator-driven browser sessions (feat-11) -- the inert lifecycle slice.

    GET    /api/browser-sessions?project=CODE        this project's sessions
    POST   /api/browser-sessions?project=CODE        register one (parked)
    GET    /api/browser-sessions/{id}?project=CODE    one session's state
    DELETE /api/browser-sessions/{id}?project=CODE    tear it down

A browser session exists to clear the one thing automation cannot on an
authenticated target -- a human challenge (OTP, CAPTCHA, 2FA, SSO) -- and
then keep testing the authenticated session. It is the interactive,
stateful sibling of `replay` (`routers/web.py`): replay sends one
hand-crafted request from a ghost; a browser session holds a live,
cookie-bearing browser on a ghost and records what it produces.

**This slice is INERT.** It registers a session against a host the project
already has, parks it in `requested`, lists it, and tears it down -- with
scope (the host must be a target), the engagement's rules of engagement
(window + technique ceiling, via the `browser` kind), the caller's role on
the host, and an audit entry all enforced. It attaches NO browser: no
ghost, no CDP, no screencast, no operator lock, no agent verb API. Those
are later slices, gated on feat-03 (the approval gate) and feat-10 (the
egress guard) being in place -- see the ticket. The capture path is NOT
defined here: when a live session records, it will POST to feat-05 Part A's
`/api/traffic/ingest` sink with `identity = "capture:<identity>"`, reusing
the one capture path rather than forking a second.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, roe
from ..db import get_session
from ..hosts import InvalidHost, validate_host
from ..models import BrowserSession, Project, Target, User
from ..schemas import BrowserSessionIn, BrowserSessionOut
from ..security import (
    assert_role_for_target,
    get_current_user,
    require_project,
)
from ..targetshare import in_project

router = APIRouter(prefix="/api/browser-sessions", tags=["browser-sessions"])


def _out(bs: BrowserSession, *, project_code: str, host: str | None) -> BrowserSessionOut:
    return BrowserSessionOut(
        id=bs.id,
        project_code=project_code,
        host=host,
        identity=bs.identity,
        state=bs.state,
        opened_by=bs.opened_by_name,
        agent_id=bs.agent_id,
        lock_holder_id=bs.lock_holder_id,
        lock_expires_at=bs.lock_expires_at,
        last_at=bs.last_at,
        created_at=bs.created_at,
    )


async def _load(session: AsyncSession, pr: Project, sid: int) -> tuple[BrowserSession, str | None]:
    """One session in THIS project, with its host. 404 otherwise.

    Scoped by `project_id` so an id from another engagement is a miss,
    not another client's session leaking across the boundary.
    """
    row = (
        await session.execute(
            select(BrowserSession, Target.host)
            .join(Target, Target.id == BrowserSession.target_id, isouter=True)
            .where(BrowserSession.id == sid, BrowserSession.project_id == pr.id)
        )
    ).first()
    if row is None:
        raise HTTPException(404, "no such browser session in this project")
    return row[0], row[1]


@router.get("", response_model=list[BrowserSessionOut])
async def list_sessions(
    project: str = Query(...),
    pr: Project = Depends(require_project("readonly")),
    session: AsyncSession = Depends(get_session),
):
    """This project's browser sessions, newest activity first."""
    rows = (
        await session.execute(
            select(BrowserSession, Target.host)
            .join(Target, Target.id == BrowserSession.target_id, isouter=True)
            .where(BrowserSession.project_id == pr.id)
            .order_by(BrowserSession.last_at.desc().nullslast(), BrowserSession.id.desc())
        )
    ).all()
    return [_out(bs, project_code=pr.code, host=host) for bs, host in rows]


@router.post("", response_model=BrowserSessionOut, status_code=201)
async def open_session(
    body: BrowserSessionIn,
    project: str = Query(...),
    pr: Project = Depends(require_project("user")),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Register a browser session against a host the project already has.

    Inert: parked in `requested`, no browser attached. Three gates, each
    the same one its sibling routes use:

    1. **Scope** -- `host` must resolve to a target the project already
       holds; this never creates one. A browser session that could be
       pointed at any URL would be an authenticated open proxy, the exact
       failure `replay_url` refuses the same way.
    2. **Rules of engagement** -- `roe.refusal(pr, "browser")`: the
       engagement window must be open and its technique ceiling must permit
       a state-changing session.
    3. **Role** -- `user` on the target's owning project, so a reader cannot
       open one by posting an id.

    The registration is audited, with the decider recorded as `human` (a
    person called this route). Agent-initiated sessions and intents -- the
    later slice -- route through the feat-03 gate instead.
    """
    try:
        hostname = validate_host(body.host)
    except InvalidHost as e:
        raise HTTPException(400, str(e)) from e

    # The host must already be a target -- preferring the project's own row
    # over one shared in from another engagement (#262). Never created here.
    target = (
        (
            await session.execute(
                select(Target)
                .where(in_project(pr.id), Target.host == hostname)
                .order_by((Target.project_id != pr.id), Target.id)
            )
        )
        .scalars()
        .first()
    )
    if target is None:
        raise HTTPException(
            400,
            f"{hostname!r} is not a target in {pr.code}. A browser session "
            f"only runs against hosts the project already has — otherwise "
            f"this is an authenticated open proxy. Add the host first.",
        )

    # Role on the target's OWNING project (a shared target is governed
    # there), then the rules of engagement for a state-changing session.
    await assert_role_for_target(session, user, target.id, "user")
    why = roe.refusal(pr, "browser")
    if why:
        raise HTTPException(403, why)

    now = datetime.now(UTC)
    bs = BrowserSession(
        project_id=pr.id,
        target_id=target.id,
        identity=(body.identity.strip() or "anon"),
        state="requested",
        opened_by_id=user.id,
        opened_by_name=user.username,
        last_at=now,
    )
    session.add(bs)
    await session.flush()
    await audit.record(
        session,
        "browser",
        "session.open",
        user=user,
        project_code=pr.code,
        detail=f"session {bs.id} on {hostname} as {bs.identity} (decided_by=human)",
        commit=True,
    )
    return _out(bs, project_code=pr.code, host=hostname)


@router.get("/{sid}", response_model=BrowserSessionOut)
async def get_session_detail(
    sid: int,
    project: str = Query(...),
    pr: Project = Depends(require_project("readonly")),
    session: AsyncSession = Depends(get_session),
):
    """One session's lifecycle state -- never any of its secrets."""
    bs, host = await _load(session, pr, sid)
    return _out(bs, project_code=pr.code, host=host)


@router.delete("/{sid}", response_model=BrowserSessionOut)
async def teardown(
    sid: int,
    project: str = Query(...),
    pr: Project = Depends(require_project("user")),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Tear a session down -- idempotent, and audited.

    In this inert slice there is no ghost browser to destroy; teardown
    marks `state=closed`. When the live slice lands, this is also where the
    ghost-side browser, profile, cookie jar and CDP handle are destroyed,
    and where the idle-lock timeout and the ROE-window close both arrive.
    """
    bs, host = await _load(session, pr, sid)
    if bs.state != "closed":
        bs.state = "closed"
        bs.last_at = datetime.now(UTC)
    await audit.record(
        session,
        "browser",
        "session.teardown",
        user=user,
        project_code=pr.code,
        detail=f"session {bs.id} torn down (decided_by=human)",
        commit=True,
    )
    return _out(bs, project_code=pr.code, host=host)
