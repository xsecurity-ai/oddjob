"""Who may proxy, through which Ghost, to where.

`socks.py` decides what the bytes mean. This decides whether to act
on them, and it is the file to read when asking what stops this
feature being a way into a client's network.

Three gates, in this order, because each one is cheaper and more
certain than the next:

  1. the credential         -- a `ProxyGrant`, hashed, revocable,
                               expiring, bound to ONE agent
  2. the agent              -- proxying must be switched on for it,
                               and it must not be disabled
  3. the destination        -- `scopegate`, the same ruling a task
                               gets, on the host the client asked for

A refusal at any of them is RECORDED. A proxy that logs only what it
allowed cannot answer "did anyone try to reach that", and on this
feature that is the question somebody will eventually ask.
"""
from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

from anyio import CapacityLimiter, to_thread
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import proxyhub, proxypolicy
from .db import SessionLocal
from .models import Agent, ProxyConnection, ProxyGrant
from .security import hash_password, verify_password
from .socks import NOT_ALLOWED, OK

#: Prefix so a leaked credential is recognisable for what it is in a
#: log or a paste, the way `ghost_` does for agent keys.
GRANT_PREFIX = "oddsocks_"

log = logging.getLogger("oddjob.proxy")
# Keep memory-hard proxy authentication off the event loop and bound its
# concurrency separately from other worker-thread work.
_grant_kdf = CapacityLimiter(2)


@dataclass(frozen=True)
class Decision:
    """What to do with one CONNECT, and what to write down."""
    allowed: bool
    #: A `socks` reply code. Only meaningful when not allowed.
    code: int = OK
    #: `allowed` | `refused_auth` | `refused_scope` | `refused_agent`
    outcome: str = "allowed"
    reason: str | None = None
    grant_id: int | None = None
    agent_id: int | None = None
    project_id: int | None = None


def new_grant() -> tuple[str, str, str]:
    """-> (username, password, password hash).

    The username is random rather than chosen. A person naming these
    produces `brandon` on three engagements, and the username is the
    lookup key across the whole installation.
    """
    user = GRANT_PREFIX + secrets.token_hex(6)
    raw = secrets.token_urlsafe(32)
    return user, raw, hash_password(raw)


async def issue_grant() -> tuple[str, str, str]:
    """Generate a grant without blocking the event loop."""
    return await to_thread.run_sync(new_grant, limiter=_grant_kdf)


def _grant_inactive(g: ProxyGrant) -> str:
    if g.revoked_at is not None:
        return "this credential was revoked"
    if g.expires_at is not None and g.expires_at <= datetime.now(UTC):
        return "this credential has expired"
    return ""


async def resolve(session: AsyncSession, username: str,
                  password: str) -> tuple[ProxyGrant | None, str]:
    """Find and check a credential. -> (grant or None, why not)."""
    if not username or not password:
        return None, "no credential offered"
    g = await session.scalar(select(ProxyGrant).where(ProxyGrant.username == username))
    if g is None:
        # Usernames are random lookup IDs, not secrets. Don't spend KDF
        # resources on arbitrary usernames from unauthenticated clients.
        return None, "no such proxy credential"
    if why := _grant_inactive(g):
        return None, why
    if not g.password_hash.startswith("$argon2id$"):
        return None, "this credential must be reissued"
    if not await to_thread.run_sync(verify_password, password, g.password_hash,
                                    limiter=_grant_kdf):
        return None, "wrong password"
    return g, ""


async def decide(session: AsyncSession, username: str, password: str,
                 host: str, port: int) -> Decision:
    """Rule on one CONNECT. Writes nothing; see `record`.

    Separated from the recording so the decision can be tested without
    a database write, and so the caller cannot accidentally act on a
    decision it never wrote down.
    """
    grant, why = await resolve(session, username, password)
    project = None
    if grant is not None:
        # Re-read authorization after any wait for another admission or
        # administrator. Reuse verification only for the same credential,
        # without running the KDF again while holding the project lock.
        project_id, verifier = grant.project_id, grant.password_hash
        project = await proxypolicy.lock_project(session, grant.project_id)
        if project is None:
            grant, why = None, "the credential's project is gone"
        else:
            grant = await session.get(ProxyGrant, grant.id, populate_existing=True)
            if (grant is None or grant.project_id != project_id or grant.username != username
                    or grant.password_hash != verifier):
                grant, why = None, "the credential changed during authorization"
            elif why := _grant_inactive(grant):
                grant = None
    if grant is None:
        # The username tried goes in the reason; the password never
        # does. Without the username "somebody failed to authenticate"
        # cannot be told apart from "somebody is working through
        # guesses" or "a real issued credential is being hammered",
        # and those three call for three different responses. The
        # username is already written in the audit line that issued
        # it, so it is not the half being protected here.
        #
        # Attacker-controlled, so it is clipped and quoted rather
        # than pasted into a sentence that reads as our own.
        u = (username or "").strip()[:64]
        return Decision(False, NOT_ALLOWED, "refused_auth",
                        f"{why} (tried {u!r})" if u else why)

    agent = await session.get(Agent, grant.agent_id)
    if agent is None:
        return Decision(False, NOT_ALLOWED, "refused_agent",
                        "the ghost this credential belongs to is gone",
                        grant.id, None, grant.project_id)
    if agent.status == "disabled":
        return Decision(False, NOT_ALLOWED, "refused_agent",
                        "that ghost is disabled", grant.id, agent.id,
                        grant.project_id)
    if not getattr(agent, "proxy_enabled", False):
        return Decision(False, NOT_ALLOWED, "refused_agent",
                        "proxying is not switched on for that ghost",
                        grant.id, agent.id, grant.project_id)

    # The same ruling a task gets, on the host as ASKED FOR. A name is
    # not resolved here: the Ghost is elsewhere and resolves it where
    # it sits, and gating the name is gating what the operator typed.
    from .scopegate import index_for
    idx = await index_for(session, grant.project_id)
    ruling = idx.check(host)
    if not ruling.allowed:
        return Decision(False, NOT_ALLOWED, "refused_scope",
                         ruling.reason or "out of scope", grant.id,
                         agent.id, grant.project_id)

    if blocked := await proxypolicy.refusal(session, project, host):
        outcome, reason = blocked
        return Decision(False, NOT_ALLOWED, outcome, reason, grant.id,
                        agent.id, grant.project_id)

    return Decision(True, OK, "allowed", None, grant.id, agent.id,
                    grant.project_id)


async def record(session: AsyncSession, d: Decision, host: str,
                 port: int, *, transport: str | None = None) -> int:
    """Write the connection down, allowed or not. -> the row's id.

    Called for every decision. The destination is stored as the client
    asked for it and no body or byte content is kept -- the traffic is
    the client's and does not belong in this database.

    The id is what `finish` updates when the relay ends; a refusal
    never reaches `finish`, so its volume columns stay NULL.
    """
    # A credential nobody could resolve has no engagement to file the
    # attempt against, and the project stays NULL rather than being
    # invented -- a row on the wrong project is worse than no row.
    #
    # But the row is written. This used to return here, which meant
    # every failed credential attempt against the internet-facing TLS
    # port left nothing behind at all: a sustained brute force
    # produced zero rows in the one table somebody asking "did
    # anybody try" would look in, while this module's own docstring
    # said refusals were the more interesting half. `refused_command`
    # went the same way, so an unauthenticated client probing BIND
    # and UDP-ASSOCIATE was invisible too.
    row = ProxyConnection(
        project_id=d.project_id, agent_id=d.agent_id, grant_id=d.grant_id,
        host=host[:253], port=port, outcome=d.outcome, transport=transport,
        asset_key=proxypolicy.asset_key(host)[:253],
        reason=(d.reason or None), at=func.statement_timestamp())
    session.add(row)
    if d.allowed and d.grant_id is not None:
        g = await session.get(ProxyGrant, d.grant_id)
        if g is not None:
            g.last_used_at = datetime.now(UTC)
    await session.flush()
    return row.id


async def admit(username: str, password: str, host: str, port: int, *,
                transport: str) -> tuple[Decision, int, proxyhub.Stream | None]:
    """Decide, record and register under the same short transaction.

    Registration is local and sends nothing. Revocation serializes on the
    project lock and can see even a stream that hasn't dispatched yet.
    """
    pending = None
    try:
        async with SessionLocal() as session:
            d = await decide(session, username, password, host, port)
            conn_id = await record(session, d, host, port, transport=transport)
            if d.allowed and d.agent_id is not None:
                tunnel = proxyhub.hub.get(d.agent_id)
                if tunnel is not None:
                    pending = tunnel.reserve(d.grant_id)
            await session.commit()
    except BaseException:
        if pending is not None:
            pending.tunnel.discard(pending)
        raise
    return d, conn_id, pending


async def finish(conn_id: int | None, *, bytes_up: int, bytes_down: int,
                 sni: str | None = None, note: str | None = None) -> None:
    """Close out an allowed connection's row: when, how much, which name.

    Its own short session, opened AFTER the relay is over. The relay
    itself never holds a database session -- a connection can stay
    open for hours, and a pool slot held that long per browser tab is
    how the API stops answering.

    `note` is for an allowed connection that never relayed at all --
    the Ghost was not connected, or could not reach the target. The
    row said `allowed` with no reason, which read as success; the
    note says what actually happened.

    Never raises. A failure here loses three numbers about a
    connection that is already over, and must not turn into an error
    on the socket path that called it.
    """
    if conn_id is None:
        return
    try:
        async with SessionLocal() as session:
            row = await session.get(ProxyConnection, conn_id)
            if row is None:
                return
            row.closed_at = datetime.now(UTC)
            row.bytes_up = int(bytes_up)
            row.bytes_down = int(bytes_down)
            row.tls_sni = sni[:253] if sni else None
            if note and not row.reason:
                row.reason = note[:300]
            await session.commit()
    except Exception as e:                               # noqa: BLE001
        log.warning(
            "proxy: could not close out connection %s: %s", conn_id, e)
