"""Authentication and per-project authorisation.

AUTHENTICATION accepts three credentials, checked in this order:
  1. Authorization: Bearer <jwt>      browser SPA after login, and scripts
  2. Authorization: Bearer <api key>  long-lived, for the MCP server and CI
  3. the `oddjob_token` cookie       httpOnly, set by /api/auth/login

AUTHORISATION is per project. A user's effective role on a project is the
HIGHEST of:
  - their direct ProjectACL grant
  - the grant on any group they belong to
  - admin, if they are in the site-admins group
No grant at all means no access -- deny by default, including for listing.

Roles are ordered readonly < user < admin, so a route declares the minimum it
needs (`Depends(require_project("user"))`) and the comparison is ordinal.
"""
from __future__ import annotations

import os
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NamedTuple

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import holding, toolstats
from .db import get_session
from .models import (
    ROLE_ORDER,
    SITE_ADMIN_GROUP,
    ApiKey,
    Group,
    Project,
    ProjectACL,
    User,
    user_groups,
)

ALGO = "HS256"
TOKEN_TTL_HOURS = int(os.environ.get("ODDJOB_TOKEN_TTL_HOURS", "12"))
COOKIE = "oddjob_token"
_ph = PasswordHasher()


def _secret() -> str:
    """Persist a generated secret so tokens survive a restart.

    An ephemeral key would log every user out on each reload, which in
    practice trains people to keep a long-lived token lying around instead.
    """
    env = os.environ.get("ODDJOB_SECRET")
    if env:
        return env
    path = Path(os.environ.get("ODDJOB_SECRET_FILE",
                               Path(__file__).resolve().parents[1] / ".secret"))
    if path.exists():
        return path.read_text().strip()
    val = secrets.token_urlsafe(48)
    path.write_text(val)
    path.chmod(0o600)
    return val


SECRET = _secret()


# ------------------------------------------------------------- passwords
def hash_password(p: str) -> str:
    return _ph.hash(p)


def verify_password(p: str, hashed: str) -> bool:
    try:
        _ph.verify(hashed, p)
        return True
    except (VerifyMismatchError, InvalidHashError, Exception):
        return False


def needs_rehash(hashed: str) -> bool:
    try:
        return _ph.check_needs_rehash(hashed)
    except Exception:
        return False


# ---------------------------------------------------------------- tokens
def create_access_token(user: User) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {"sub": str(user.id), "username": user.username,
         "iat": now, "exp": now + timedelta(hours=TOKEN_TTL_HOURS)},
        SECRET, algorithm=ALGO)


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, SECRET, algorithms=[ALGO])
    except jwt.PyJWTError:
        return None


# --------------------------------------------------------------- api keys
API_KEY_PREFIX = "msk_"


def new_api_key() -> tuple[str, str, str]:
    """-> (plaintext, prefix, hash). Plaintext is shown once and never stored."""
    raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return raw, raw[:12], _ph.hash(raw)


# A verified API key, remembered briefly. argon2 is slow on purpose, and
# it ran on every request from every API-key client (MCP, scripts),
# on the one thread the whole server shares. The key's row is still
# read on every request, so a revoked key stops working at once; what
# is skipped for KEY_CACHE_SECONDS is only the re-hash.
KEY_CACHE_SECONDS = 60.0
_key_ok: dict[str, tuple[int, float]] = {}      # sha256(token) -> (key id, until)
_KEY_CACHE_MAX = 1000


def _token_digest(token: str) -> str:
    import hashlib
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ------------------------------------------------------------ current user
class _AuditActor(NamedTuple):
    id: int
    username: str


async def get_current_user(request: Request,
                           session: AsyncSession = Depends(get_session)) -> User:
    # The MCP server marks its calls: findings a model writes are held for
    # validation (app/holding.py). Only ever makes a request LESS trusted.
    if request.headers.get("X-Oddjob-Origin", "").lower() == "agent":
        holding.ORIGIN.set("agent")
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else None
    if not token:
        token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "not authenticated",
                            headers={"WWW-Authenticate": "Bearer"})

    if token.startswith(API_KEY_PREFIX):
        import time as _time
        digest = _token_digest(token)
        now_m = _time.monotonic()
        rows = (await session.execute(
            select(ApiKey).where(ApiKey.prefix == token[:12],
                                 ApiKey.revoked.is_(False)))).scalars().all()
        hit = _key_ok.get(digest)
        if hit and hit[1] > now_m:
            rows = [k for k in rows if k.id == hit[0]] or rows
        for k in rows:
            cached = bool(hit and hit[1] > now_m and hit[0] == k.id)
            if not cached:
                try:
                    _ph.verify(k.key_hash, token)
                except Exception:
                    continue
                if len(_key_ok) >= _KEY_CACHE_MAX:
                    _key_ok.clear()
                _key_ok[digest] = (k.id, now_m + KEY_CACHE_SECONDS)
            # Written at most once a minute per key, not per request.
            now = datetime.now(UTC)
            last = k.last_used_at
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=UTC)
            if last is None or (now - last).total_seconds() >= 60:
                k.last_used_at = now
                await session.commit()
            u = await session.get(User, k.user_id)
            if u and u.is_active:
                request.state.audit_actor = _AuditActor(u.id, u.username)
                # Which key, by its name. The log book labels an entry
                # written through a key (the operator's MCP client) with
                # it, so "who tried this" says "claude-laptop" rather
                # than only the person who minted the key.
                request.state.api_key_name = k.name
                request.state.api_key_bypass = k.bypass_approvals
                if why := toolstats.from_mcp(request.headers):
                    raise HTTPException(403, why)
                return u
            break
        raise HTTPException(401, "invalid or revoked api key")

    payload = decode_token(token)
    if not payload:
        raise HTTPException(401, "invalid or expired token")
    u = await session.get(User, int(payload.get("sub", 0)))
    if not u or not u.is_active:
        raise HTTPException(401, "user not found or disabled")
    # The middleware reads this after the route's session may have rolled
    # back and detached the ORM user.
    request.state.audit_actor = _AuditActor(u.id, u.username)
    return u


def is_person(request: Request) -> bool:
    """Whether this request is from somebody signed in to the UI."""
    from .toolrun import IN_TOOL
    return (getattr(request.state, "api_key_name", None) is None and not IN_TOOL.get()
            and holding.ORIGIN.get() != "agent")


async def require_person(request: Request,
                         user: User = Depends(get_current_user)) -> User:
    """Somebody signed in to the UI: not an API key, and not a tool a model
    called. What releases a model's calls is decided here and nowhere else."""
    if not is_person(request):
        raise HTTPException(403, "a person signed in to Oddjob has to do this; "
                                 "an API key or an agent cannot")
    return user


async def require_site_admin(user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)) -> User:
    # From the database, not `user.is_site_admin`: the token may predate a
    # membership change made by another request in this browser session.
    if not await is_site_admin_member(session, user.id):
        raise HTTPException(403, f"membership of {SITE_ADMIN_GROUP!r} is required")
    return user


# ---------------------------------------------------------- project roles
async def is_site_admin_member(session: AsyncSession, user_id: int) -> bool:
    """Site-admin membership read from the database.

    The `User.is_site_admin` property answers from the `groups` list that
    was loaded when this request's session first touched the row — and an
    identity change made EARLIER in the same browser session, by another
    request against a different session, is not in it. A token stays valid
    for hours; membership does not wait for it to expire. The database is
    the only copy that is ever current, so every decision that says "may
    this person do the site-admin thing" asks it. (The property remains
    right for rows this request itself changed, and for serialising a
    user's own view of themselves — which is where `UserOut` uses it.)
    """
    return (await session.execute(
        select(user_groups.c.group_id)
        .join(Group, Group.id == user_groups.c.group_id)
        .where(user_groups.c.user_id == user_id,
               Group.name == SITE_ADMIN_GROUP))).first() is not None


async def visible_project(session: AsyncSession, user: User, code: str) -> Project:
    """The project of an optional `?project=`, or 404: a filter nobody applied
    would answer with every project's rows."""
    pr = (await session.execute(select(Project).where(
        Project.code == code.strip().upper()))).scalar_one_or_none()
    if pr is None or await effective_role(session, user, pr.id) is None:
        raise HTTPException(404, f"no project {code!r}")
    return pr


async def effective_role(session: AsyncSession, user: User, project_id: int) -> str | None:
    """Highest role the user holds on the project, or None for no access."""
    # Site admins bypass every per-project ACL. The membership comes from
    # the database rather than `user.groups` — see is_site_admin_member.
    # The role a site admin holds on a project IS admin, and it cannot be
    # lost by revoking an ACL row they never needed.
    if await is_site_admin_member(session, user.id):
        return "admin"
    gids = [g.id for g in user.groups]
    conds = [ProjectACL.user_id == user.id]
    if gids:
        conds.append(ProjectACL.group_id.in_(gids))
    roles = (await session.execute(
        select(ProjectACL.role).where(ProjectACL.project_id == project_id,
                                      or_(*conds)))).scalars().all()
    if not roles:
        return None
    return max(roles, key=lambda r: ROLE_ORDER.get(r, -1))


async def roles_on(session: AsyncSession, user: User,
                   project_ids: Iterable[int]) -> dict[int, str]:
    """`effective_role` for many projects at once. No access: not in it."""
    ids = list(project_ids)
    if not ids:
        return {}
    if await is_site_admin_member(session, user.id):
        return dict.fromkeys(ids, "admin")
    conds = [ProjectACL.user_id == user.id]
    if gids := [g.id for g in user.groups]:
        conds.append(ProjectACL.group_id.in_(gids))
    out: dict[int, str] = {}
    for pid, role in await session.execute(
            select(ProjectACL.project_id, ProjectACL.role).where(
                ProjectACL.project_id.in_(ids), or_(*conds))):
        if pid not in out or ROLE_ORDER.get(role, -1) > ROLE_ORDER.get(out[pid], -1):
            out[pid] = role
    return out


async def visible_project_ids(session: AsyncSession, user: User) -> list[int] | None:
    """Projects the user can see at all. None means "every project"."""
    # Database membership — a person demoted minutes ago still holds a
    # valid token, and `user.groups` would not know about it.
    if await is_site_admin_member(session, user.id):
        return None
    gids = [g.id for g in user.groups]
    conds = [ProjectACL.user_id == user.id]
    if gids:
        conds.append(ProjectACL.group_id.in_(gids))
    return list((await session.execute(
        select(ProjectACL.project_id).where(or_(*conds)).distinct())).scalars().all())


def require_project(minimum: str = "readonly"):
    """Dependency factory. Resolves the `project` path/query param, checks the
    caller holds at least `minimum` on it, and returns the Project."""
    async def _dep(request: Request,
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)) -> Project:
        ref = request.path_params.get("project") or request.query_params.get("project")
        if not ref:
            raise HTTPException(422, "a project is required for this operation")
        ref = str(ref).strip()
        pr = (await session.execute(
            select(Project).where(
                Project.code == ref.upper().replace(" ", "-")))).scalar_one_or_none()
        if pr is None and ref.isdigit():
            pr = await session.get(Project, int(ref))
        if pr is None:
            raise HTTPException(404, f"no project {ref!r}")
        role = await effective_role(session, user, pr.id)
        if role is None:
            # 404 rather than 403: telling an unauthorised caller that a
            # project exists is itself a disclosure.
            raise HTTPException(404, f"no project {ref!r}")
        if ROLE_ORDER[role] < ROLE_ORDER[minimum]:
            raise HTTPException(403, f"{minimum} required on {pr.code}; you have {role}")
        request.state.project = pr
        request.state.role = role
        return pr
    return _dep


async def assert_role_for_target(session: AsyncSession, user: User,
                                 target_id: int, minimum: str = "user") -> str:
    """Role check for routes addressed by child-object id rather than project.

    Without this a caller with readonly on a project could still DELETE a
    service by guessing its integer id -- the ACL would never be consulted
    because no project appears in the path.

    Returns the project's code. These routes are reached by child id and so
    never had the engagement to hand, which is exactly why their change
    events used to go out unlabelled and therefore to everybody; it is
    already loaded here to do the ACL check, so handing it back costs
    nothing and gives the call site no excuse.
    """
    from .models import Target
    from .targetshare import projects_of
    t = await session.get(Target, target_id)
    if t is None:
        raise HTTPException(404, "target not found")
    # A shared target belongs to several engagements, and a role on ANY
    # of them is a role on it: that is what sharing it granted. The
    # best one counts, so a contributor on the second project is not
    # refused because they are only a reader where the row is held.
    # The project reported back is the one that granted the role, so
    # the change event goes to people who can see it.
    best: tuple[str, int] | None = None
    for pid in await projects_of(session, t.id):
        r = await effective_role(session, user, pid)
        if r is not None and (best is None
                              or ROLE_ORDER[r] > ROLE_ORDER[best[0]]):
            best = (r, pid)
    if best is None:
        raise HTTPException(404, "not found")
    role, via = best
    if ROLE_ORDER[role] < ROLE_ORDER[minimum]:
        raise HTTPException(403, f"{minimum} required; you have {role}")
    pr = await session.get(Project, via)
    return pr.code if pr else ""


# ------------------------------------------------------------ agent keys
#: Ghost keys are 256 bits of randomness that we generate, not passwords
#: a person chose, and they are checked on every heartbeat.
#:
#: So SHA-256 and not argon2. Argon2 is deliberately slow to make
#: guessing a low-entropy secret expensive; against a key with 256 bits
#: of entropy there is nothing to guess, and the slowness would instead
#: be paid on every poll by every agent. The comparison is still
#: constant-time, because the hash is the thing an attacker would try
#: to match.
AGENT_KEY_PREFIX = "ghost_"


def new_agent_key() -> tuple[str, str]:
    """-> (plaintext, hash). The plaintext is shown once and never stored."""
    raw = AGENT_KEY_PREFIX + secrets.token_urlsafe(32)
    return raw, _hash_key(raw)


def _hash_key(raw: str) -> str:
    import hashlib
    return hashlib.sha256((raw or "").encode()).hexdigest()


def verify_key(raw: str | None, hashed: str | None) -> bool:
    """Constant-time check of a key against its stored hash."""
    if not raw or not hashed:
        return False
    return secrets.compare_digest(_hash_key(raw), hashed)
