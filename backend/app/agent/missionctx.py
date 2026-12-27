"""What is different about a tool call made by an unattended mission.

A mission has nobody reading along, so it may queue less than a chat can:
only discovery kinds, and only hosts and ports, because a task's free-form
arguments are how a scan becomes a password guess. Checked where tasks are
created (routers/agents.py), so every route to a task passes through it.
"""
from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import jobs
from ..loginguess import nuclei_extra
from ..models import MISSION_ORIGIN, AgentJob, AgentMission, AgentTask, Approval, Target
from ..scopegate import as_host, task_hosts
from ..targetshare import in_project

#: Statuses that are still going.
ACTIVE = ("running", "waiting", "paused")

#: Nothing here sends a payload chosen by the model or tries a login with
#: only hosts and ports to go on. Two that look as if they belong do not:
#: a plain `nmap` task runs the curated scripts, which try empty passwords,
#: and `nuclei_tech` is only a technology profile when its creator adds
#: `-tags tech`; without it every template runs, default logins included.
TASK_KINDS = frozenset({
    "masscan", "portscan", "amass", "dnsx", "nslookup", "reverse_ip",
    "httpx", "testssl", "gobuster", "vhost",
})
TASK_ARGS = frozenset({"targets", "ports"})

#: What an agentic session may queue on top of that: the testing itself.
#: Still no plain `nmap` (its curated scripts try empty passwords), nothing
#: that installs or opens a shell, and `replay` only through its own route.
SESSION_KINDS = TASK_KINDS | frozenset({
    "nuclei", "nuclei_tech", "nuclei_confirm", "nuclei_dast", "katana",
    "screenshot", "params", "xss", "graphql", "smb_shares",
})
#: What a session scoped to one SERVICE may queue: `SESSION_KINDS` without
#: the host-wide discovery kinds (`masscan`, `portscan`, `amass`, `dnsx`,
#: `nslookup`, `reverse_ip`) -- a port this session is confined to has
#: already been found, and those look at the whole host, not one port.
SERVICE_SESSION_KINDS = frozenset({
    "httpx", "testssl", "gobuster", "vhost", "nuclei", "nuclei_tech",
    "nuclei_confirm", "nuclei_dast", "katana", "screenshot",
})
#: What a session holds for a person (or its project's auto-approval) before
#: sending: the requests that push on the target rather than look at it.
SESSION_HELD = frozenset({
    "nuclei", "nuclei_tech", "nuclei_confirm", "nuclei_dast",
    "params", "xss", "graphql", "smb_shares",
})
#: Added by the server to every nuclei task a session queues. The templates
#: left out try logins or take the target down.
SESSION_NUCLEI_EXTRA = nuclei_extra("-etags dos")

#: A name or address with an optional port. It starts with a letter, digit or
#: bracket, so it cannot be read as a scanner's option.
_HOSTPORT = re.compile(
    r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_][A-Za-z0-9_.-]*)(:[0-9]{1,5})?")


def _bare_target(t: object) -> bool:
    """Only somewhere to look. A URL's userinfo, path and query are all
    places to put a login the model made up, so none is accepted."""
    if not isinstance(t, str):
        return False
    scheme, sep, rest = t.partition("://")
    if sep:
        return (scheme.lower() in ("http", "https")
                and _HOSTPORT.fullmatch(rest.removesuffix("/")) is not None)
    if _HOSTPORT.fullmatch(t):
        return True
    try:
        ipaddress.ip_network(t, strict=False)
    except ValueError:
        return False
    return "%" not in t      # an IPv6 zone is free text


def _bad_args(args: dict) -> str | None:
    targets = args.get("targets", [])
    if isinstance(targets, str):
        targets = [t for t in re.split(r"[\s,]+", targets) if t]
    if not isinstance(targets, list) or not all(_bare_target(t) for t in targets):
        return ("a mission target is a host, address, range or bare "
                "http(s)://host[:port], with no user, path or query")
    if not re.fullmatch(r"[0-9, -]*", str(args.get("ports") or "")):
        return "a mission's `ports` is numbers, commas and ranges"
    return None

@dataclass(frozen=True)
class Turn:
    """The turn a tool call belongs to."""
    mission_id: int
    #: The lease the worker took; a different one means it was replaced.
    lease: str
    thread: int
    #: Set for an agentic session: every name its one target answers to.
    #: None for a mission, which is not about one host.
    names: frozenset[str] | None = None
    #: Set for a session scoped to one SERVICE on that host; None for a
    #: host-wide session (and always None for a mission).
    port: int | None = None
    protocol: str = "tcp"


_TURN: contextvars.ContextVar[Turn | None] = contextvars.ContextVar(
    "oddjob_mission_turn", default=None)


@contextlib.contextmanager
def active(turn: Turn) -> Iterator[None]:
    token = _TURN.set(turn)
    try:
        with filing(turn.mission_id):
            yield
    finally:
        _TURN.reset(token)


@contextlib.contextmanager
def filing(mission_id: int | None) -> Iterator[None]:
    """Findings added inside belong to this mission (None: to nobody)."""
    token = MISSION_ORIGIN.set(mission_id)
    try:
        yield
    finally:
        MISSION_ORIGIN.reset(token)


def turn() -> Turn | None:
    return _TURN.get()


def current() -> int | None:
    """The mission this call belongs to, or None for everything else."""
    turn = _TURN.get()
    return None if turn is None else turn.mission_id


def thread() -> int | None:
    """The thread of the turn this call belongs to, or None."""
    turn = _TURN.get()
    return None if turn is None else turn.thread


async def held(session: AsyncSession, thread: int) -> str | None:
    """What the approval gate is holding in this thread, if anything."""
    name = (await session.execute(
        select(Approval.tool_name).where(Approval.session_id == thread,
                                         Approval.status == "pending")
        .order_by(Approval.id).limit(1))).scalar_one_or_none()
    return None if name is None else f"waiting for approval: {name}"


async def halted(session: AsyncSession, turn: Turn, *, lock: bool = False) -> str | None:
    """Why this turn may do nothing further, or None.

    `lock` share-locks the mission until the caller commits, so a Stop
    cannot slip between this check and the task it allows.
    """
    q = select(AgentMission.status, AgentMission.lease_owner,
               AgentMission.lease_until, AgentMission.deadline
               ).where(AgentMission.id == turn.mission_id)
    if lock:
        q = q.with_for_update(read=True)
    row = (await session.execute(q)).first()
    now = datetime.now(UTC)
    if row is None or row.status not in ACTIVE:
        return "the mission was stopped"
    # Pausing a task holds its helpers too.
    if await session.scalar(select(AgentJob.paused_by).where(
            or_(AgentJob.mission_id == turn.mission_id,
                AgentJob.id.in_(select(AgentJob.parent_id).where(
                    AgentJob.mission_id == turn.mission_id))),
            AgentJob.paused_by.is_not(None)).limit(1)):
        return "a person paused this job"
    if row.lease_owner != turn.lease or row.lease_until is None or row.lease_until <= now:
        return "this worker no longer holds the mission"
    if now >= row.deadline:
        return "the mission's time budget ran out"
    return await held(session, turn.thread)


async def refusal(session: AsyncSession, kind: str, args: dict | None) -> str | None:
    """Why a mission may not queue this task now, or None.

    Asked for every task, so one tool call that queues several (a skill)
    stops at the first hold or Stop rather than after the last.
    """
    turn = _TURN.get()
    if turn is None:
        return None
    if why := forbidden(turn, kind, args):
        return why
    if why := await halted(session, turn, lock=True):
        return f"not queued: {why}"
    if why := await _leased(session, args or {}):
        return f"not queued: {why}"
    return None


def forbidden(turn: Turn, kind: str, args: dict | None) -> str | None:
    """Why this turn may never queue such a task, whatever anybody approves."""
    if turn.names is None:
        what, allowed = "a mission", TASK_KINDS
    elif turn.port is not None:
        what, allowed = "a session confined to one service", SERVICE_SESSION_KINDS
    else:
        what, allowed = "an agentic session", SESSION_KINDS
    if kind not in allowed:
        return (f"{what} may not queue {kind!r}. It may queue: "
                f"{', '.join(sorted(allowed))}. Note it for a person.")
    if extra := set(args or {}) - TASK_ARGS:
        return (f"{what} may only give `targets` and `ports`, not "
                f"{', '.join(sorted(extra))}.")
    if why := _bad_args(args or {}):
        return why
    if turn.names is not None:
        named = (args or {}).get("targets", [])
        if isinstance(named, str):
            named = [t for t in re.split(r"[\s,]+", named) if t]
        if not named:
            return "an agentic session must name its target"
        if off := [t for t in named if not _is_one_of(t, turn.names)]:
            return (f"this session is about one host; {', '.join(off)} is "
                    f"not it")
        if turn.port is not None:
            if why := _wrong_protocol(turn):
                return why
            if off := [t for t in named if _named_port(t) not in (None, turn.port)]:
                return (f"this session is confined to port {turn.port}; "
                        f"{', '.join(off)} is not it")
            ports = str((args or {}).get("ports") or "").strip()
            if ports and ports != str(turn.port):
                return (f"this session is confined to port {turn.port}; "
                        f"`ports` must be left out or exactly {turn.port}")
    return None


async def _leased(session: AsyncSession, args: dict) -> str | None:
    """Take the lease on each recorded target the task names, or say who has
    it (app/jobs.py): two jobs do not test one target at once."""
    cur = jobs.CURRENT.get()
    if cur is None:
        return None
    named = args.get("targets", [])
    if isinstance(named, str):
        named = re.split(r"[\s,]+", named)
    hosts = {(as_host(t) or t).strip("[]").lower() for t in named if t}
    mission = await session.get(AgentMission, _TURN.get().mission_id)
    if not hosts or mission is None:
        return None
    ids = list((await session.execute(
        select(Target.id).where(func.lower(Target.host).in_(hosts),
                                in_project(mission.project_id)))).scalars())
    return await jobs.take_leases(session, cur.job_id, ids)


def _named_port(target: str) -> int | None:
    """The port a target names, a URL's own by default."""
    scheme, sep, rest = target.partition("://")
    found = _HOSTPORT.fullmatch((rest if sep else target).removesuffix("/"))
    if found and found.group(2):
        return int(found.group(2)[1:])
    return (443 if scheme.lower() == "https" else 80) if sep else None


def _wrong_protocol(turn: Turn) -> str | None:
    if turn.port is None or turn.protocol == "tcp":
        return None
    return (f"this session is confined to port {turn.port}/{turn.protocol}, and "
            "this goes over TCP. Note it for a person.")


def _is_one_of(target: str, names: frozenset[str]) -> bool:
    return (as_host(target) or target).strip("[]").lower() in names


def session_args(kind: str, args: dict) -> dict:
    """A task's arguments as an agentic session is allowed to send them."""
    turn = _TURN.get()
    if turn is None or turn.names is None:
        return args
    out = dict(args)
    if kind.startswith("nuclei"):
        out["extra"] = SESSION_NUCLEI_EXTRA
    # A session confined to one service always names its port, whether or
    # not the model thought to: the one left to guess at is the one a
    # scanner would try every port on.
    if turn.port is not None and not str(out.get("ports") or "").strip():
        out["ports"] = str(turn.port)
    return out


async def replay_refusal(session: AsyncSession, host: str,
                         port: int | None = None) -> str | None:
    """Why this turn may not send a hand-written request to `host` (on
    `port`, when known)."""
    turn = _TURN.get()
    if turn is None:
        return None
    if why := replay_forbidden(turn, host, port):
        return why
    if why := await halted(session, turn, lock=True):
        return f"not queued: {why}"
    return None


def replay_forbidden(turn: Turn, host: str, port: int | None) -> str | None:
    """The same for a hand-written request to `host`."""
    if turn.names is None:
        return "a mission may not replay requests"
    if host.strip("[]").lower() not in turn.names:
        return f"this session is about one host; {host} is not it"
    if why := _wrong_protocol(turn):
        return why
    if turn.port is not None and port is not None and port != turn.port:
        return (f"this session is confined to port {turn.port}; "
                f"{host}:{port} is not it")
    return None


def not_orphaned():
    """For a task query: not left over from a mission that has ended or run
    out of time. The clock is asked here because the worker may be busy."""
    return or_(AgentTask.mission_id.is_(None),
               exists().where(AgentMission.id == AgentTask.mission_id,
                              AgentMission.status.in_(ACTIVE),
                              # Time asleep is not charged: what counts is
                              # whether it had time left when it lay down.
                              or_(AgentMission.deadline > datetime.now(UTC),
                                  and_(AgentMission.blocked_since < AgentMission.deadline,
                                       AgentMission.created_at
                                       > datetime.now(UTC) - jobs.MAX_AGE))))


#: Automatic work that pushes on something rather than looking at it.
FOLLOW_UPS = frozenset({"nuclei", "nuclei_confirm", "nuclei_dast", "poc",
                        "secret_validate", "params", "xss", "jwt_active",
                        "graphql", "smb_shares"})


@dataclass(frozen=True)
class Hold:
    """What no automation may act on until a person has asked for it.

    Every automatic queuer asks this one object. A host a mission FOUND is
    held from all automatic work; a host a mission only SCANNED keeps its
    standing discovery and is held from the follow-ups, because what the
    mission's scan learned is what would set those off. A task a person
    queues against the host releases it.
    """
    found: frozenset[str] = frozenset()
    scanned: frozenset[str] = frozenset()
    #: Target rows behind the hosts above, for queries that must not let a
    #: held row take a place in a limited window.
    target_ids: frozenset[int] = frozenset()

    def blocks(self, kind: str, subject: str) -> bool:
        host = (as_host(subject) or subject).lower()
        return host in self.found or (kind in FOLLOW_UPS and host in self.scanned)


def _networks(tasks) -> tuple[set[str], list]:
    names: set[str] = set()
    nets: list = []
    for args in tasks:
        try:
            doc = json.loads(args or "{}")
        except ValueError:
            continue
        for h in task_hosts(doc if isinstance(doc, dict) else {}):
            if "/" in h and "://" not in h:
                with contextlib.suppress(ValueError):
                    nets.append(ipaddress.ip_network(h, strict=False))
                    continue
            names.add((as_host(h) or h).lower())
    return names, nets


def _inside(host: str, names: set[str], nets: list) -> bool:
    if host in names:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in n for n in nets)


async def hold(session: AsyncSession, project_id: int) -> Hold:
    """What missions have found or scanned here that nobody has asked about."""
    if (await session.execute(select(AgentMission.id).where(
            AgentMission.project_id == project_id).limit(1))).first() is None \
            and (await session.execute(select(Target.id).where(
                in_project(project_id),       # one shared in keeps its mark
                Target.mission_id.is_not(None)).limit(1))).first() is None:
        return Hold()
    theirs = (await session.execute(
        select(AgentTask.id, AgentTask.args).where(
            AgentTask.project_id == project_id,
            AgentTask.mission_id.is_not(None)))).all()
    people = (await session.execute(
        select(AgentTask.id, AgentTask.args).where(
            AgentTask.project_id == project_id, AgentTask.mission_id.is_(None),
            AgentTask.requested_by.is_not(None)))).all()
    since = min((i for i, _ in theirs), default=0)
    asked_ever = _networks(a for _, a in people)
    asked_since = _networks(a for i, a in people if i > since)
    scanned = _networks(a for _, a in theirs)
    found_ids: set[int] = set()
    scanned_ids: set[int] = set()
    found: set[str] = set()
    seen: set[str] = set()
    for tid, host, mission in (await session.execute(
            select(Target.id, Target.host, Target.mission_id)
            .where(in_project(project_id)))).all():
        host = host.lower()
        if mission is not None and not _inside(host, *asked_ever):
            found.add(host)
            found_ids.add(tid)
        elif _inside(host, *scanned) and not _inside(host, *asked_since):
            seen.add(host)
            scanned_ids.add(tid)
    # A name a mission scanned that has no row yet is held all the same.
    seen |= {n for n in scanned[0] if not _inside(n, *asked_since)}
    return Hold(frozenset(found), frozenset(seen), frozenset(found_ids | scanned_ids))


async def writing_many(session: AsyncSession, threads: list[int]) -> set[int]:
    """Which of these threads a mission is still the writer of."""
    return set((await session.execute(
        select(AgentMission.session_id).where(
            AgentMission.session_id.in_(threads),
            or_(AgentMission.status.in_(ACTIVE),
                AgentMission.lease_until > datetime.now(UTC))))).scalars())


async def writing(session: AsyncSession, thread: int) -> bool:
    """Whether a mission is still the writer of this thread."""
    return bool(await writing_many(session, [thread]))
