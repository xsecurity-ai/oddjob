"""What is different about a tool call made by an unattended mission.

A mission has nobody reading along, so it may queue less than a chat can:
only discovery kinds, and only hosts and ports, because a task's free-form
arguments are how a scan becomes a password guess. Checked where tasks are
created (routers/agents.py), so every route to a task passes through it.
"""
from __future__ import annotations

import contextlib
import contextvars
from collections.abc import Iterator
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AgentMission

#: Statuses that are still going.
ACTIVE = ("running", "waiting", "paused")

#: Nothing here sends a payload chosen by the model or tries a login. The
#: nuclei vulnerability profiles, proofs, replay, crawling, browsers, shell
#: and install stay with a person.
TASK_KINDS = frozenset({
    "nmap", "masscan", "portscan", "amass", "dnsx", "nslookup", "reverse_ip",
    "httpx", "testssl", "gobuster", "vhost", "nuclei_tech",
})
TASK_ARGS = frozenset({"targets", "ports"})

_MISSION: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "oddjob_mission", default=None)


@contextlib.contextmanager
def active(mission_id: int) -> Iterator[None]:
    token = _MISSION.set(mission_id)
    try:
        yield
    finally:
        _MISSION.reset(token)


def current() -> int | None:
    """The mission this call belongs to, or None for everything else."""
    return _MISSION.get()


def refusal(kind: str, args: dict | None) -> str | None:
    """Why a mission may not queue this task, or None."""
    if current() is None:
        return None
    if kind not in TASK_KINDS:
        return (f"a mission may not queue {kind!r}. It may queue: "
                f"{', '.join(sorted(TASK_KINDS))}. Note it for a person.")
    if extra := set(args or {}) - TASK_ARGS:
        return (f"a mission may only give `targets` and `ports`, not "
                f"{', '.join(sorted(extra))}.")
    return None


async def writing(session: AsyncSession, thread: int) -> bool:
    """Whether a mission is still the writer of this thread."""
    return (await session.execute(
        select(AgentMission.id).where(
            AgentMission.session_id == thread,
            or_(AgentMission.status.in_(ACTIVE),
                AgentMission.lease_until > datetime.now(UTC)))
        .limit(1))).first() is not None
