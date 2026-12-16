"""The egress-IP history of a Ghost, one durable row per address it held.

Why a table at all. `agents.outbound_ip` is only ever the address a Ghost
is using *right now*; a rotation overwrites it, and the per-rotation
`ghost.ip` audit line is pruned with the rest of the audit trail. So the
one question an engagement asks after the fact -- "every address this Ghost
sent from, and the window each was live" -- had no answer in Oddjob and had
to be reconstructed from the cloud provider's own allocation log (AWS
CloudTrail `AllocateAddress`). This table keeps that answer in Oddjob.

The shape is an interval log, not a snapshot. Each row is one address with
an `allocated_at` and a `released_at`; the single row per Ghost whose
`released_at` is NULL is the address live now. A rotation closes the open
row (stamps `released_at`) and opens the next. That is the whole model, and
it is written from exactly one place -- `record_rotation`, called on the
register path where the rotation is already detected -- so the interval log
and the `ghost.ip` audit line can never disagree about when an address moved.

Forward-only by construction. It records what it sees from the moment it
ships; an address a Ghost rotated away from *before* this existed was never
written and cannot be recovered here (the DB never kept it). The migration
seeds one row per Ghost for the address it holds at upgrade time, so the
*current* picture is complete at once and the history fills in from there.
"""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Agent, GhostIpHistory


async def record_rotation(
    session: AsyncSession,
    agent: Agent,
    new_ip: str | None,
    *,
    source: str | None = None,
    at: datetime | None = None,
) -> None:
    """Note that `agent`'s egress address is now `new_ip`.

    Closes whatever address was open for this Ghost and opens `new_ip`.
    Idempotent: if `new_ip` is already the open address nothing changes,
    so a reconnect that reports an unchanged IP writes no row -- the same
    guard the `ghost.ip` audit line uses, kept here too so a caller that
    forgets it cannot fill the table with noise.

    Does NOT commit. It is called just before the register path's own
    commit so the interval row and the audit line land in one transaction;
    a standalone caller commits its own session.

    A blank/None `new_ip` is ignored rather than recorded as a rotation to
    nothing: an agent that momentarily cannot resolve its egress is "could
    not determine", a transient gap, not a move -- the same reason the
    audit line skips a cleared address.
    """
    if not new_ip:
        return
    now = at or datetime.now(UTC)

    open_rows = (
        await session.execute(
            select(GhostIpHistory).where(
                GhostIpHistory.agent_id == agent.id,
                GhostIpHistory.released_at.is_(None),
            )
        )
    ).scalars().all()

    already_open = False
    for row in open_rows:
        if row.ip == new_ip:
            already_open = True
        else:
            # Any other open row is a prior address this Ghost has now
            # left. There should be at most one, but close every one so a
            # drift (two opens from some earlier bug) heals rather than
            # compounds.
            row.released_at = now
    if already_open:
        return

    session.add(
        GhostIpHistory(
            agent_id=agent.id,
            project_id=agent.project_id,
            # Snapshot the name: the row must still say which Ghost held the
            # address after the Ghost is renamed, or its row deleted (the FK
            # is SET NULL, not CASCADE -- the history outlives the Ghost).
            ghost_name=agent.name,
            ip=new_ip,
            source=source,
            allocated_at=now,
            released_at=None,
        )
    )


async def history_for_project(
    session: AsyncSession, project_id: int
) -> list[GhostIpHistory]:
    """Every recorded address for a project's Ghosts, oldest first.

    The read side of the table, used by the Slack `get_ips` command and
    any export. Oldest-first so a CSV reads top-to-bottom as the
    engagement unfolded; the open row (NULL `released_at`) is the live one.
    """
    return list(
        (
            await session.execute(
                select(GhostIpHistory)
                .where(GhostIpHistory.project_id == project_id)
                .order_by(
                    GhostIpHistory.ghost_name,
                    GhostIpHistory.allocated_at,
                    GhostIpHistory.id,
                )
            )
        )
        .scalars()
        .all()
    )
