"""ghost_ip_history — one durable row per egress address a Ghost held

`agents.outbound_ip` is only the address a Ghost sends from now, and the
per-rotation `ghost.ip` audit line is pruned, so the full set of addresses
a Ghost used across an engagement lived nowhere in Oddjob and had to be
pulled from the cloud provider's own allocation log. This table keeps it:
an interval log, one row per address, allocated_at -> released_at, the open
row (released_at NULL) being the live address.

Seeds one row per Ghost for the address it holds at upgrade time, so the
CURRENT picture is complete at once; the history fills forward from there.
A retired Ghost's seed row is closed at its retirement (it is not still
sending), a live Ghost's is left open. Forward-only otherwise: an address a
Ghost had already rotated away from was never kept and cannot be recovered.

Guarded: create only if the table is absent, and seed only when we created
it, so a re-run or a hand-added table does not fail or double-seed.

Revision ID: c3f9a2b5e8d1
Revises: b7e4c1a9f2d0
Create Date: 2026-12-16 19:10:44.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c3f9a2b5e8d1'
down_revision: Union[str, Sequence[str], None] = 'b7e4c1a9f2d0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(table: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return insp.has_table(table)


def upgrade() -> None:
    """Upgrade schema."""
    if _has_table("ghost_ip_history"):
        return
    op.create_table(
        "ghost_ip_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "agent_id",
            sa.Integer(),
            sa.ForeignKey("agents.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "project_id",
            sa.Integer(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ghost_name", sa.String(length=128), nullable=True),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=True),
        sa.Column("allocated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_ghost_ip_history_agent_id", "ghost_ip_history", ["agent_id"])
    op.create_index(
        "ix_ghost_ip_history_project_id", "ghost_ip_history", ["project_id"])
    op.create_index(
        "ix_ghost_ip_history_allocated_at",
        "ghost_ip_history",
        ["allocated_at"],
    )
    op.create_index(
        "ix_ghost_ip_history_agent_open",
        "ghost_ip_history",
        ["agent_id", "released_at"],
    )
    op.create_index(
        "ix_ghost_ip_history_project_alloc",
        "ghost_ip_history",
        ["project_id", "allocated_at"],
    )

    # Seed the current address of every Ghost that has one, so get_ips is
    # complete for today the moment this lands. allocated_at falls back
    # from the cloud-cycle time to the Ghost's creation to now, so the
    # column is never NULL. released_at = retired_at: a retired Ghost's
    # address is closed at its retirement, a live Ghost's stays open.
    op.execute(
        """
        INSERT INTO ghost_ip_history
            (agent_id, project_id, ghost_name, ip, source,
             allocated_at, released_at)
        SELECT id, project_id, name, outbound_ip, outbound_ip_source,
               COALESCE(cloud_ip_cycled_at, created_at, now()), retired_at
        FROM agents
        WHERE outbound_ip IS NOT NULL AND outbound_ip <> ''
        """
    )


def downgrade() -> None:
    """Downgrade schema."""
    if not _has_table("ghost_ip_history"):
        return
    op.drop_table("ghost_ip_history")
