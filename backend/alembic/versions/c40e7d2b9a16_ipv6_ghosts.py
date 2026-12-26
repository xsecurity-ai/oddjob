"""Ghosts with working IPv6, and work that waits for one

`ipv6_ok` stays NULL for a Ghost that has not said, which is read as no.
`ghost_ipv6` is off on every existing account: launches change nothing until
somebody turns it on.

Revision ID: c40e7d2b9a16
Revises: c70151ec0eb1
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c40e7d2b9a16"
down_revision: str | Sequence[str] | None = "c70151ec0eb1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("ipv6_ok", sa.Boolean(), nullable=True))
    op.add_column("agents", sa.Column("outbound_ipv6", sa.String(45), nullable=True))
    op.add_column("agents", sa.Column("ipv6_note", sa.Text(), nullable=True))
    op.add_column("agent_tasks", sa.Column(
        "ipv6_wait_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("cloud_accounts", sa.Column(
        "ghost_ipv6", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("cloud_accounts", "ghost_ipv6")
    op.drop_column("agent_tasks", "ipv6_wait_until")
    op.drop_column("agents", "ipv6_note")
    op.drop_column("agents", "outbound_ipv6")
    op.drop_column("agents", "ipv6_ok")
