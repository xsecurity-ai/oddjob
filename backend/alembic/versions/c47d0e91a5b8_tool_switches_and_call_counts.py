"""tool switches and call counts

Revision ID: c47d0e91a5b8
Revises: b21f21e08e03
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c47d0e91a5b8"
down_revision: str | Sequence[str] | None = "b21f21e08e03"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("tool_policies", sa.Column(
        "enabled", sa.Boolean(), nullable=False, server_default="true"))
    op.create_table(
        "tool_call_days",
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("tool", sa.String(128), primary_key=True),
        sa.Column("agent", sa.String(16), primary_key=True),
        sa.Column("calls", sa.Integer(), nullable=False),
        sa.Column("failed", sa.Integer(), nullable=False))


def downgrade() -> None:
    op.drop_table("tool_call_days")
    op.drop_column("tool_policies", "enabled")
