"""autoscaling: grow and shrink a cloud account's Ghost fleet to fit the work

`cloud_accounts` gains the switch (`autoscale_enabled`, off), the one operator
threshold (`autoscale_hours`, 6) and the regions it may launch into
(`autoscale_regions`, NULL = all). `agents` gains `autoscaled` — set on a Ghost
the autoscaler launched, the only ones it will ever terminate — and
`drain_requested_at`, the cordon mark the dispatcher reads so a draining Ghost
is handed no new work. All non-null columns carry server defaults, so existing
rows adopt them with no backfill.

Revision ID: 853e3efad67f
Revises: f4d9a1c6e3b8
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '853e3efad67f'
down_revision: Union[str, Sequence[str], None] = "f4d9a1c6e3b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "cloud_accounts",
        sa.Column("autoscale_enabled", sa.Boolean(), nullable=False,
                  server_default="false"))
    op.add_column(
        "cloud_accounts",
        sa.Column("autoscale_hours", sa.Float(), nullable=False,
                  server_default="6"))
    op.add_column(
        "cloud_accounts",
        sa.Column("autoscale_regions", sa.String(length=600), nullable=True))
    op.add_column(
        "cloud_accounts",
        sa.Column("autoscale_min", sa.Integer(), nullable=False,
                  server_default="1"))
    op.add_column(
        "cloud_accounts",
        sa.Column("autoscale_max", sa.Integer(), nullable=True))
    op.add_column(
        "agents",
        sa.Column("autoscaled", sa.Boolean(), nullable=False,
                  server_default="false"))
    op.add_column(
        "agents",
        sa.Column("drain_requested_at", sa.DateTime(timezone=True),
                  nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "drain_requested_at")
    op.drop_column("agents", "autoscaled")
    op.drop_column("cloud_accounts", "autoscale_max")
    op.drop_column("cloud_accounts", "autoscale_min")
    op.drop_column("cloud_accounts", "autoscale_regions")
    op.drop_column("cloud_accounts", "autoscale_hours")
    op.drop_column("cloud_accounts", "autoscale_enabled")
