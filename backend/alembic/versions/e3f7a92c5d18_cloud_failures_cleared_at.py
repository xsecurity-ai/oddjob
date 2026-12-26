"""When a person last fixed or tested a cloud account

Launches that failed before then no longer hold back the next try.

Revision ID: e3f7a92c5d18
Revises: b21f21e08e03
"""
import sqlalchemy as sa

from alembic import op

revision = "e3f7a92c5d18"
down_revision = "b21f21e08e03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cloud_accounts", sa.Column(
        "failures_cleared_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("cloud_accounts", "failures_cleared_at")
