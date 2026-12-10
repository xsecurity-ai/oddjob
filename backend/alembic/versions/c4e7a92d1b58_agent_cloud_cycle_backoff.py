"""agents: consecutive IP-cycle failures, for rotation backoff

`agents.cloud_cycle_failures` counts scheduled IP cycles that failed in a
row and `agents.cloud_cycle_failed_at` says when the last one did. The
rotation loop waits interval x 2^failures (capped at four hours) after a
failure instead of retrying every interval -- a region whose Elastic IP
quota is full was being retried by every Ghost every ten minutes.

The count is NOT NULL with a server default of 0, so every existing row
starts with a clean slate; the time is nullable (no failure yet).

Revision ID: c4e7a92d1b58
Revises: f2c9a4d81e36
"""
import sqlalchemy as sa

from alembic import op

revision = "c4e7a92d1b58"
down_revision = "f2c9a4d81e36"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("cloud_cycle_failures", sa.Integer(),
                                      server_default="0", nullable=False))
    op.add_column("agents", sa.Column("cloud_cycle_failed_at",
                                      sa.DateTime(timezone=True),
                                      nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "cloud_cycle_failed_at")
    op.drop_column("agents", "cloud_cycle_failures")
