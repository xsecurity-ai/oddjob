"""Add operator-entered WAF observations to targets.

Revision ID: f5cb1a027e64
Revises: 4b7683795e50
"""
import sqlalchemy as sa
from alembic import op

revision = "f5cb1a027e64"
down_revision = "4b7683795e50"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("observed_waf", sa.String(255)))
    op.add_column("targets", sa.Column("reachability", sa.String(16),
                                       nullable=False, server_default="unknown"))
    op.add_column("targets", sa.Column("waf_notes", sa.Text()))


def downgrade() -> None:
    op.drop_column("targets", "waf_notes")
    op.drop_column("targets", "reachability")
    op.drop_column("targets", "observed_waf")
