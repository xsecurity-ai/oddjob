"""Vuln.slack_tp_announced_at for the validated_only Slack level (#11).

Revision ID: b3e1c7a9d2f4
Revises: 6d8f32a4ce91
"""
from alembic import op
import sqlalchemy as sa

revision = "b3e1c7a9d2f4"
down_revision = "6d8f32a4ce91"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vulns", sa.Column("slack_tp_announced_at", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("vulns", "slack_tp_announced_at")
