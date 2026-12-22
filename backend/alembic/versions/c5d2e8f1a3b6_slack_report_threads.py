"""slack_report_threads: the thread a report was drafted into (#8).

Revision ID: c5d2e8f1a3b6
Revises: b3e1c7a9d2f4
"""
from alembic import op
import sqlalchemy as sa

revision = "c5d2e8f1a3b6"
down_revision = "b3e1c7a9d2f4"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "slack_report_threads",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("channel", sa.String(32), nullable=False),
        sa.Column("thread_ts", sa.String(32), nullable=False),
        sa.Column("report_id", sa.Integer(),
                  sa.ForeignKey("reports.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("channel", "thread_ts", name="uq_slack_report_thread"))
    op.create_index("ix_slack_report_threads_report_id", "slack_report_threads", ["report_id"])


def downgrade():
    op.drop_table("slack_report_threads")
