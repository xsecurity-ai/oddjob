"""Report numbers, ordering, revision severity and target snapshots.

Revision ID: 6d8f32a4ce91
Revises: 974597fd1106
"""
from alembic import op
import sqlalchemy as sa

revision = "6d8f32a4ce91"
down_revision = "974597fd1106"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("projects", sa.Column("next_report_number", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("reports", sa.Column("number", sa.Integer()))
    op.add_column("reports", sa.Column("position", sa.Integer()))
    op.execute("""WITH ranked AS (
        SELECT id, row_number() OVER (PARTITION BY project_id ORDER BY created_at, id) AS n
        FROM reports WHERE revision > 0)
        UPDATE reports SET number = ranked.n, position = ranked.n FROM ranked WHERE reports.id = ranked.id""")
    op.execute("""UPDATE projects SET next_report_number =
        COALESCE((SELECT MAX(number) + 1 FROM reports WHERE reports.project_id = projects.id), 1)""")
    op.create_unique_constraint("uq_reports_project_number", "reports", ["project_id", "number"])
    op.add_column("report_revisions", sa.Column("severity", sa.String(16)))
    op.create_check_constraint("ck_report_revision_severity", "report_revisions",
                               "severity IN ('critical','high','medium','low','info')")
    op.create_table("report_revision_targets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("revision_id", sa.Integer(), sa.ForeignKey("report_revisions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.Integer(), sa.ForeignKey("targets.id", ondelete="SET NULL")),
        sa.Column("label", sa.Text(), nullable=False),
        sa.UniqueConstraint("revision_id", "target_id", name="uq_report_revision_target"))
    op.create_index("ix_report_revision_targets_revision_id", "report_revision_targets", ["revision_id"])
    op.create_index("ix_report_revision_targets_target_id", "report_revision_targets", ["target_id"])


def downgrade():
    op.drop_table("report_revision_targets")
    op.drop_constraint("ck_report_revision_severity", "report_revisions", type_="check")
    op.drop_column("report_revisions", "severity")
    op.drop_constraint("uq_reports_project_number", "reports", type_="unique")
    op.drop_column("reports", "position")
    op.drop_column("reports", "number")
    op.drop_column("projects", "next_report_number")
