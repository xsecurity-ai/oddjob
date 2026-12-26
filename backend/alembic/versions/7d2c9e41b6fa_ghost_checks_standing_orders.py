"""standing orders for the Ghost's own checks, and what they have waiting

Five switches on a project, all off, so nothing starts on an upgrade; how
far the sweep behind them has read; and the table it writes.

Revision ID: 7d2c9e41b6fa
Revises: c70151ec0eb1
"""
import sqlalchemy as sa

from alembic import op

revision = "7d2c9e41b6fa"
down_revision = "c70151ec0eb1"
branch_labels = None
depends_on = None

_SWITCHES = ("auto_params", "auto_graphql", "auto_shares", "auto_xss")


def upgrade() -> None:
    for name in _SWITCHES:
        op.add_column("projects", sa.Column(
            name, sa.Boolean(), nullable=False, server_default="false"))
    op.add_column("projects", sa.Column(
        "auto_jwt", sa.String(16), nullable=False, server_default="off"))
    op.add_column("projects", sa.Column("scan_cursor", sa.String(160)))
    op.create_table(
        "scan_candidates",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("subject_key", sa.String(64), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("web_id", sa.Integer()),
        sa.Column("token", sa.String(16)),
        sa.Column("queued_at", sa.DateTime(timezone=True)),
        sa.Column("task_id", sa.Integer()),
        sa.Column("looked_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "kind", "subject_key", name="uq_scan_candidate"),
    )


def downgrade() -> None:
    op.drop_table("scan_candidates")
    op.drop_column("projects", "scan_cursor")
    op.drop_column("projects", "auto_jwt")
    for name in reversed(_SWITCHES):
        op.drop_column("projects", name)
