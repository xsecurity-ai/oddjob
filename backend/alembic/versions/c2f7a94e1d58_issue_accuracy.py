"""asset version sources, final URLs, collateral moves and software cleanups

Revision ID: c2f7a94e1d58
Revises: b21f21e08e03
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "c2f7a94e1d58"
down_revision: Union[str, Sequence[str], None] = "b21f21e08e03"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("web_assets", sa.Column("version_source", sa.String(8)))
    op.add_column("web_assets", sa.Column("version_evidence", sa.Text()))
    op.add_column("web_assets", sa.Column("final_url", sa.Text()))

    op.add_column("discovered_assets", sa.Column("moved_at", sa.DateTime(timezone=True)))
    op.add_column("discovered_assets", sa.Column("moved_by", sa.String(128)))
    op.add_column("discovered_assets", sa.Column("moved_reason", sa.Text()))
    for column, table in (("target_id", "targets"), ("scope_entry_id", "project_scope")):
        op.add_column("discovered_assets", sa.Column(column, sa.Integer()))
        op.create_foreign_key(f"fk_discovered_assets_{column}", "discovered_assets",
                              table, [column], ["id"], ondelete="SET NULL")
        op.create_index(f"ix_discovered_assets_{column}", "discovered_assets", [column])

    op.create_table(
        "software_cleanups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run", sa.String(32), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("data", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("restored_at", sa.DateTime(timezone=True)))
    op.create_index("ix_software_cleanups_project_id", "software_cleanups", ["project_id"])
    op.create_index("ix_software_cleanups_run", "software_cleanups", ["run"])


def downgrade() -> None:
    op.drop_table("software_cleanups")
    for column in ("scope_entry_id", "target_id"):
        op.drop_index(f"ix_discovered_assets_{column}", "discovered_assets")
        op.drop_constraint(f"fk_discovered_assets_{column}", "discovered_assets",
                           type_="foreignkey")
        op.drop_column("discovered_assets", column)
    op.drop_column("discovered_assets", "moved_reason")
    op.drop_column("discovered_assets", "moved_by")
    op.drop_column("discovered_assets", "moved_at")
    for column in ("final_url", "version_evidence", "version_source"):
        op.drop_column("web_assets", column)
