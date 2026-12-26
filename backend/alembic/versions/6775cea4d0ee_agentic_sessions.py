"""agentic sessions

Revision ID: 6775cea4d0ee
Revises: 621ceaa0c67d
Create Date: 2026-12-26

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6775cea4d0ee'
down_revision: Union[str, Sequence[str], None] = '621ceaa0c67d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_OPEN = "('proposed', 'queued', 'running', 'waiting', 'paused')"


def _missing(table: str, column: str) -> bool:
    return column not in {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    for col in ("agentic_testing", "agentic_auto_approve"):
        if _missing("projects", col):
            op.add_column("projects", sa.Column(
                col, sa.Boolean(), server_default=sa.false(), nullable=False))
    for col in ("agentic_by_id", "agentic_auto_by_id"):
        if _missing("projects", col):
            op.add_column("projects", sa.Column(col, sa.Integer(), nullable=True))
            op.create_foreign_key(f"fk_projects_{col}", "projects", "users",
                                  [col], ["id"], ondelete="SET NULL")
            op.create_index(f"ix_projects_{col}", "projects", [col])
    if _missing("approvals", "ran_at"):
        op.add_column("approvals", sa.Column(
            "ran_at", sa.DateTime(timezone=True), nullable=True))
    if _missing("agent_missions", "kind"):
        op.add_column("agent_missions", sa.Column(
            "kind", sa.String(16), server_default="mission", nullable=False))
        op.add_column("agent_missions", sa.Column("target_id", sa.Integer(), nullable=True))
        op.add_column("agent_missions", sa.Column("scan_gen", sa.Integer(), nullable=True))
        op.add_column("agent_missions", sa.Column(
            "blocked_since", sa.DateTime(timezone=True), nullable=True))
        op.create_foreign_key(
            "fk_agent_missions_target_id", "agent_missions", "targets",
            ["target_id"], ["id"], ondelete="SET NULL")
        op.create_index("ix_agent_missions_target_id", "agent_missions", ["target_id"])
        # The one-per-project rule is for missions only from here on.
        op.drop_index("uq_agent_missions_active", table_name="agent_missions")
        op.create_index(
            "uq_agent_missions_active", "agent_missions", ["project_id"], unique=True,
            postgresql_where=sa.text(
                "status IN ('running', 'waiting', 'paused') AND kind = 'mission'"))
        op.create_index(
            "uq_agent_sessions_open", "agent_missions", ["project_id", "target_id"],
            unique=True, postgresql_where=sa.text(
                f"kind = 'session' AND status IN {_OPEN}"))
        op.create_index(
            "uq_agent_sessions_generation", "agent_missions",
            ["project_id", "target_id", "scan_gen"], unique=True,
            postgresql_where=sa.text("kind = 'session'"))


def downgrade() -> None:
    # Sessions have no meaning to the earlier schema, and several live ones on
    # a project would break its one-per-project index.
    op.execute("DELETE FROM agent_missions WHERE kind = 'session'")
    for name in ("uq_agent_sessions_generation", "uq_agent_sessions_open",
                 "uq_agent_missions_active", "ix_agent_missions_target_id"):
        op.drop_index(name, table_name="agent_missions")
    op.drop_constraint("fk_agent_missions_target_id", "agent_missions", type_="foreignkey")
    for col in ("blocked_since", "scan_gen", "target_id", "kind"):
        op.drop_column("agent_missions", col)
    op.create_index(
        "uq_agent_missions_active", "agent_missions", ["project_id"], unique=True,
        postgresql_where=sa.text("status IN ('running', 'waiting', 'paused')"))
    op.drop_column("approvals", "ran_at")
    for col in ("agentic_by_id", "agentic_auto_by_id"):
        op.drop_index(f"ix_projects_{col}", table_name="projects")
        op.drop_constraint(f"fk_projects_{col}", "projects", type_="foreignkey")
        op.drop_column("projects", col)
    for col in ("agentic_testing", "agentic_auto_approve"):
        op.drop_column("projects", col)
