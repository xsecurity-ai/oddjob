"""agent missions

Revision ID: 8d5e8468c654
Revises: 143cc7ecdbab
Create Date: 2026-12-24 21:40:45.585554

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '8d5e8468c654'
down_revision: Union[str, Sequence[str], None] = '143cc7ecdbab'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    have = sa.inspect(op.get_bind()).get_table_names()
    if "agent_missions" not in have:
        def when(name, nullable=True):
            return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)

        def count(name):
            return sa.Column(name, sa.Integer(), server_default="0", nullable=False)

        op.create_table(
            "agent_missions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("session_id", sa.Integer(),
                      sa.ForeignKey("agent_sessions.id", ondelete="CASCADE"), nullable=False),
            sa.Column("owner_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("goal", sa.Text(), nullable=False),
            sa.Column("status", sa.String(16), server_default="running", nullable=False),
            sa.Column("reason", sa.Text(), nullable=True),
            sa.Column("report", sa.Text(), nullable=True),
            sa.Column("max_turns", sa.Integer(), nullable=False),
            sa.Column("max_tokens", sa.Integer(), nullable=False),
            count("turns_used"), count("tokens_used"), count("errors"), count("idle"),
            when("deadline", False), when("next_run_at", False),
            when("last_turn_at"), when("finished_at"),
            sa.Column("lease_owner", sa.String(36), nullable=True),
            when("lease_until"),
            sa.Column("in_turn", sa.Boolean(), server_default=sa.false(), nullable=False),
            when("created_at", False), when("updated_at", False),
        )
        for col in ("project_id", "session_id", "owner_id"):
            op.create_index(f"ix_agent_missions_{col}", "agent_missions", [col])
        op.create_index("ix_agent_missions_due", "agent_missions", ["status", "next_run_at"])
        op.create_index(
            "uq_agent_missions_active", "agent_missions", ["project_id"], unique=True,
            postgresql_where=sa.text("status IN ('running', 'waiting', 'paused')"))
    for table in ("agent_tasks", "vulns", "targets"):
        cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}
        if "mission_id" not in cols:
            op.add_column(table, sa.Column("mission_id", sa.Integer(), nullable=True))
            op.create_foreign_key(
                f"fk_{table}_mission_id", table, "agent_missions",
                ["mission_id"], ["id"], ondelete="SET NULL")
            op.create_index(f"ix_{table}_mission_id", table, ["mission_id"])


def downgrade() -> None:
    for table in ("agent_tasks", "vulns", "targets"):
        op.drop_index(f"ix_{table}_mission_id", table_name=table)
        op.drop_constraint(f"fk_{table}_mission_id", table, type_="foreignkey")
        op.drop_column(table, "mission_id")
    op.drop_table("agent_missions")
