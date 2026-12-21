"""agent sessions can belong to one target

A target's agent session is the working context for that host: it is
opened from the host's window, found again from it, and never closed.
`target_id` null is an ordinary engagement-wide thread, which every
existing row already is, so nothing is backfilled.

Guarded, because production has had columns added by hand before and
an `add_column` that already exists aborts the whole upgrade.

Indexed, because the foreign key cascades from `targets` and an
unindexed FK turns every target delete into a scan of this table.

Revision ID: d2d5677d01f9
Revises: f6a7b8c9d0e1
Create Date: 2026-12-08
"""
import sqlalchemy as sa

from alembic import op

revision = "d2d5677d01f9"
down_revision = "f6a7b8c9d0e1"
branch_labels = None
depends_on = None


def _columns() -> set[str]:
    return {c["name"] for c in
            sa.inspect(op.get_bind()).get_columns("agent_sessions")}


def _indexes() -> set[str]:
    return {i["name"] for i in
            sa.inspect(op.get_bind()).get_indexes("agent_sessions")}


def upgrade() -> None:
    if "target_id" not in _columns():
        with op.batch_alter_table("agent_sessions") as b:
            b.add_column(sa.Column("target_id", sa.Integer(), nullable=True))
            b.create_foreign_key(
                "fk_agent_sessions_target_id_targets", "targets",
                ["target_id"], ["id"], ondelete="CASCADE")
    if "ix_agent_sessions_target_id" not in _indexes():
        op.create_index("ix_agent_sessions_target_id", "agent_sessions",
                        ["target_id"])


def downgrade() -> None:
    if "ix_agent_sessions_target_id" in _indexes():
        op.drop_index("ix_agent_sessions_target_id",
                      table_name="agent_sessions")
    if "target_id" in _columns():
        with op.batch_alter_table("agent_sessions") as b:
            b.drop_constraint("fk_agent_sessions_target_id_targets",
                              type_="foreignkey")
            b.drop_column("target_id")
