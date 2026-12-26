"""Require Approval per tool, delete confirmations, and who asked for an approval

Revision ID: c7a41e52d9b0
Revises: d946bb31294f
Create Date: 2026-12-26
"""
import sqlalchemy as sa
from alembic import op

revision = "c7a41e52d9b0"
down_revision = "d946bb31294f"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Off for every project, whatever its auto-approve says: that was switched
    # on before a session could edit or delete anything.
    op.add_column("projects", sa.Column("agentic_auto_edit", sa.Boolean(),
                                        nullable=False, server_default="false"))
    op.create_table(
        "tool_policies",
        sa.Column("name", sa.String(128), primary_key=True),
        sa.Column("require_approval", sa.Boolean(), nullable=False),
        sa.Column("updated_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_tool_policies_updated_by_id", "tool_policies",
                    ["updated_by_id"])
    op.create_table(
        "tool_confirmations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE")),
        sa.Column("call_hash", sa.String(64), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("preview", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True)),
    )
    for col in ("user_id", "project_id", "expires_at"):
        op.create_index(f"ix_tool_confirmations_{col}", "tool_confirmations", [col])
    op.add_column("approvals", sa.Column("preview", sa.Text()))
    op.add_column("approvals", sa.Column("requested_by_id", sa.Integer()))
    op.create_foreign_key("fk_approvals_requested_by_id", "approvals", "users",
                          ["requested_by_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_approvals_requested_by_id", "approvals",
                    ["requested_by_id"])
    op.add_column("approvals", sa.Column("min_role", sa.String(16),
                                         nullable=False, server_default="user"))
    op.add_column("agent_sessions", sa.Column("turbo_by_id", sa.Integer()))
    op.create_foreign_key("fk_agent_sessions_turbo_by_id", "agent_sessions",
                          "users", ["turbo_by_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_agent_sessions_turbo_by_id", "agent_sessions",
                    ["turbo_by_id"])
    op.add_column("api_keys", sa.Column("bypass_approvals", sa.Boolean(),
                                        nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("projects", "agentic_auto_edit")
    op.drop_column("api_keys", "bypass_approvals")
    op.drop_index("ix_agent_sessions_turbo_by_id", table_name="agent_sessions")
    op.drop_constraint("fk_agent_sessions_turbo_by_id", "agent_sessions",
                       type_="foreignkey")
    op.drop_column("agent_sessions", "turbo_by_id")
    op.drop_column("approvals", "min_role")
    op.drop_index("ix_approvals_requested_by_id", table_name="approvals")
    op.drop_constraint("fk_approvals_requested_by_id", "approvals",
                       type_="foreignkey")
    op.drop_column("approvals", "requested_by_id")
    op.drop_column("approvals", "preview")
    op.drop_table("tool_confirmations")
    op.drop_table("tool_policies")
