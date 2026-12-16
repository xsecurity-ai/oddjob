"""Interception / approval gate: rules, decisions, and per-thread turbo.

feat-03, first slice. An agent action can be held for a human to approve
or refused outright by a rule the operator wrote; every decision records
its decider. See app/agent/gate.py for the matcher and the enforcement
hook, and app/models.py (ApprovalRule, Approval) for the columns.

Three changes:
  * `agent_sessions.turbo` -- the per-thread auto-approve switch. NOT
    NULL needs a server_default; guarded so a re-run is a no-op.
  * `approval_rules` -- the rules.
  * `approvals` -- the decisions, pending and settled.

Every foreign key is indexed, and the two hot read keys
(project+status, subject_key+status) carry composite indexes. No long
text is indexed.

Revision ID: d9f2a7c04b16
Revises: 45621108b157
"""
import sqlalchemy as sa

from alembic import op

revision = "d9f2a7c04b16"
down_revision = "45621108b157"
branch_labels = None
depends_on = None


def _has_column(table: str, column: str) -> bool:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    return any(c["name"] == column for c in insp.get_columns(table))


def _has_table(table: str) -> bool:
    bind = op.get_bind()
    return sa.inspect(bind).has_table(table)


def upgrade() -> None:
    # The per-thread turbo switch. Guarded: a column that is already
    # there (a re-run, a merge that landed it first) is left alone.
    if not _has_column("agent_sessions", "turbo"):
        op.add_column(
            "agent_sessions",
            # server_default, because the column is NOT NULL and every
            # existing thread predates it.
            sa.Column("turbo", sa.Boolean(), nullable=False,
                      server_default="0"))

    if not _has_table("approval_rules"):
        op.create_table(
            "approval_rules",
            sa.Column("id", sa.Integer(), primary_key=True),
            # Null = site-wide. CASCADE with the engagement it scopes.
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="CASCADE")),
            sa.Column("name", sa.String(200), nullable=False),
            sa.Column("pattern_type", sa.String(16), nullable=False),
            sa.Column("pattern", sa.Text(), nullable=False),
            sa.Column("effect", sa.String(16), nullable=False,
                      server_default="require"),
            sa.Column("enabled", sa.Boolean(), nullable=False,
                      server_default="1"),
            sa.Column("created_by_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        # Index every FK.
        op.create_index("ix_approval_rules_project_id", "approval_rules",
                        ["project_id"])
        op.create_index("ix_approval_rules_created_by_id", "approval_rules",
                        ["created_by_id"])
        # The decision-time read: enabled rules for a project + site-wide.
        op.create_index("ix_approval_rules_scope", "approval_rules",
                        ["project_id", "enabled"])

    if not _has_table("approvals"):
        op.create_table(
            "approvals",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="CASCADE")),
            sa.Column("session_id", sa.Integer(),
                      sa.ForeignKey("agent_sessions.id", ondelete="CASCADE")),
            sa.Column("tool_name", sa.String(128), nullable=False),
            sa.Column("subject", sa.Text(), nullable=False),
            sa.Column("command", sa.Text()),
            sa.Column("subject_key", sa.String(64), nullable=False),
            sa.Column("rule_id", sa.Integer(),
                      sa.ForeignKey("approval_rules.id", ondelete="SET NULL")),
            sa.Column("status", sa.String(16), nullable=False,
                      server_default="pending"),
            sa.Column("decided_by", sa.String(16)),
            sa.Column("decided_by_user_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL")),
            sa.Column("decided_at", sa.DateTime(timezone=True)),
            sa.Column("note", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        # Every FK indexed.
        op.create_index("ix_approvals_project_id", "approvals", ["project_id"])
        op.create_index("ix_approvals_session_id", "approvals", ["session_id"])
        op.create_index("ix_approvals_rule_id", "approvals", ["rule_id"])
        op.create_index("ix_approvals_decided_by_user_id", "approvals",
                        ["decided_by_user_id"])
        op.create_index("ix_approvals_subject_key", "approvals",
                        ["subject_key"])
        # The two hot composite reads.
        op.create_index("ix_approvals_project_status", "approvals",
                        ["project_id", "status"])
        op.create_index("ix_approvals_key_status", "approvals",
                        ["subject_key", "status"])


def downgrade() -> None:
    if _has_table("approvals"):
        op.drop_table("approvals")
    if _has_table("approval_rules"):
        op.drop_table("approval_rules")
    if _has_column("agent_sessions", "turbo"):
        op.drop_column("agent_sessions", "turbo")
