"""Lifecycle table for operator-driven browser sessions (feat-11, inert slice).

A live browser session held against an in-scope host is stateful across
requests, so it needs a row -- unlike `replay`, which is one request and
keeps nothing. This table is deliberately thin and holds NO secrets: the
cookie jar, CDP handle and profile stay on the ghost. See the
`BrowserSession` model docstring for why each column is here and which
ones this inert slice does not yet write.

Revision ID: 35bb152f4ea4
Revises: b2f7a4c91d6e
"""

import sqlalchemy as sa

from alembic import op

revision = "35bb152f4ea4"
down_revision = "b2f7a4c91d6e"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "browser_sessions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "project_id",
            sa.Integer(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        # The in-scope host. CASCADE: a session about a host that is no
        # longer a target is a session about nothing.
        sa.Column(
            "target_id", sa.Integer(), sa.ForeignKey("targets.id", ondelete="CASCADE"), index=True
        ),
        # The ghost that will host the browser. SET NULL so retiring a ghost
        # does not delete the session's lifecycle record. Null in this slice.
        sa.Column("agent_id", sa.Integer(), sa.ForeignKey("agents.id", ondelete="SET NULL")),
        # Capture label -> feat-05 `sources = "capture:<identity>"`.
        sa.Column("identity", sa.String(64), nullable=False, server_default="anon"),
        # requested|live|operator|idle|closed|failed (only the first three of
        # those occur in this inert slice).
        sa.Column("state", sa.String(16), nullable=False, server_default="requested"),
        sa.Column("opened_by_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("opened_by_name", sa.String(100)),
        # The operator drive-lock and its idle timeout. Unused here; present
        # so the live-session slice needs no second migration.
        sa.Column("lock_holder_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("lock_expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    # The common read: this project's sessions, newest activity first.
    op.create_index(
        "ix_browser_sessions_project_seen", "browser_sessions", ["project_id", "last_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_browser_sessions_project_seen", table_name="browser_sessions")
    op.drop_table("browser_sessions")
