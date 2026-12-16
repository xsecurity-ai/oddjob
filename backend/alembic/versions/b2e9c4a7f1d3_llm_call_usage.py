"""Per-call LLM usage accounting (the agent call-log).

One row per model call the in-product agent makes -- the chat
assistant, the remediation and PoC workers, the Slack bot -- carrying
the tokens the provider billed, normalised across providers, the number
of model round-trips, and the timing. feat-02's budget enforces its
caps against a SUM over these rows, so the token columns are NOT NULL
with a server_default: a budget reading a NULL as zero and a missing row
as zero would be two different bugs, and neither can arise here.

`project_id` is nullable: the all-engagements chat belongs to no single
project and so has nothing to charge, but the call is still recorded.

Revision ID: b2e9c4a7f1d3
Revises: a3f8c2d61b47
"""
from alembic import op
import sqlalchemy as sa

revision = "b2e9c4a7f1d3"
down_revision = "a3f8c2d61b47"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "llm_calls",
        sa.Column("id", sa.Integer(), primary_key=True),
        # Nullable: the all-engagements chat has no project to charge.
        # CASCADE so deleting a project takes its spend record with it;
        # the (project_id, created_at) index below covers this delete.
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=True),
        # The chat thread, when the call was part of one. CASCADE and
        # indexed because a deleted thread must take its calls with it.
        sa.Column("session_id", sa.Integer(),
                  sa.ForeignKey("agent_sessions.id", ondelete="CASCADE"),
                  nullable=True),
        sa.Column("user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("kind", sa.String(32), nullable=False,
                  server_default="chat"),
        sa.Column("label", sa.String(200), nullable=True),
        sa.Column("provider", sa.String(16), nullable=False,
                  server_default=""),
        sa.Column("model", sa.String(128), nullable=False,
                  server_default=""),
        # NOT NULL with a server_default: a populated table could not be
        # migrated otherwise, and a reader must never coalesce a NULL
        # count. See CLAUDE.md, "Alembic: default= is Python-side."
        sa.Column("prompt_tokens", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("completion_tokens", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("cache_read_tokens", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("cache_write_tokens", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("total_tokens", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("turns", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("stop_reason", sa.String(32), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    # Budget sums and the call-log both read "this project, newest
    # first"; project_id leads so this also covers the delete through
    # the project FK.
    op.create_index("ix_llm_calls_project_created", "llm_calls",
                    ["project_id", "created_at"])
    # The session FK is deleted through, and the per-thread log reads
    # on it.
    op.create_index("ix_llm_calls_session", "llm_calls", ["session_id"])


def downgrade() -> None:
    op.drop_index("ix_llm_calls_session", table_name="llm_calls")
    op.drop_index("ix_llm_calls_project_created", table_name="llm_calls")
    op.drop_table("llm_calls")
