"""The native desktop recorder's trace, and per-origin TLS verification.

The recorder used to keep its steps in the operator's browser and save a
flow with a screenshot beside it. It now runs a real desktop: the Ghost
streams raw RFB to a viewer, and the browser reports the trace it observed
(the DOM events and the requests the page actually made). That trace is
what an authorised agent reads to build a sign-in, and what the account's
settings are derived from -- so it outlives the recording, and it has to be
stored.

# Two additive changes, and nothing else

`browser_jobs` gains the trace and what the recording was started as.
`test_accounts` gains `allow_invalid_tls`, which is the per-origin TLS
setting an operator flips from the Credentials tab (an application with a
self-signed certificate) and flips back. The browser's own flag is read
from the plan; this is the stored decision.

# Why every new column is NOT NULL-able-with-a-default or nullable

There is one populated table here in any deployment that has used the
feature, and `browser_jobs` may be. `allow_invalid_tls` is therefore added
with `server_default` so the existing rows get `false` explicitly rather
than the migration failing -- Alembic's `default=` is Python-side and would
leave them unset (see CLAUDE.md). Every trace column is nullable: a job
that never recorded, or a recording older than this revision, has no trace
and that is a fact, not an empty document.

Revision ID: c9d2a4e6f8b1
Revises: b7c1e9d4a2f6
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c9d2a4e6f8b1"
down_revision: Union[str, Sequence[str], None] = "b7c1e9d4a2f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("browser_jobs",
                  sa.Column("recording_kind", sa.String(length=16), nullable=True))
    op.add_column("browser_jobs",
                  sa.Column("allow_invalid_tls", sa.Boolean(), nullable=False,
                            server_default=sa.text("false")))
    op.add_column("browser_jobs", sa.Column("trace_sealed", sa.LargeBinary(), nullable=True))
    op.add_column("browser_jobs", sa.Column("trace_nonce", sa.String(length=64), nullable=True))
    op.add_column("browser_jobs", sa.Column("trace_key_version", sa.Integer(), nullable=True))
    op.add_column("browser_jobs", sa.Column("trace_events", sa.Integer(), nullable=True))
    op.add_column("browser_jobs", sa.Column("trace_bytes", sa.Integer(), nullable=True))
    op.add_column("browser_jobs", sa.Column("trace_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("browser_jobs", sa.Column("trace_dropped", sa.Integer(), nullable=True))
    op.add_column("browser_jobs",
                  sa.Column("replay_task_id", sa.Integer(),
                            sa.ForeignKey("agent_tasks.id", ondelete="SET NULL"),
                            nullable=True))
    op.create_index("ix_browser_jobs_replay_task_id", "browser_jobs",
                    ["replay_task_id"])
    # Server-side default as well as the Python one: a row written by an
    # older process against this schema must not be NULL where the model
    # says bool.
    op.add_column("test_accounts",
                  sa.Column("allow_invalid_tls", sa.Boolean(), nullable=False,
                            server_default=sa.text("false")))


def downgrade() -> None:
    op.drop_column("test_accounts", "allow_invalid_tls")
    op.drop_index("ix_browser_jobs_replay_task_id", table_name="browser_jobs")
    op.drop_column("browser_jobs", "replay_task_id")
    for name in ("trace_dropped", "trace_at", "trace_bytes", "trace_events",
                 "trace_key_version", "trace_nonce", "trace_sealed",
                 "allow_invalid_tls", "recording_kind"):
        op.drop_column("browser_jobs", name)
