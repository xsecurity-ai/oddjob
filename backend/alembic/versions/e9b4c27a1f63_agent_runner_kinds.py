"""agents: which task kinds a ghost's build can run

`agents.runner_kinds` is what the ghost says it has a runner for, at
registration. `agents.no_runner_kinds` is what it has been seen to
fail with "no runner for kind" -- the only way to know it of a build
that predates the first column. The dispatcher skips both, so a task
waits in the pool for a ghost that can run it instead of being failed
by every old ghost in turn.

Both nullable with no default: NULL is "never said", which dispatch
reads as unknown, and is exactly what every existing row means.

Revision ID: e9b4c27a1f63
Revises: d3a8e5f17c42
"""
import sqlalchemy as sa

from alembic import op

revision = "e9b4c27a1f63"
down_revision = "d3a8e5f17c42"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("runner_kinds", sa.Text(),
                                      nullable=True))
    op.add_column("agents", sa.Column("no_runner_kinds", sa.Text(),
                                      nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "no_runner_kinds")
    op.drop_column("agents", "runner_kinds")
