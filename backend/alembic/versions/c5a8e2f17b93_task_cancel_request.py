"""cancel a running ghost task

Two nullable timestamps on `agent_tasks`: when an operator asked for a
running task to be stopped, and when the ghost holding it acknowledged
that. NULL is "nobody asked", which is every existing row, so there is
nothing to backfill.

Columns rather than a new status word: every slot count and reaper reads
`status IN ('claimed', 'running')`, and a task being cancelled is still on
the ghost, still holding the slot, until the ghost says it has stopped.

Guarded, as every add_column is here: production has had columns added
by hand before, and an upgrade that dies on "column already exists"
leaves the container restarting rather than serving.

Revision ID: c5a8e2f17b93
Revises: c4d2a7e19b63
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'c5a8e2f17b93'
down_revision: Union[str, Sequence[str], None] = "c4d2a7e19b63"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

COLUMNS = ("cancel_requested_at", "cancel_acked_at")


def _columns() -> set[str]:
    return {c["name"] for c in
            sa.inspect(op.get_bind()).get_columns("agent_tasks")}


def upgrade() -> None:
    have = _columns()
    for name in COLUMNS:
        if name not in have:
            op.add_column("agent_tasks",
                          sa.Column(name, sa.DateTime(timezone=True),
                                    nullable=True))


def downgrade() -> None:
    have = _columns()
    for name in reversed(COLUMNS):
        if name in have:
            op.drop_column("agent_tasks", name)
