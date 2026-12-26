"""index what the health page asks for by time

Revision ID: 8c41d7e2b0a9
Revises: 43e99600bb1a
Create Date: 2026-12-26 12:00:00.000000

"""
from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = '8c41d7e2b0a9'
down_revision: str | Sequence[str] | None = '43e99600bb1a'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

INDEXES = (("ix_agent_tasks_finished", "agent_tasks", "finished_at"),
           ("ix_llm_calls_created", "llm_calls", "created_at"))


def upgrade() -> None:
    """Tasks by when they finished, and model calls by when they were made.

    The health page polls for the last hour and day of both, and neither
    column had an index of its own. Built CONCURRENTLY, outside the
    migration's transaction, because Ghosts write tasks all the time.
    """
    with op.get_context().autocommit_block():
        for name, table, column in INDEXES:
            op.create_index(name, table, [column], unique=False,
                            postgresql_concurrently=True, if_not_exists=True)


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for name, table, _column in INDEXES:
            op.drop_index(name, table_name=table,
                          postgresql_concurrently=True, if_exists=True)
