"""indexes for paging and date-filtering agent tasks

Revision ID: 5aef9f9b577b
Revises: 43e99600bb1a
Create Date: 2026-12-26 10:59:20.440357

"""
from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = '5aef9f9b577b'
down_revision: Union[str, Sequence[str], None] = '43e99600bb1a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


#: Spelled out rather than read from app.models: a migration records what was done.
_INDEXES = (("ix_agent_tasks_project_id_id", "id"),
            ("ix_agent_tasks_project_created", "created_at"),
            ("ix_agent_tasks_project_started", "started_at"),
            ("ix_agent_tasks_project_finished", "finished_at"))


def upgrade() -> None:
    """Composite indexes for the task list's keyset pages and date windows.

    Built CONCURRENTLY, outside the migration's transaction: agent_tasks is
    large and written on every claim and result, and a plain CREATE INDEX
    would block those for the length of the build. IF NOT EXISTS so a retry
    after an interrupted deploy does not fail -- an INVALID index left by an
    interrupted build must be dropped by hand.
    """
    with op.get_context().autocommit_block():
        for name, column in _INDEXES:
            op.create_index(name, "agent_tasks", ["project_id", column],
                            postgresql_concurrently=True, if_not_exists=True)


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for name, _ in _INDEXES:
            op.drop_index(name, table_name="agent_tasks",
                          postgresql_concurrently=True, if_exists=True)
