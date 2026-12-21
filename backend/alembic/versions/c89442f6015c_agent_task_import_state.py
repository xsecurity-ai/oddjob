"""Deferred-import state on agent tasks.

A scan result's import is the memory-heavy half of the result handler,
and a fleet reporting large crawls at once parsed one document per
in-flight request into resident memory together — enough to OOM the
single-worker process. `import_state` lets the handler shed that work:
"pending" marks a result whose import was deferred, and the one
`importwork` worker drains those one at a time. NULL is the ordinary
path (imported inline, or nothing to import); "error" is a deferred
import that failed unexpectedly and is left set so it is not retried
for ever.

Nullable with no server default: existing rows are the ordinary path and
read correctly as NULL. Indexed because the worker selects on it.

Revision ID: c89442f6015c
Revises: e51a06bd2c38
"""
from alembic import op
import sqlalchemy as sa

revision = "c89442f6015c"
down_revision = "e51a06bd2c38"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Guarded: production has hand-added columns, and a column already
    # present would make add_column fail the whole upgrade. Add it only
    # if the table does not already carry it.
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = {c["name"] for c in insp.get_columns("agent_tasks")}
    if "import_state" not in cols:
        op.add_column("agent_tasks",
                      sa.Column("import_state", sa.String(length=16),
                                nullable=True))
    idx = {i["name"] for i in insp.get_indexes("agent_tasks")}
    if "ix_agent_tasks_import_state" not in idx:
        op.create_index("ix_agent_tasks_import_state", "agent_tasks",
                        ["import_state"])


def downgrade() -> None:
    op.drop_index("ix_agent_tasks_import_state", table_name="agent_tasks")
    op.drop_column("agent_tasks", "import_state")
