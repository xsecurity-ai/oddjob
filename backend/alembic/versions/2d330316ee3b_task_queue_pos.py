"""ghost tasks: named priority bands and a hand-placed queue position

`agent_tasks.queue_pos`, nullable BIGINT. NULL is "wherever fairness
puts it" and is what every existing row gets; an operator moving a
task writes a negative (ahead of the fair middle of its band) or a
positive (behind it). See `app/taskqueue.py`.

The backfill undoes the first reorder endpoint, which moved tasks by
doing arithmetic on `priority`: "top" wrote max+1, "bottom" min-1, so a
normal task could hold 1 or -1 and an interactive one 101. Those are
not bands. Each such row is put back in the band it behaves like --
high from 100 up, normal below -- and, if it is still queued, the
distance it had been pushed becomes its `queue_pos`, so the order the
operator arranged survives: 101 -> high, pinned one ahead; -1 ->
normal, pinned one behind. Rows already on a band value (-100, 0, 100,
200) are untouched, which on a fleet that never used the reorder menu
is every row. So is a launched task (1000 and up, PRIORITY_LAUNCH):
that sits above every band on purpose and must keep going out first.

Downgrade drops the column. The normalised priorities stay normalised:
they are valid values for the old code too.

Revision ID: 2d330316ee3b
Revises: c4f9a2d7e1b6
"""
import sqlalchemy as sa

from alembic import op

revision = "2d330316ee3b"
down_revision = "c4f9a2d7e1b6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agent_tasks", sa.Column("queue_pos", sa.BigInteger(),
                                           nullable=True))
    # Position first, while `priority` still holds the pushed number.
    op.execute("""
        UPDATE agent_tasks
           SET queue_pos = NULLIF(
                 (CASE WHEN priority >= 100 THEN 100 ELSE 0 END) - priority, 0)
         WHERE status = 'queued'
           AND priority NOT IN (-100, 0, 100, 200)
           AND priority < 1000
    """)
    op.execute("""
        UPDATE agent_tasks
           SET priority = CASE WHEN priority >= 100 THEN 100 ELSE 0 END
         WHERE priority NOT IN (-100, 0, 100, 200)
           AND priority < 1000
    """)


def downgrade() -> None:
    op.drop_column("agent_tasks", "queue_pos")
