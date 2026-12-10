"""ghosts: restarts, unclean exits, and interruptions counted apart

`agents.boot_id/boot_count/last_boot_at` count ghost PROCESS starts by
the random id each one sends at registration. `agents.unclean_exits`
and `agents.last_exit` record starts that followed a process which did
not stop cleanly, in the ghost's own words. `agents.interrupted_tasks`
and `last_interrupted_at` count tasks a ghost reported as interrupted
by its own stop.

`agent_tasks.interruptions` is how many times the agent running a task
died under it. Counted apart from `attempts`, so an agent-wide crash
(an OOM kill takes every task in the process) does not spend an attempt
on every task that merely shared the process with the cause.

The counters are NOT NULL with server_default 0 because the tables
have rows; the rest are nullable, where NULL is "never said".

Revision ID: f4c1a8e3b7d2
Revises: 2d330316ee3b
"""
import sqlalchemy as sa

from alembic import op

revision = "f4c1a8e3b7d2"
down_revision = "2d330316ee3b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("boot_id", sa.String(64), nullable=True))
    op.add_column("agents", sa.Column("boot_count", sa.Integer(),
                                      nullable=False, server_default="0"))
    op.add_column("agents", sa.Column("last_boot_at",
                                      sa.DateTime(timezone=True),
                                      nullable=True))
    op.add_column("agents", sa.Column("unclean_exits", sa.Integer(),
                                      nullable=False, server_default="0"))
    op.add_column("agents", sa.Column("last_exit", sa.Text(), nullable=True))
    op.add_column("agents", sa.Column("interrupted_tasks", sa.Integer(),
                                      nullable=False, server_default="0"))
    op.add_column("agents", sa.Column("last_interrupted_at",
                                      sa.DateTime(timezone=True),
                                      nullable=True))
    op.add_column("agent_tasks", sa.Column("interruptions", sa.Integer(),
                                           nullable=False,
                                           server_default="0"))


def downgrade() -> None:
    op.drop_column("agent_tasks", "interruptions")
    for col in ("last_interrupted_at", "interrupted_tasks", "last_exit",
                "unclean_exits", "last_boot_at", "boot_count", "boot_id"):
        op.drop_column("agents", col)
