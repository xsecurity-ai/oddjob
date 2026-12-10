"""ghosts: OOM-killed child scanners counted apart, and per-kind limits

`agent_tasks.oom_kills` is how many times a ghost reported this task's
scanner process killed by the kernel's OOM killer. Counted apart from
`attempts`: an OOM kill says the ghost was short of memory, not that the
task is wrong, and charging it an attempt is how 25 nuclei_dast tasks
failed on a constrained fleet. NOT NULL with server_default 0 because
the table has rows.

`agent_tasks.oom_agent_id` is the ghost that last OOM-killed it, so the
next hand-out can prefer another one. Deliberately not a foreign key: it
is a routing hint, a deleted ghost's id matches nothing, and a foreign
key would need an index for agent deletes to stay fast.

`projects.ghost_kind_limits` is a JSON object {kind: max per ghost}, for
"no more than one nuclei_dast on any ghost at once". NULL is no limits.

Revision ID: c73cf503c064
Revises: f4c1a8e3b7d2
"""
import sqlalchemy as sa

from alembic import op

revision = "c73cf503c064"
down_revision = "f4c1a8e3b7d2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agent_tasks", sa.Column("oom_kills", sa.Integer(),
                                           nullable=False,
                                           server_default="0"))
    op.add_column("agent_tasks", sa.Column("oom_agent_id", sa.Integer(),
                                           nullable=True))
    op.add_column("projects", sa.Column("ghost_kind_limits", sa.Text(),
                                        nullable=True))


def downgrade() -> None:
    op.drop_column("projects", "ghost_kind_limits")
    op.drop_column("agent_tasks", "oom_agent_id")
    op.drop_column("agent_tasks", "oom_kills")
