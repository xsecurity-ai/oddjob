"""Ghost parallelism: no project ceiling by default

`projects.ghost_max_parallel` used to default to 5, and the UI's
largest option was 32. Both capped every Ghost below what its own host
could carry; the agent already measures that itself every minute and
the dispatcher honours the lower of the two. 0 now means "no project
ceiling" and is the default, and every existing project is moved to
it: the operator asked for Ghosts to run uncapped. A project that needs
a limit for a fragile estate sets one again in Ghosts > Parallel.

Revision ID: 1bcfddde899b
Revises: 77cabdb1edec
Create Date: 2026-12-08
"""
import sqlalchemy as sa

from alembic import op

revision = "1bcfddde899b"
down_revision = "77cabdb1edec"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("projects") as b:
        b.alter_column("ghost_max_parallel", existing_type=sa.Integer(),
                       server_default="0")
    op.execute("UPDATE projects SET ghost_max_parallel = 0")


def downgrade() -> None:
    with op.batch_alter_table("projects") as b:
        b.alter_column("ghost_max_parallel", existing_type=sa.Integer(),
                       server_default="5")
    op.execute("UPDATE projects SET ghost_max_parallel = 5 "
               "WHERE ghost_max_parallel = 0")
