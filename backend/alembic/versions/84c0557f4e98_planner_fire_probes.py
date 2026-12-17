"""The planner's second switch: may a cycle fire a real probe (feat-06 s2).

`projects.autonomy_max_cycles` already lets the planner ACT, but the only
act in slice one was recording an intent -- no packets. Dispatching a real
reconnaissance probe at the client's estate is a second, separate decision,
so it gets its own column. server_default false: every existing engagement
stays record-only until someone flips it. Guarded ADD COLUMN with a DDL
default, so it is safe against a populated production table.

Revision ID: 84c0557f4e98
Revises: d1e4b6a8c2f9
"""
import sqlalchemy as sa

from alembic import op

revision = "84c0557f4e98"
down_revision = "d1e4b6a8c2f9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("autonomy_fire_probes", sa.Boolean(), nullable=False,
                  server_default="false"))


def downgrade() -> None:
    op.drop_column("projects", "autonomy_fire_probes")
