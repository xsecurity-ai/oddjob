"""project.user_agent_random — rotate the User-Agent instead of a fixed one

A boolean beside `user_agent` (f5c3f3ba5f23). When set, each task that
carries a User-Agent is handed a random real browser string from the
vendored pool instead of the project's one static value.

NOT NULL with a server_default of false, so every existing row reads as
"off" without a backfill and the column means the same thing whether it
was written by the app (which always sends a value) or left to the
default. Guarded, because production has hand-added columns and this
must not fail if one of them happens to collide.

Revision ID: b7e4c1a9f2d0
Revises: 90f21e439db0
Create Date: 2026-12-16 17:40:12.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b7e4c1a9f2d0'
down_revision: Union[str, Sequence[str], None] = '90f21e439db0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(table: str, column: str) -> bool:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    return any(c["name"] == column for c in insp.get_columns(table))


def upgrade() -> None:
    """Upgrade schema."""
    if _has_column("projects", "user_agent_random"):
        return
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "user_agent_random",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )


def downgrade() -> None:
    """Downgrade schema."""
    if not _has_column("projects", "user_agent_random"):
        return
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.drop_column("user_agent_random")
