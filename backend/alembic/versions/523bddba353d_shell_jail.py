"""jailed target shells: a leashed operator terminal filed against a target

`shell_sessions.jail_cidrs` holds the egress allow-list for a `jail` session --
the target's known addresses the Ghost confines the shell to. NULL on every
other kind, so existing rows need no backfill and the column is plain nullable.

Revision ID: 523bddba353d
Revises: f4d9a1c6e3b8
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '523bddba353d'
down_revision: Union[str, Sequence[str], None] = "853e3efad67f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "shell_sessions",
        sa.Column("jail_cidrs", sa.String(length=2000), nullable=True))


def downgrade() -> None:
    op.drop_column("shell_sessions", "jail_cidrs")
