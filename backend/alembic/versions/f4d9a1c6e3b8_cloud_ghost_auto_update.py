"""cloud ghost auto-update: watchtower beside a provisioned Ghost

`cloud_accounts.ghost_auto_update` decides whether each Ghost this account
provisions gets a scoped watchtower that pulls and recreates it when a newer
`ghost_image` is published. NOT NULL with a server default of `true`: the
instances are the account's own, so the capability is on by default, and every
existing account adopts it with no backfill. Set it false to pin provisioned
Ghosts to the image they launched with.

Revision ID: f4d9a1c6e3b8
Revises: e1f2a3b4c5d6
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'f4d9a1c6e3b8'
down_revision: Union[str, Sequence[str], None] = "e1f2a3b4c5d6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "cloud_accounts",
        sa.Column("ghost_auto_update", sa.Boolean(), nullable=False,
                  server_default="true"))


def downgrade() -> None:
    op.drop_column("cloud_accounts", "ghost_auto_update")
