"""autoscale: recycle a Ghost that has fallen a minor release behind

`cloud_accounts` gains `autoscale_recycle_stale` (on by default). When set, the
autoscaler cordons an autoscaled Ghost once its version is a minor behind the
server's own, so its work drains and the scale-up relaunches a replacement on
the current image — the backstop for a Ghost launched before `ghost_auto_update`
existed, which has no watchtower and would otherwise never leave its boot image.
Non-null with a server default, so existing accounts adopt it with no backfill.

Revision ID: 6b2e9c4a1f07
Revises: 523bddba353d
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '6b2e9c4a1f07'
down_revision: Union[str, Sequence[str], None] = "523bddba353d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "cloud_accounts",
        sa.Column("autoscale_recycle_stale", sa.Boolean(), nullable=False,
                  server_default="true"))


def downgrade() -> None:
    op.drop_column("cloud_accounts", "autoscale_recycle_stale")
