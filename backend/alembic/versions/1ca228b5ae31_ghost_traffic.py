"""Record proxy ingress transport and add per-project proxy controls."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "1ca228b5ae31"
down_revision = "6d8f32a4ce91"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("ghost_proxy_policy", JSONB()))
    op.add_column("proxy_connections", sa.Column("transport", sa.String(16)))
    op.add_column("proxy_connections", sa.Column("asset_key", sa.String(253)))


def downgrade() -> None:
    op.drop_column("proxy_connections", "asset_key")
    op.drop_column("proxy_connections", "transport")
    op.drop_column("projects", "ghost_proxy_policy")
