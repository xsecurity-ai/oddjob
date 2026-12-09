"""agents.last_dispatch: what the last heartbeat asked for and got

Nullable Text, no default: an agent that has not beaten since this
landed has no decision on record, and NULL says exactly that.

Revision ID: e8b2d6f4a913
Revises: d3a8e5f17c42
"""
import sqlalchemy as sa

from alembic import op

revision = "e8b2d6f4a913"
down_revision = "d3a8e5f17c42"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("last_dispatch", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "last_dispatch")
