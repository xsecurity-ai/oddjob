"""ghost operator pause: a reversible "stop accepting work" cordon

`agents` gains `paused_at` — set when an operator tells a Ghost to stop
accepting new work and cleared when they resume it. While set the dispatcher
hands the Ghost no new tasks (`_may_claim`), the same way `drain_requested_at`
already does, but this cordon never terminates the Ghost: it stays enrolled,
online and finishing what it holds until resumed. Nullable, so existing rows
adopt it as "not paused" with no backfill.

Revision ID: a1f7c3e9b204
Revises: e81ad274c3b0
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'a1f7c3e9b204'
down_revision: Union[str, Sequence[str], None] = "e81ad274c3b0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "agents",
        sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "paused_at")
