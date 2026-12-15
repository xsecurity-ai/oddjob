"""autoscale_hours default 6h -> 0.25h (fifteen minutes)

The stock scale-up threshold was six hours: a fleet only grew when the queue
would take longer than that to clear, which on a real backlog left operators
waiting and manually scaling. The default is now 0.25h -- fifteen minutes --
matching the fifteen-minute scale-down constant, so a new account scales up
whenever more than a quarter-hour of work is queued and winds back down once
less remains. Only the column default changes; existing accounts keep whatever
value they were set to (an operator who tuned one is not overridden).

Revision ID: c62947917219
Revises: e61fd70c9a43
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "c62947917219"
down_revision: Union[str, Sequence[str], None] = "e61fd70c9a43"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column("cloud_accounts", "autoscale_hours",
                    existing_type=sa.Float(), server_default="0.25")


def downgrade() -> None:
    op.alter_column("cloud_accounts", "autoscale_hours",
                    existing_type=sa.Float(), server_default="6")
