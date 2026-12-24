"""projects.slack_disabled

Revision ID: 97de999ac799
Revises: 7606fb34e381
Create Date: 2026-12-23 19:47:48.165426

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '97de999ac799'
down_revision: Union[str, Sequence[str], None] = '7606fb34e381'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("slack_disabled", sa.Boolean(), nullable=False,
                                        server_default="false"))


def downgrade() -> None:
    op.drop_column("projects", "slack_disabled")
