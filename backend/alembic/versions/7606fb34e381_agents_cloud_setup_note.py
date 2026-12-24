"""agents.cloud_setup_note

Revision ID: 7606fb34e381
Revises: ad8c31eb24f0
Create Date: 2026-12-23 17:11:33.834643

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7606fb34e381'
down_revision: Union[str, Sequence[str], None] = 'ad8c31eb24f0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("cloud_setup_note", sa.String(500), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "cloud_setup_note")
