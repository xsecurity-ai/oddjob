"""join paging, health and session indexes

Revision ID: d946bb31294f
Revises: 5aef9f9b577b, 5b1e0c7d92af, 8c41d7e2b0a9
Create Date: 2026-12-26 12:43:15.302482

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd946bb31294f'
down_revision: Union[str, Sequence[str], None] = ('5aef9f9b577b', '5b1e0c7d92af', '8c41d7e2b0a9')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
