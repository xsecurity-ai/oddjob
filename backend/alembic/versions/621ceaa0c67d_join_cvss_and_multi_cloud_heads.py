"""join cvss and multi-cloud heads

Revision ID: 621ceaa0c67d
Revises: 6a2afa6d9a6e, c1d0f5a7e2b9
Create Date: 2026-12-25 21:45:54.599370

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '621ceaa0c67d'
down_revision: Union[str, Sequence[str], None] = ('6a2afa6d9a6e', 'c1d0f5a7e2b9')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
