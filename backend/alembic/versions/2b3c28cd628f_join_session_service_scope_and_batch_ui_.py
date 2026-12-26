"""join session service scope and batch ui ops

Revision ID: 2b3c28cd628f
Revises: 9c1f7b4a2e3d, d946bb31294f
Create Date: 2026-12-26 13:04:44.504554

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2b3c28cd628f'
down_revision: Union[str, Sequence[str], None] = ('9c1f7b4a2e3d', 'd946bb31294f')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
