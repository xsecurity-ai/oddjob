"""merge agentic sessions and llm call content

Revision ID: fcc741792a76
Revises: 6775cea4d0ee, bbb165dc0684
Create Date: 2026-12-26 01:10:44.719781

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'fcc741792a76'
down_revision: Union[str, Sequence[str], None] = ('6775cea4d0ee', 'bbb165dc0684')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
