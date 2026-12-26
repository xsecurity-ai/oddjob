"""join the script proof head with the batch branch's

Revision ID: a3d9f0c51e77
Revises: 5bcf6849fc1b, d946bb31294f
Create Date: 2026-12-26

"""
from typing import Sequence, Union


# revision identifiers, used by Alembic.
revision: str = 'a3d9f0c51e77'
down_revision: Union[str, Sequence[str], None] = ('5bcf6849fc1b', 'd946bb31294f')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
