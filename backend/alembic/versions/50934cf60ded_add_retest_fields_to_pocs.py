"""add retest fields to pocs

Revision ID: 50934cf60ded
Revises: 4e0e871b6db1
Create Date: 2026-12-16 07:40:12.759627

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '50934cf60ded'
down_revision: Union[str, Sequence[str], None] = '4e0e871b6db1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('pocs', sa.Column('retest_of_id', sa.Integer(), nullable=True))
    op.add_column('pocs', sa.Column('retest_verdict', sa.String(length=32), nullable=True))
    op.add_column('pocs', sa.Column('retested_at', sa.DateTime(timezone=True), nullable=True))
    op.create_index(op.f('ix_pocs_retest_of_id'), 'pocs', ['retest_of_id'], unique=False)
    op.create_index(op.f('ix_pocs_retest_verdict'), 'pocs', ['retest_verdict'], unique=False)
    op.create_foreign_key('fk_pocs_retest_of_id', 'pocs', 'pocs',
                          ['retest_of_id'], ['id'], ondelete='SET NULL')


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_constraint('fk_pocs_retest_of_id', 'pocs', type_='foreignkey')
    op.drop_index(op.f('ix_pocs_retest_verdict'), table_name='pocs')
    op.drop_index(op.f('ix_pocs_retest_of_id'), table_name='pocs')
    op.drop_column('pocs', 'retested_at')
    op.drop_column('pocs', 'retest_verdict')
    op.drop_column('pocs', 'retest_of_id')
