"""llm call contents

Revision ID: bbb165dc0684
Revises: 621ceaa0c67d
Create Date: 2026-12-26 00:25:23.465601

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'bbb165dc0684'
down_revision: Union[str, Sequence[str], None] = '621ceaa0c67d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema. Guarded, so a re-run after a partial start is harmless."""
    if sa.inspect(op.get_bind()).has_table('llm_call_contents'):
        return
    op.create_table(
        'llm_call_contents',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('llm_call_id', sa.Integer(), nullable=False),
        sa.Column('system', sa.Text(), nullable=True),
        sa.Column('input', sa.Text(), nullable=True),
        sa.Column('output', sa.Text(), nullable=True),
        sa.Column('truncated', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('withheld', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['llm_call_id'], ['llm_calls.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('llm_call_id'))
    op.create_index('ix_llm_call_contents_created_at', 'llm_call_contents',
                    ['created_at'])


def downgrade() -> None:
    """Downgrade schema."""
    if sa.inspect(op.get_bind()).has_table('llm_call_contents'):
        op.drop_table('llm_call_contents')
