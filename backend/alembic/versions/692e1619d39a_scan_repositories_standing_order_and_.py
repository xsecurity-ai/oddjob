"""scan repositories standing order and test from source

Revision ID: 692e1619d39a
Revises: 0dd3bd642a69
Create Date: 2026-12-26 13:22:54.411153

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '692e1619d39a'
down_revision: Union[str, Sequence[str], None] = '0dd3bd642a69'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('agent_missions', sa.Column('repository_id', sa.Integer(), nullable=True))
    op.create_index(op.f('ix_agent_missions_repository_id'), 'agent_missions', ['repository_id'], unique=False)
    op.create_foreign_key('fk_agent_missions_repository_id', 'agent_missions', 'repositories', ['repository_id'], ['id'], ondelete='SET NULL')
    op.add_column('projects', sa.Column('auto_repo_scan', sa.Boolean(), server_default=sa.text('false'), nullable=False))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('projects', 'auto_repo_scan')
    op.drop_constraint('fk_agent_missions_repository_id', 'agent_missions', type_='foreignkey')
    op.drop_index(op.f('ix_agent_missions_repository_id'), table_name='agent_missions')
    op.drop_column('agent_missions', 'repository_id')
