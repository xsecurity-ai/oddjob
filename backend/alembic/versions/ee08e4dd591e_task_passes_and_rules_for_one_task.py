"""task passes and rules for one task

Revision ID: ee08e4dd591e
Revises: 240c1df85bc0, e81c5a3f7b20
Create Date: 2026-12-26 19:26:22.230587

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'ee08e4dd591e'
down_revision: str | Sequence[str] | None = ('240c1df85bc0', 'e81c5a3f7b20')
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('agent_missions', sa.Column('by_hand', sa.Boolean(), nullable=True))
    op.add_column('agent_missions', sa.Column('max_minutes', sa.Integer(), nullable=True))
    op.add_column('agent_missions', sa.Column(
        'passes', sa.Integer(), server_default='1', nullable=False))
    op.add_column('agent_missions', sa.Column(
        'pass_no', sa.Integer(), server_default='1', nullable=False))
    op.add_column('agent_missions', sa.Column('pass_state', sa.Text(), nullable=True))
    op.add_column('approval_rules', sa.Column('mission_id', sa.Integer(), nullable=True))
    op.create_index(op.f('ix_approval_rules_mission_id'), 'approval_rules', ['mission_id'])
    op.create_foreign_key(op.f('approval_rules_mission_id_fkey'), 'approval_rules',
                          'agent_missions', ['mission_id'], ['id'], ondelete='CASCADE')


def downgrade() -> None:
    """Downgrade schema."""
    # An older version would read these as rules for the whole project.
    op.execute("DELETE FROM approval_rules WHERE mission_id IS NOT NULL")
    op.drop_column('approval_rules', 'mission_id')
    for name in ('pass_state', 'pass_no', 'passes', 'max_minutes', 'by_hand'):
        op.drop_column('agent_missions', name)
