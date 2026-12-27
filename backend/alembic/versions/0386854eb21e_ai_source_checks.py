"""ai source checks

Revision ID: 0386854eb21e
Revises: 692e1619d39a
Create Date: 2026-12-26 14:05:43.818610

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0386854eb21e'
down_revision: str | Sequence[str] | None = '692e1619d39a'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('repository_reviews',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('repository_id', sa.Integer(), nullable=False),
    sa.Column('commit', sa.String(length=64), nullable=True),
    sa.Column('status', sa.String(length=16), server_default='planning', nullable=False),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.Column('changed_only', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('fresh', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('passes', sa.Integer(), server_default='1', nullable=False),
    sa.Column('token_cap', sa.BigInteger(), server_default='0', nullable=False),
    sa.Column('tokens_used', sa.BigInteger(), server_default='0', nullable=False),
    sa.Column('estimate', sa.Text(), nullable=True),
    sa.Column('skipped', sa.Text(), nullable=True),
    sa.Column('coverage', sa.Text(), nullable=True),
    sa.Column('model', sa.String(length=160), nullable=True),
    sa.Column('requested_by', sa.String(length=128), nullable=True),
    sa.Column('confirmed_by', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['repository_id'], ['repositories.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_repository_reviews_repository_id'), 'repository_reviews', ['repository_id'], unique=False)
    op.create_index(op.f('ix_repository_reviews_status'), 'repository_reviews', ['status'], unique=False)
    op.create_table('repository_checks',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('slug', sa.String(length=80), nullable=False),
    sa.Column('definition', sa.Text(), nullable=True),
    sa.Column('state', sa.String(length=8), server_default='on', nullable=False),
    sa.Column('from_vuln_id', sa.Integer(), nullable=True),
    sa.Column('created_by', sa.String(length=128), nullable=True),
    sa.Column('reviewed_by', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['from_vuln_id'], ['vulns.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'slug', name='uq_repocheck_slug')
    )
    op.create_index(op.f('ix_repository_checks_from_vuln_id'), 'repository_checks', ['from_vuln_id'], unique=False)
    op.create_index(op.f('ix_repository_checks_project_id'), 'repository_checks', ['project_id'], unique=False)
    op.create_table('repository_review_candidates',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('review_id', sa.Integer(), nullable=False),
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('path', sa.String(length=1024), nullable=False),
    sa.Column('line', sa.Integer(), nullable=False),
    sa.Column('quote', sa.Text(), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('detail', sa.Text(), nullable=False),
    sa.Column('severity', sa.String(length=16), server_default='medium', nullable=False),
    sa.Column('cvss_vector', sa.String(length=128), nullable=True),
    sa.Column('fix', sa.Text(), nullable=True),
    sa.Column('slugs', sa.Text(), server_default='[]', nullable=False),
    sa.Column('passes', sa.Text(), server_default='[]', nullable=False),
    sa.Column('verdict', sa.String(length=12), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('vuln_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['review_id'], ['repository_reviews.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['vuln_id'], ['vulns.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('review_id', 'key', name='uq_repocand_key')
    )
    op.create_index(op.f('ix_repository_review_candidates_review_id'), 'repository_review_candidates', ['review_id'], unique=False)
    op.create_index(op.f('ix_repository_review_candidates_vuln_id'), 'repository_review_candidates', ['vuln_id'], unique=False)
    op.create_table('repository_review_units',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('review_id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=8), nullable=False),
    sa.Column('slug', sa.String(length=80), nullable=False),
    sa.Column('pass_no', sa.Integer(), server_default='1', nullable=False),
    sa.Column('files', sa.Text(), server_default='[]', nullable=False),
    sa.Column('digest', sa.String(length=64), nullable=True),
    sa.Column('candidate_id', sa.Integer(), nullable=True),
    sa.Column('vuln_id', sa.Integer(), nullable=True),
    sa.Column('status', sa.String(length=8), server_default='queued', nullable=False),
    sa.Column('attempts', sa.Integer(), server_default='0', nullable=False),
    sa.Column('tokens', sa.Integer(), server_default='0', nullable=False),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.ForeignKeyConstraint(['candidate_id'], ['repository_review_candidates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['review_id'], ['repository_reviews.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['vuln_id'], ['vulns.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_repo_review_units_next', 'repository_review_units', ['review_id', 'status'], unique=False)
    op.create_index(op.f('ix_repository_review_units_candidate_id'), 'repository_review_units', ['candidate_id'], unique=False)
    op.create_index(op.f('ix_repository_review_units_vuln_id'), 'repository_review_units', ['vuln_id'], unique=False)
    op.add_column('projects', sa.Column('auto_source_checks', sa.Boolean(), server_default=sa.text('false'), nullable=False))
    op.add_column('vulns', sa.Column('code_confirmed_commit', sa.String(length=64), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('vulns', 'code_confirmed_commit')
    op.drop_column('projects', 'auto_source_checks')
    op.drop_index(op.f('ix_repository_review_units_vuln_id'), table_name='repository_review_units')
    op.drop_index(op.f('ix_repository_review_units_candidate_id'), table_name='repository_review_units')
    op.drop_index('ix_repo_review_units_next', table_name='repository_review_units')
    op.drop_table('repository_review_units')
    op.drop_index(op.f('ix_repository_review_candidates_vuln_id'), table_name='repository_review_candidates')
    op.drop_index(op.f('ix_repository_review_candidates_review_id'), table_name='repository_review_candidates')
    op.drop_table('repository_review_candidates')
    op.drop_index(op.f('ix_repository_checks_project_id'), table_name='repository_checks')
    op.drop_index(op.f('ix_repository_checks_from_vuln_id'), table_name='repository_checks')
    op.drop_table('repository_checks')
    op.drop_index(op.f('ix_repository_reviews_status'), table_name='repository_reviews')
    op.drop_index(op.f('ix_repository_reviews_repository_id'), table_name='repository_reviews')
    op.drop_table('repository_reviews')
