"""version match findings and nuclei template index

Revision ID: 0be6fb172e25
Revises: 1cf1e5773a98
Create Date: 2026-12-19 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0be6fb172e25'
down_revision: Union[str, Sequence[str], None] = '1cf1e5773a98'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(table: str, column: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(c["name"] == column for c in insp.get_columns(table))


def _has_table(table: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table)


def upgrade() -> None:
    """#543: version-match findings, their state, and the template index.

    * `projects.auto_version_confirm` -- NOT NULL with a server default of
      true, so every existing project has it on (the owner's decision:
      a version match is confirmed automatically unless switched off).
    * `version_matches` -- one row per finding app/versionmatch.py files.
      New and empty; nothing to backfill.
    * `nuclei_template_cves` -- the template corpus's CVE index, filled by
      the daily feed sync. New and empty.

    Every step guarded: production has had columns added out of band.
    """
    if not _has_column('projects', 'auto_version_confirm'):
        with op.batch_alter_table('projects', schema=None) as batch_op:
            batch_op.add_column(sa.Column(
                'auto_version_confirm', sa.Boolean(), nullable=False,
                server_default=sa.text('true')))
    if not _has_table('nuclei_template_cves'):
        op.create_table(
            'nuclei_template_cves',
            sa.Column('cve_id', sa.String(length=32), nullable=False),
            sa.Column('path', sa.String(length=255), nullable=True),
            sa.PrimaryKeyConstraint('cve_id'))
    if not _has_table('version_matches'):
        op.create_table(
            'version_matches',
            sa.Column('vuln_id', sa.Integer(), nullable=False),
            sa.Column('cve_id', sa.String(length=32), nullable=False),
            sa.Column('product_key', sa.String(length=128), nullable=False),
            sa.Column('product', sa.String(length=255), nullable=False),
            sa.Column('version', sa.String(length=64), nullable=False),
            sa.Column('endpoint', sa.Text(), nullable=True),
            sa.Column('confirm_target', sa.Text(), nullable=True),
            sa.Column('confirm_state', sa.String(length=16), nullable=True),
            sa.Column('confirm_task_id', sa.Integer(), nullable=True),
            sa.Column('confirm_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('confirm_detail', sa.Text(), nullable=True),
            sa.Column('closed_reason', sa.Text(), nullable=True),
            sa.Column('adopted_by', sa.String(length=64), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(['vuln_id'], ['vulns.id'], ondelete='CASCADE'),
            sa.PrimaryKeyConstraint('vuln_id'))
        op.create_index('ix_version_matches_cve_id', 'version_matches', ['cve_id'])
        op.create_index('ix_version_matches_confirm_state', 'version_matches',
                        ['confirm_state'])


def downgrade() -> None:
    op.drop_index('ix_version_matches_confirm_state', table_name='version_matches')
    op.drop_index('ix_version_matches_cve_id', table_name='version_matches')
    op.drop_table('version_matches')
    op.drop_table('nuclei_template_cves')
    with op.batch_alter_table('projects', schema=None) as batch_op:
        batch_op.drop_column('auto_version_confirm')
