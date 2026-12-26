"""repositories: records, pulls, scans, links, leads, dependencies

Revision ID: 0dd3bd642a69
Revises: b21f21e08e03
Create Date: 2026-12-26 12:36:14.409008

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0dd3bd642a69'
down_revision: Union[str, Sequence[str], None] = 'b21f21e08e03'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('repositories',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('provider', sa.String(length=16), nullable=False),
    sa.Column('url', sa.String(length=1000), nullable=False),
    sa.Column('url_key', sa.String(length=64), nullable=False),
    sa.Column('owner', sa.String(length=255), nullable=True),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('visibility', sa.String(length=16), server_default='unknown', nullable=False),
    sa.Column('default_branch', sa.String(length=255), nullable=True),
    sa.Column('access', sa.String(length=24), nullable=False),
    sa.Column('notes', sa.Text(), nullable=True),
    sa.Column('found_by_vuln_id', sa.Integer(), nullable=True),
    sa.Column('authorized_basis', sa.String(length=16), nullable=True),
    sa.Column('authorized_by', sa.String(length=128), nullable=True),
    sa.Column('authorized_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cred_kind', sa.String(length=16), nullable=True),
    sa.Column('cred_username', sa.String(length=255), nullable=True),
    sa.Column('cred_sealed', sa.Text(), nullable=True),
    sa.Column('credential_id', sa.Integer(), nullable=True),
    sa.Column('cred_host', sa.String(length=300), nullable=True),
    sa.Column('ssh_host_key', sa.Text(), nullable=True),
    sa.Column('ref', sa.String(length=255), nullable=True),
    sa.Column('full_history', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='new', nullable=False),
    sa.Column('status_detail', sa.Text(), nullable=True),
    sa.Column('commit', sa.String(length=64), nullable=True),
    sa.Column('committed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('commits', sa.Integer(), nullable=True),
    sa.Column('snapshot', sa.String(length=40), nullable=True),
    sa.Column('size_bytes', sa.BigInteger(), server_default='0', nullable=False),
    sa.Column('file_count', sa.Integer(), server_default='0', nullable=False),
    sa.Column('skipped', sa.Text(), nullable=True),
    sa.Column('pulled_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['credential_id'], ['credentials.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'url_key', name='uq_repository_project_url')
    )
    op.create_index(op.f('ix_repositories_credential_id'), 'repositories', ['credential_id'], unique=False)
    op.create_index(op.f('ix_repositories_found_by_vuln_id'), 'repositories', ['found_by_vuln_id'], unique=False)
    op.create_index(op.f('ix_repositories_project_id'), 'repositories', ['project_id'], unique=False)
    op.create_index(op.f('ix_repositories_status'), 'repositories', ['status'], unique=False)
    op.create_index(op.f('ix_repositories_target_id'), 'repositories', ['target_id'], unique=False)
    op.create_foreign_key('fk_repositories_found_by_vuln', 'repositories', 'vulns', ['found_by_vuln_id'], ['id'], ondelete='SET NULL')
    op.create_table('repository_dependencies',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('repository_id', sa.Integer(), nullable=False),
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('ecosystem', sa.String(length=16), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('version', sa.String(length=128), nullable=False),
    sa.Column('file_path', sa.String(length=1024), nullable=False),
    sa.Column('advisories', sa.Text(), nullable=True),
    sa.ForeignKeyConstraint(['repository_id'], ['repositories.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('repository_id', 'key', name='uq_repodep')
    )
    op.create_index(op.f('ix_repository_dependencies_repository_id'), 'repository_dependencies', ['repository_id'], unique=False)
    op.create_table('repository_leads',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('repository_id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=8), nullable=False),
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('value', sa.String(length=1000), nullable=False),
    sa.Column('detail', sa.String(length=64), nullable=True),
    sa.Column('file_path', sa.String(length=1024), nullable=False),
    sa.Column('line_number', sa.Integer(), nullable=True),
    sa.Column('commit', sa.String(length=64), nullable=True),
    sa.Column('state', sa.String(length=12), server_default='new', nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('decided_by', sa.String(length=128), nullable=True),
    sa.ForeignKeyConstraint(['repository_id'], ['repositories.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('repository_id', 'key', name='uq_repolead_key')
    )
    op.create_index('ix_repolead_repo_kind', 'repository_leads', ['repository_id', 'kind', 'state'], unique=False)
    op.create_index(op.f('ix_repository_leads_target_id'), 'repository_leads', ['target_id'], unique=False)
    op.create_table('repository_links',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('repository_id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('software_id', sa.Integer(), nullable=True),
    sa.Column('created_by', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint('(target_id IS NULL) <> (software_id IS NULL)', name='ck_repolink_one'),
    sa.ForeignKeyConstraint(['repository_id'], ['repositories.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['software_id'], ['known_software.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('repository_id', 'software_id', name='uq_repolink_software'),
    sa.UniqueConstraint('repository_id', 'target_id', name='uq_repolink_target')
    )
    op.create_index(op.f('ix_repository_links_repository_id'), 'repository_links', ['repository_id'], unique=False)
    op.create_index(op.f('ix_repository_links_software_id'), 'repository_links', ['software_id'], unique=False)
    op.create_index(op.f('ix_repository_links_target_id'), 'repository_links', ['target_id'], unique=False)
    op.create_table('repository_scans',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('repository_id', sa.Integer(), nullable=False),
    sa.Column('tool', sa.String(length=16), nullable=False),
    sa.Column('commit', sa.String(length=64), nullable=True),
    sa.Column('changed_only', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('history', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='queued', nullable=False),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.Column('files', sa.Integer(), nullable=True),
    sa.Column('findings', sa.Integer(), nullable=True),
    sa.Column('new_findings', sa.Integer(), nullable=True),
    sa.Column('requested_by', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['repository_id'], ['repositories.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_repository_scans_repository_id'), 'repository_scans', ['repository_id'], unique=False)
    op.create_index(op.f('ix_repository_scans_status'), 'repository_scans', ['status'], unique=False)
    op.create_table('repository_pulls',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('repository_id', sa.Integer(), nullable=False),
    sa.Column('via', sa.String(length=8), nullable=False),
    sa.Column('source', sa.String(length=255), nullable=True),
    sa.Column('source_ip', sa.String(length=64), nullable=True),
    sa.Column('task_id', sa.Integer(), nullable=True),
    sa.Column('ref', sa.String(length=255), nullable=True),
    sa.Column('full_history', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='queued', nullable=False),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('commit', sa.String(length=64), nullable=True),
    sa.Column('previous_commit', sa.String(length=64), nullable=True),
    sa.Column('changed_files', sa.Integer(), nullable=True),
    sa.Column('size_bytes', sa.BigInteger(), nullable=True),
    sa.Column('requested_by', sa.String(length=128), nullable=True),
    sa.Column('then_scan', sa.String(length=64), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['repository_id'], ['repositories.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['task_id'], ['agent_tasks.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_repository_pulls_repository_id'), 'repository_pulls', ['repository_id'], unique=False)
    op.create_index(op.f('ix_repository_pulls_status'), 'repository_pulls', ['status'], unique=False)
    op.create_index(op.f('ix_repository_pulls_task_id'), 'repository_pulls', ['task_id'], unique=False)
    op.add_column('vulns', sa.Column('repository_id', sa.Integer(), nullable=True))
    op.add_column('vulns', sa.Column('repo_commit', sa.String(length=64), nullable=True))
    op.add_column('vulns', sa.Column('triage_commit', sa.String(length=64), nullable=True))
    op.add_column('vulns', sa.Column('recheck_commit', sa.String(length=64), nullable=True))
    op.create_index(op.f('ix_vulns_repository_id'), 'vulns', ['repository_id'], unique=False)
    op.create_foreign_key('vulns_repository_id_fkey', 'vulns', 'repositories', ['repository_id'], ['id'], ondelete='SET NULL')


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_constraint('vulns_repository_id_fkey', 'vulns', type_='foreignkey')
    op.drop_index(op.f('ix_vulns_repository_id'), table_name='vulns')
    op.drop_column('vulns', 'recheck_commit')
    op.drop_column('vulns', 'triage_commit')
    op.drop_column('vulns', 'repo_commit')
    op.drop_column('vulns', 'repository_id')
    op.drop_index(op.f('ix_repository_pulls_task_id'), table_name='repository_pulls')
    op.drop_index(op.f('ix_repository_pulls_status'), table_name='repository_pulls')
    op.drop_index(op.f('ix_repository_pulls_repository_id'), table_name='repository_pulls')
    op.drop_table('repository_pulls')
    op.drop_index(op.f('ix_repository_scans_status'), table_name='repository_scans')
    op.drop_index(op.f('ix_repository_scans_repository_id'), table_name='repository_scans')
    op.drop_table('repository_scans')
    op.drop_index(op.f('ix_repository_links_target_id'), table_name='repository_links')
    op.drop_index(op.f('ix_repository_links_software_id'), table_name='repository_links')
    op.drop_index(op.f('ix_repository_links_repository_id'), table_name='repository_links')
    op.drop_table('repository_links')
    op.drop_index(op.f('ix_repository_leads_target_id'), table_name='repository_leads')
    op.drop_index('ix_repolead_repo_kind', table_name='repository_leads')
    op.drop_table('repository_leads')
    op.drop_index(op.f('ix_repository_dependencies_repository_id'), table_name='repository_dependencies')
    op.drop_table('repository_dependencies')
    op.drop_constraint('fk_repositories_found_by_vuln', 'repositories', type_='foreignkey')
    op.drop_index(op.f('ix_repositories_target_id'), table_name='repositories')
    op.drop_index(op.f('ix_repositories_status'), table_name='repositories')
    op.drop_index(op.f('ix_repositories_project_id'), table_name='repositories')
    op.drop_index(op.f('ix_repositories_found_by_vuln_id'), table_name='repositories')
    op.drop_index(op.f('ix_repositories_credential_id'), table_name='repositories')
    op.drop_table('repositories')
