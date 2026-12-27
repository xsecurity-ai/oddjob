"""agent job queue, model connections, goals and target leases

Revision ID: 240c1df85bc0
Revises: c70151ec0eb1
Create Date: 2026-12-26 16:58:07.305295

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = '240c1df85bc0'
down_revision: str | Sequence[str] | None = 'c70151ec0eb1'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('llm_connections',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=False),
    sa.Column('provider', sa.String(length=16), nullable=False),
    sa.Column('model', sa.String(length=128), nullable=False),
    sa.Column('base_url', sa.Text(), nullable=True),
    sa.Column('token', sa.Text(), nullable=True),
    sa.Column('token_enc', sa.Text(), nullable=True),
    sa.Column('enc_alg', sa.String(length=32), nullable=True),
    sa.Column('enc_key_id', sa.String(length=64), nullable=True),
    sa.Column('enabled', sa.Boolean(), server_default='1', nullable=False),
    sa.Column('price_in', sa.Float(), nullable=True),
    sa.Column('price_out', sa.Float(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('name')
    )
    op.create_table('agent_jobs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=20), server_default='queued', nullable=False),
    sa.Column('priority', sa.Integer(), server_default='0', nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('mission_id', sa.Integer(), nullable=True),
    sa.Column('vuln_id', sa.Integer(), nullable=True),
    sa.Column('owner_id', sa.Integer(), nullable=True),
    sa.Column('agent_id', sa.Integer(), nullable=True),
    sa.Column('connection', sa.String(length=128), nullable=True),
    sa.Column('model', sa.String(length=128), nullable=True),
    sa.Column('wait_reason', sa.Text(), nullable=True),
    sa.Column('wake_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('steer', sa.Text(), nullable=True),
    sa.Column('paused_by', sa.String(length=128), nullable=True),
    sa.Column('queued_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('tokens', sa.Integer(), server_default='0', nullable=False),
    sa.Column('cost', sa.Float(), server_default='0', nullable=False),
    sa.Column('parent_id', sa.Integer(), nullable=True),
    sa.Column('role', sa.String(length=32), nullable=True),
    sa.Column('model_reason', sa.Text(), nullable=True),
    sa.Column('brief', sa.Text(), nullable=True),
    sa.Column('result', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['agent_id'], ['agents.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['mission_id'], ['agent_missions.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['owner_id'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['parent_id'], ['agent_jobs.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['vuln_id'], ['vulns.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_agent_jobs_agent_id'), 'agent_jobs', ['agent_id'], unique=False)
    op.create_index(op.f('ix_agent_jobs_mission_id'), 'agent_jobs', ['mission_id'], unique=False)
    op.create_index(op.f('ix_agent_jobs_owner_id'), 'agent_jobs', ['owner_id'], unique=False)
    op.create_index(op.f('ix_agent_jobs_parent_id'), 'agent_jobs', ['parent_id'], unique=False)
    op.create_index(op.f('ix_agent_jobs_project_id'), 'agent_jobs', ['project_id'], unique=False)
    op.create_index('ix_agent_jobs_project_id_id', 'agent_jobs', ['project_id', 'id'], unique=False)
    op.create_index('ix_agent_jobs_status', 'agent_jobs', ['status', 'priority', 'queued_at'], unique=False)
    op.create_index(op.f('ix_agent_jobs_target_id'), 'agent_jobs', ['target_id'], unique=False)
    op.create_index(op.f('ix_agent_jobs_vuln_id'), 'agent_jobs', ['vuln_id'], unique=False)
    op.create_table('job_goals',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('job_id', sa.Integer(), nullable=False),
    sa.Column('title', sa.String(length=500), nullable=False),
    sa.Column('status', sa.String(length=8), server_default='open', nullable=False),
    sa.Column('evidence', sa.Text(), nullable=True),
    sa.Column('set_by', sa.String(length=128), nullable=False),
    sa.Column('met_by', sa.String(length=128), nullable=True),
    sa.Column('met_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['job_id'], ['agent_jobs.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_job_goals_job_id'), 'job_goals', ['job_id'], unique=False)
    op.create_index(op.f('ix_job_goals_project_id'), 'job_goals', ['project_id'], unique=False)
    op.create_table('target_leases',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=False),
    sa.Column('job_id', sa.Integer(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['job_id'], ['agent_jobs.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('target_id')
    )
    op.create_index(op.f('ix_target_leases_job_id'), 'target_leases', ['job_id'], unique=False)
    op.add_column('agent_tasks', sa.Column('job_id', sa.Integer(), nullable=True))
    op.create_index(op.f('ix_agent_tasks_job_id'), 'agent_tasks', ['job_id'], unique=False)
    op.create_foreign_key('agent_tasks_job_id_fkey', 'agent_tasks', 'agent_jobs', ['job_id'], ['id'], ondelete='SET NULL')
    op.add_column('llm_calls', sa.Column('job_id', sa.Integer(), nullable=True))
    op.add_column('llm_calls', sa.Column('connection', sa.String(length=128), nullable=True))
    op.add_column('llm_calls', sa.Column('cost', sa.Float(), nullable=True))
    op.create_index(op.f('ix_llm_calls_job_id'), 'llm_calls', ['job_id'], unique=False)
    op.create_foreign_key('llm_calls_job_id_fkey', 'llm_calls', 'agent_jobs', ['job_id'], ['id'], ondelete='SET NULL')
    op.add_column('projects', sa.Column('llm_connection_id', sa.Integer(), nullable=True))
    op.add_column('projects', sa.Column('agent_max_jobs', sa.Integer(), nullable=True))
    op.add_column('projects', sa.Column('agent_token_limit', sa.BigInteger(), nullable=True))
    op.add_column('projects', sa.Column('agent_cost_limit', sa.Float(), nullable=True))
    op.create_index(op.f('ix_projects_llm_connection_id'), 'projects', ['llm_connection_id'], unique=False)
    op.create_foreign_key('projects_llm_connection_id_fkey', 'projects', 'llm_connections', ['llm_connection_id'], ['id'], ondelete='SET NULL')


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_constraint('projects_llm_connection_id_fkey', 'projects', type_='foreignkey')
    op.drop_index(op.f('ix_projects_llm_connection_id'), table_name='projects')
    op.drop_column('projects', 'agent_cost_limit')
    op.drop_column('projects', 'agent_token_limit')
    op.drop_column('projects', 'agent_max_jobs')
    op.drop_column('projects', 'llm_connection_id')
    op.drop_constraint('llm_calls_job_id_fkey', 'llm_calls', type_='foreignkey')
    op.drop_index(op.f('ix_llm_calls_job_id'), table_name='llm_calls')
    op.drop_column('llm_calls', 'cost')
    op.drop_column('llm_calls', 'connection')
    op.drop_column('llm_calls', 'job_id')
    op.drop_constraint('agent_tasks_job_id_fkey', 'agent_tasks', type_='foreignkey')
    op.drop_index(op.f('ix_agent_tasks_job_id'), table_name='agent_tasks')
    op.drop_column('agent_tasks', 'job_id')
    op.drop_index(op.f('ix_target_leases_job_id'), table_name='target_leases')
    op.drop_table('target_leases')
    op.drop_index(op.f('ix_job_goals_project_id'), table_name='job_goals')
    op.drop_index(op.f('ix_job_goals_job_id'), table_name='job_goals')
    op.drop_table('job_goals')
    op.drop_index(op.f('ix_agent_jobs_vuln_id'), table_name='agent_jobs')
    op.drop_index(op.f('ix_agent_jobs_target_id'), table_name='agent_jobs')
    op.drop_index('ix_agent_jobs_status', table_name='agent_jobs')
    op.drop_index('ix_agent_jobs_project_id_id', table_name='agent_jobs')
    op.drop_index(op.f('ix_agent_jobs_project_id'), table_name='agent_jobs')
    op.drop_index(op.f('ix_agent_jobs_parent_id'), table_name='agent_jobs')
    op.drop_index(op.f('ix_agent_jobs_owner_id'), table_name='agent_jobs')
    op.drop_index(op.f('ix_agent_jobs_mission_id'), table_name='agent_jobs')
    op.drop_index(op.f('ix_agent_jobs_agent_id'), table_name='agent_jobs')
    op.drop_table('agent_jobs')
    op.drop_table('llm_connections')
