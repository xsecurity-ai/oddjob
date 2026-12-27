"""task passes and rules for one task

Revision ID: ee08e4dd591e
Revises: 240c1df85bc0
Create Date: 2026-12-26 19:26:22.230587

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'ee08e4dd591e'
down_revision: str | Sequence[str] | None = '240c1df85bc0'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_OPEN = "('proposed', 'queued', 'running', 'waiting', 'paused')"
GONE = "The service this task was limited to is no longer recorded."


def _scope_indexes(*scope: str) -> None:
    for name in ('uq_agent_sessions_open', 'uq_agent_sessions_generation'):
        op.drop_index(name, table_name='agent_missions')
    op.create_index(
        'uq_agent_sessions_open', 'agent_missions',
        ['project_id', 'target_id', *map(sa.text, scope)], unique=True,
        postgresql_where=sa.text(f"kind = 'session' AND status IN {_OPEN}"))
    op.create_index(
        'uq_agent_sessions_generation', 'agent_missions',
        ['project_id', 'target_id', 'scan_gen', *map(sa.text, scope)], unique=True,
        postgresql_where=sa.text("kind = 'session'"))


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('agent_missions', sa.Column('service_port', sa.Integer(), nullable=True))
    op.add_column('agent_missions', sa.Column(
        'service_protocol', sa.String(length=8), nullable=True))
    op.execute("UPDATE agent_missions m SET service_port = s.port, "
               "service_protocol = s.protocol FROM services s WHERE s.id = m.service_id")
    # One whose service was deleted reads as host-wide by now. What it was
    # started for is still in the approval of its start.
    lost = ("FROM approvals a WHERE a.session_id = m.session_id "
            "AND a.tool_name = 'start_agentic_session' AND m.kind = 'session' "
            "AND m.service_port IS NULL "
            r"""AND a.subject ~ '"service": "port [0-9]{1,5}/[a-z]{1,8}'""")
    # Its scope may have been taken since, so it ends and gives up its place.
    op.execute(sa.text(
        f"UPDATE agent_missions m SET status = 'stopped', reason = '{GONE}', "
        f"finished_at = now() {lost} AND m.status IN {_OPEN}".replace(":", r"\:")))
    op.execute(sa.text((
        r"""UPDATE agent_missions m SET scan_gen = NULL,
            service_port = substring(a.subject from '"service": "port ([0-9]+)/')::int,
            service_protocol = substring(a.subject from '"service": "port [0-9]+/([a-z]+)') """
        + lost).replace(":", r"\:")))
    _scope_indexes("COALESCE(service_port, -1)", "COALESCE(service_protocol, '')")
    # A project may have several tasks open: the queue decides which run.
    op.drop_index('uq_agent_missions_active', table_name='agent_missions')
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
    # The older version allows one open task across a project, and would read a
    # task whose service is gone as one on the whole host.
    op.execute("UPDATE agent_missions m SET status = 'stopped', finished_at = now(), "
               "reason = 'stopped by a downgrade' WHERE kind = 'mission' "
               "AND status IN ('running', 'waiting', 'paused') AND EXISTS ("
               "SELECT 1 FROM agent_missions o WHERE o.project_id = m.project_id "
               "AND o.kind = 'mission' AND o.id < m.id "
               "AND o.status IN ('running', 'waiting', 'paused'))")
    op.create_index(
        'uq_agent_missions_active', 'agent_missions', ['project_id'], unique=True,
        postgresql_where=sa.text(
            "status IN ('running', 'waiting', 'paused') AND kind = 'mission'"))
    op.execute(f"UPDATE agent_missions SET status = 'stopped', reason = '{GONE}', "
               "finished_at = now() WHERE service_port IS NOT NULL "
               f"AND service_id IS NULL AND status IN {_OPEN}")
    op.execute("UPDATE agent_missions SET scan_gen = NULL "
               "WHERE service_port IS NOT NULL AND service_id IS NULL")
    _scope_indexes("COALESCE(service_id, -1)")
    op.drop_column('agent_missions', 'service_protocol')
    op.drop_column('agent_missions', 'service_port')
    # An older version would read these as rules for the whole project.
    op.execute("DELETE FROM approval_rules WHERE mission_id IS NOT NULL")
    op.drop_column('approval_rules', 'mission_id')
    for name in ('pass_state', 'pass_no', 'passes', 'max_minutes', 'by_hand'):
        op.drop_column('agent_missions', name)
