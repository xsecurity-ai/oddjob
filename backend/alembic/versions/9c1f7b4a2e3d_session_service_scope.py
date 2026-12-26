"""agentic session service scope

Revision ID: 9c1f7b4a2e3d
Revises: 43e99600bb1a
Create Date: 2026-12-26

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '9c1f7b4a2e3d'
down_revision: Union[str, Sequence[str], None] = '43e99600bb1a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_OPEN = "('proposed', 'queued', 'running', 'waiting', 'paused')"


def _missing(table: str, column: str) -> bool:
    return column not in {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if _missing("agent_missions", "service_id"):
        op.add_column("agent_missions", sa.Column("service_id", sa.Integer(), nullable=True))
        op.create_foreign_key(
            "fk_agent_missions_service_id", "agent_missions", "services",
            ["service_id"], ["id"], ondelete="SET NULL")
        op.create_index("ix_agent_missions_service_id", "agent_missions", ["service_id"])
        # Replace the two indexes that used to say "one session per target"
        # with ones that say "one session per (target, service) scope", so a
        # host-wide session and a session scoped to one of its services can
        # be open at once -- and so can two sessions on two different
        # services of the same host -- but never two of the same scope.
        op.drop_index("uq_agent_sessions_open", table_name="agent_missions")
        op.drop_index("uq_agent_sessions_generation", table_name="agent_missions")
        op.create_index(
            "uq_agent_sessions_open", "agent_missions",
            ["project_id", "target_id", sa.text("COALESCE(service_id, -1)")],
            unique=True, postgresql_where=sa.text(f"kind = 'session' AND status IN {_OPEN}"))
        op.create_index(
            "uq_agent_sessions_generation", "agent_missions",
            ["project_id", "target_id", "scan_gen", sa.text("COALESCE(service_id, -1)")],
            unique=True, postgresql_where=sa.text("kind = 'session'"))


def downgrade() -> None:
    # Service-scoped sessions have no meaning to the earlier schema, and one
    # alongside a host-wide session on the same target would collide with
    # the one-per-target index this restores.
    op.execute("DELETE FROM agent_missions WHERE kind = 'session' AND service_id IS NOT NULL")
    op.drop_index("uq_agent_sessions_generation", table_name="agent_missions")
    op.drop_index("uq_agent_sessions_open", table_name="agent_missions")
    op.create_index(
        "uq_agent_sessions_open", "agent_missions", ["project_id", "target_id"],
        unique=True, postgresql_where=sa.text(f"kind = 'session' AND status IN {_OPEN}"))
    op.create_index(
        "uq_agent_sessions_generation", "agent_missions",
        ["project_id", "target_id", "scan_gen"], unique=True,
        postgresql_where=sa.text("kind = 'session'"))
    op.drop_index("ix_agent_missions_service_id", table_name="agent_missions")
    op.drop_constraint("fk_agent_missions_service_id", "agent_missions", type_="foreignkey")
    op.drop_column("agent_missions", "service_id")
