"""what an agentic session is waiting for, and what it tries again

Revision ID: 5b1e0c7d92af
Revises: 43e99600bb1a
Create Date: 2026-12-26

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '5b1e0c7d92af'
down_revision: Union[str, Sequence[str], None] = '43e99600bb1a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for name, kind in (("started_at", sa.DateTime(timezone=True)),
                       ("last_error", sa.Text()),
                       ("last_error_at", sa.DateTime(timezone=True)),
                       ("retry_of_id", sa.Integer()),
                       ("journal", sa.Text())):
        op.add_column("agent_missions", sa.Column(name, kind, nullable=True))
    op.create_foreign_key(
        "fk_agent_missions_retry_of_id", "agent_missions", "agent_missions",
        ["retry_of_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_agent_missions_retry_of_id", "agent_missions", ["retry_of_id"])


def downgrade() -> None:
    op.drop_index("ix_agent_missions_retry_of_id", table_name="agent_missions")
    op.drop_constraint("fk_agent_missions_retry_of_id", "agent_missions",
                       type_="foreignkey")
    for name in ("journal", "retry_of_id", "last_error_at", "last_error", "started_at"):
        op.drop_column("agent_missions", name)
