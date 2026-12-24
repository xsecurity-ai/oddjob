"""custom skills and the skill call log

Revision ID: 143cc7ecdbab
Revises: 97de999ac799
Create Date: 2026-12-24 15:13:38.608823

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '143cc7ecdbab'
down_revision: Union[str, Sequence[str], None] = '97de999ac799'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    have = sa.inspect(op.get_bind()).get_table_names()
    if "skill_entries" not in have:
        op.create_table(
            "skill_entries",
            sa.Column("slug", sa.String(64), primary_key=True),
            sa.Column("files", sa.JSON(), nullable=True),
            sa.Column("for_agent", sa.Boolean(), server_default=sa.true(), nullable=False),
            sa.Column("for_mcp", sa.Boolean(), server_default=sa.true(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    if "skill_calls" not in have:
        op.create_table(
            "skill_calls",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("slug", sa.String(64), nullable=False),
            sa.Column("via", sa.String(8), nullable=False),
            sa.Column("found", sa.Boolean(), nullable=False),
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="SET NULL"), nullable=True),
            sa.Column("at", sa.DateTime(timezone=True), nullable=False))
        for col in ("slug", "project_id", "at"):
            op.create_index(f"ix_skill_calls_{col}", "skill_calls", [col])


def downgrade() -> None:
    op.drop_table("skill_calls")
    op.drop_table("skill_entries")
