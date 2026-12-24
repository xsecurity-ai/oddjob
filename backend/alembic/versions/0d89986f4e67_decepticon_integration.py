"""decepticon integration

Revision ID: 0d89986f4e67
Revises: 97de999ac799
Create Date: 2026-12-24 14:16:23.949350

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0d89986f4e67'
down_revision: Union[str, Sequence[str], None] = '97de999ac799'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    have = sa.inspect(op.get_bind()).get_table_names()
    stamps = lambda: (
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    if "decepticon_links" not in have:
        op.create_table(
            "decepticon_links",
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"),
                      primary_key=True),
            sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False),
            sa.Column("token_hash", sa.String(64), unique=True),
            sa.Column("token_prefix", sa.String(16)),
            sa.Column("last_sync_at", sa.DateTime(timezone=True)),
            *stamps())
    if "decepticon_files" not in have:
        op.create_table(
            "decepticon_files",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("engagement", sa.String(120), nullable=False),
            sa.Column("path", sa.String(700), nullable=False),
            # The unique key: the two names together can pass a btree entry's limit.
            sa.Column("path_hash", sa.String(64), nullable=False),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("size", sa.Integer(), nullable=False),
            sa.Column("note", sa.String(200), nullable=False),
            sa.Column("content", sa.LargeBinary(), nullable=False),
            *stamps(),
            sa.UniqueConstraint("project_id", "path_hash", name="uq_decepticon_file"))
        op.create_index("ix_decepticon_files_project_id", "decepticon_files", ["project_id"])


def downgrade() -> None:
    op.drop_table("decepticon_files")
    op.drop_table("decepticon_links")
