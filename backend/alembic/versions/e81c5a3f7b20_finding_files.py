"""the files a code finding was seen in

Revision ID: e81c5a3f7b20
Revises: b63147cfb3ef
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e81c5a3f7b20"
down_revision: str | Sequence[str] | None = "b63147cfb3ef"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "finding_files",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("vuln_id", sa.Integer(),
                  sa.ForeignKey("vulns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("web_assets.id", ondelete="CASCADE")),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("main", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("code", sa.Text(), nullable=False, server_default=""),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("vuln_id", "key", name="uq_finding_files_vuln_key"),
    )
    op.create_index("ix_finding_files_asset_id", "finding_files", ["asset_id"])


def downgrade() -> None:
    op.drop_table("finding_files")
