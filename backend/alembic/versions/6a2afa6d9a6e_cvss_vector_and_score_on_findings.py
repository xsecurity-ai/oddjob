"""cvss vector and score on findings

Revision ID: 6a2afa6d9a6e
Revises: 8d5e8468c654
Create Date: 2026-12-25 20:48:32.836870

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6a2afa6d9a6e'
down_revision: Union[str, Sequence[str], None] = '8d5e8468c654'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("vulns")}
    for column in (
        sa.Column("cvss_vector", sa.String(64), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_source", sa.String(16), nullable=True),
        sa.Column("cvss_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("cvss_error", sa.String(500), nullable=True),
    ):
        if column.name not in have:
            op.add_column("vulns", column)
    indexes = {i["name"] for i in sa.inspect(op.get_bind()).get_indexes("vulns")}
    if "ix_vulns_cvss_score" not in indexes:
        op.create_index("ix_vulns_cvss_score", "vulns", ["cvss_score"])


def downgrade() -> None:
    op.drop_index("ix_vulns_cvss_score", table_name="vulns")
    for name in ("cvss_error", "cvss_attempts", "cvss_source", "cvss_score",
                 "cvss_vector"):
        op.drop_column("vulns", name)
