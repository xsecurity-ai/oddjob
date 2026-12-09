"""dns_records: every DNS record type seen at a target's name

Revision ID: b7c4d2e9f1a3
Revises: d4e1f2a3b5c6
Create Date: 2026-12-09
"""
import sqlalchemy as sa

from alembic import op

revision = "b7c4d2e9f1a3"
down_revision = "d4e1f2a3b5c6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "dns_records" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "dns_records",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rtype", sa.String(12), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("value_sha", sa.String(64), nullable=False),
        sa.Column("ttl", sa.Integer(), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("target_id", "rtype", "name", "value_sha",
                            name="uq_dns_record"),
    )
    op.create_index("ix_dns_records_target_id", "dns_records", ["target_id"])
    op.create_index("ix_dns_records_rtype", "dns_records", ["rtype"])


def downgrade() -> None:
    op.drop_table("dns_records")
