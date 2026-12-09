"""Free-text tags on targets, findings and services

Revision ID: d4e1f2a3b5c6
Revises: c3d9e7a1b2f4
Create Date: 2026-12-09
"""
import sqlalchemy as sa

from alembic import op

revision = "d4e1f2a3b5c6"
down_revision = "c3d9e7a1b2f4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "tags" in set(sa.inspect(op.get_bind()).get_table_names()):
        return
    op.create_table(
        "tags",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("entity_type", sa.String(8), nullable=False),
        sa.Column("entity_id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=True),
        sa.Column("vuln_id", sa.Integer(),
                  sa.ForeignKey("vulns.id", ondelete="CASCADE"), nullable=True),
        sa.Column("service_id", sa.Integer(),
                  sa.ForeignKey("services.id", ondelete="CASCADE"), nullable=True),
        sa.Column("tag", sa.String(200), nullable=False),
        sa.Column("created_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("entity_type", "entity_id", "tag",
                            name="uq_tag_entity_tag"),
    )
    for c in ("entity_type", "entity_id", "target_id", "vuln_id",
              "service_id", "tag"):
        op.create_index(f"ix_tags_{c}", "tags", [c])


def downgrade() -> None:
    if "tags" in set(sa.inspect(op.get_bind()).get_table_names()):
        op.drop_table("tags")
