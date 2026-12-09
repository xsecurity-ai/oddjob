"""Script proofs: python and bash beside nuclei, with per-text approval

Revision ID: 695a8a0740b1
Revises: d4e1f2a3b5c6
Create Date: 2026-12-09
"""
import sqlalchemy as sa

from alembic import op

revision = "695a8a0740b1"
down_revision = "d4e1f2a3b5c6"
branch_labels = None
depends_on = None


def _cols() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("pocs")}


def upgrade() -> None:
    have = _cols()
    if "language" not in have:
        op.add_column("pocs", sa.Column("language", sa.String(8), nullable=False,
                                        server_default="nuclei"))
    if "approved_by_id" not in have:
        with op.batch_alter_table("pocs") as b:
            b.add_column(sa.Column("approved_by_id", sa.Integer(), nullable=True))
            b.create_foreign_key("fk_pocs_approved_by_id_users", "users",
                                 ["approved_by_id"], ["id"], ondelete="SET NULL")
    if "approved_at" not in have:
        op.add_column("pocs", sa.Column("approved_at", sa.DateTime(timezone=True),
                                        nullable=True))
    if "approved_sha256" not in have:
        op.add_column("pocs", sa.Column("approved_sha256", sa.String(64),
                                        nullable=True))


def downgrade() -> None:
    have = _cols()
    with op.batch_alter_table("pocs") as b:
        for c in ("approved_sha256", "approved_at", "approved_by_id", "language"):
            if c in have:
                if c == "approved_by_id":
                    b.drop_constraint("fk_pocs_approved_by_id_users",
                                      type_="foreignkey")
                b.drop_column(c)
