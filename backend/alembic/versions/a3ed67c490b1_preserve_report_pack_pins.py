"""Preserve current and historical report pins when deleting a report type.

Revision ID: a3ed67c490b1
Revises: d1e4b6a8c2f9
"""
from alembic import op
import sqlalchemy as sa

revision = "a3ed67c490b1"
down_revision = "d1e4b6a8c2f9"
branch_labels = None
depends_on = None


def _replace(ondelete: str | None) -> None:
    inspector = sa.inspect(op.get_bind())
    for table in ("reports", "report_revisions"):
        for fk in inspector.get_foreign_keys(table):
            if fk["constrained_columns"] == ["pack_revision_id"] and fk["referred_table"] == "report_pack_revisions":
                op.drop_constraint(fk["name"], table, type_="foreignkey")
        op.create_foreign_key(f"fk_{table}_pack_revision_id", table, "report_pack_revisions",
                              ["pack_revision_id"], ["id"], ondelete=ondelete)


def upgrade() -> None:
    # NO ACTION still permits deleting a project and its reports together,
    # but a pack deletion on its own cannot silently null either pin.
    _replace(None)


def downgrade() -> None:
    _replace("SET NULL")
