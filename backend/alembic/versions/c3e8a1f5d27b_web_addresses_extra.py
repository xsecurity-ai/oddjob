"""web_addresses.extra: per-exchange probe facts (httpx hashes, counts, chain)

Revision ID: c3e8a1f5d27b
Revises: b7c4d2e9f1a3
Create Date: 2026-12-08
"""
import sqlalchemy as sa

from alembic import op

revision = "c3e8a1f5d27b"
down_revision = "b7c4d2e9f1a3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Nullable with no default: a plain ADD COLUMN, which both SQLite
    # and Postgres do without rewriting the table.
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("web_addresses")}
    if "extra" in cols:
        return
    op.add_column("web_addresses", sa.Column("extra", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("web_addresses") as b:
        b.drop_column("extra")
