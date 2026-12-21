"""web_addresses.has_login: flag pages that show a login form

The "Login Forms" view filters on it, so it is indexed. Set at ingest
(app/weburl path in routers/scans, the proxy capture, and replay) and
re-derived by the fingerprint sweep (app/softwarework), which the ENGINE
bump brings every existing exchange back through — that is the backfill,
so there is no data migration here. Non-null with a server default, so
existing rows adopt False with no rewrite.

Revision ID: a1c7e2f49b83
Revises: 6b2e9c4a1f07
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = 'a1c7e2f49b83'
down_revision: str | Sequence[str] | None = "6b2e9c4a1f07"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "web_addresses",
        sa.Column("has_login", sa.Boolean(), nullable=False,
                  server_default="false"))
    op.create_index(
        "ix_web_addresses_has_login", "web_addresses", ["has_login"])


def downgrade() -> None:
    op.drop_index("ix_web_addresses_has_login", table_name="web_addresses")
    op.drop_column("web_addresses", "has_login")
