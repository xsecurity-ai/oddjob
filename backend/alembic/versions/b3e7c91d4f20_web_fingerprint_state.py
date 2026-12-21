"""web exchange fingerprint state

Two nullable columns on `web_addresses` recording which revision of
Oddjob's own fingerprint rules last read an exchange, and when. NULL is
"never evaluated", so existing rows are picked up by the first sweep with
no backfill.

Revision ID: b3e7c91d4f20
Revises: e7b3c1d94a56
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'b3e7c91d4f20'
down_revision: Union[str, Sequence[str], None] = "e7b3c1d94a56"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("web_addresses",
                  sa.Column("fingerprint_rev", sa.String(16), nullable=True))
    op.add_column("web_addresses",
                  sa.Column("fingerprinted_at", sa.DateTime(timezone=True),
                            nullable=True))


def downgrade() -> None:
    op.drop_column("web_addresses", "fingerprinted_at")
    op.drop_column("web_addresses", "fingerprint_rev")
