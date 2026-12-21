"""composite index web_addresses target_id url_hash

Revision ID: b4f0fdbcb408
Revises: 77d33509be64
Create Date: 2026-12-18 16:12:50.221678

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b4f0fdbcb408'
down_revision: Union[str, Sequence[str], None] = '77d33509be64'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add the composite index that serves the URLs-tab group-aggregate.

    The Web -> URLs tab runs GROUP BY (target_id, url_hash) over
    web_addresses (~1.39M rows). The table has separate target_id and
    url_hash indexes but no composite, so the aggregate was a full
    seq-scan + hash-aggregate (~21s on prod -- #486).

    Built CONCURRENTLY, and therefore OUTSIDE the migration's
    transaction via autocommit_block(): web_addresses takes constant
    ghost-import writes, and a plain CREATE INDEX takes a lock that
    blocks them for the length of the build during the deploy's
    `alembic upgrade head`. IF NOT EXISTS so a half-built index from an
    interrupted deploy (CONCURRENTLY can leave one INVALID) does not
    fail the retry -- a leftover invalid index must be dropped by hand.
    """
    with op.get_context().autocommit_block():
        op.create_index(
            "ix_web_addresses_target_url_hash",
            "web_addresses",
            ["target_id", "url_hash"],
            unique=False,
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    """Drop it CONCURRENTLY, outside the transaction for the same reason."""
    with op.get_context().autocommit_block():
        op.drop_index(
            "ix_web_addresses_target_url_hash",
            table_name="web_addresses",
            postgresql_concurrently=True,
            if_exists=True,
        )
