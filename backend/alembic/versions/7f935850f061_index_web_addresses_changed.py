"""index web_addresses by when each exchange last changed

Revision ID: 7f935850f061
Revises: d1bceaac8a5d
Create Date: 2026-12-19 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7f935850f061'
down_revision: Union[str, Sequence[str], None] = 'd1bceaac8a5d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Spelled out here rather than imported from app.software: a migration is a
# record of what was done, and must not change if the module's does.
CHANGED_SQL = "GREATEST(updated_at, fingerprinted_at)"


def upgrade() -> None:
    """Index web_addresses on the later of updated_at and fingerprinted_at.

    The Known Software import (`software.import_inventory`) now reads only
    the exchanges changed since its last read (#520) rather than every
    exchange of the project -- ~1.3M rows, ~1.2-1.5 s inside Postgres per
    refresh on a large engagement. "Changed since" is this expression:
    `updated_at` moves on every ORM write, and the fingerprint sweep, which
    deliberately leaves it alone, stamps `fingerprinted_at`. Without an
    index on the expression itself, asking for the rows past a point in it
    is the same full scan.

    Additive and data-free: no column, no backfill, no UPDATE. GREATEST over
    two timestamptz columns is immutable, so it is indexable. Built
    CONCURRENTLY, and therefore OUTSIDE the migration's transaction via
    autocommit_block(), for the same reason as d1bceaac8a5d: web_addresses
    takes constant ghost-import writes and a plain CREATE INDEX would block
    them for the length of the build. IF NOT EXISTS so a retry after an
    interrupted deploy does not fail -- an INVALID leftover from an
    interrupted CONCURRENTLY build must be dropped by hand.
    """
    with op.get_context().autocommit_block():
        op.create_index(
            "ix_web_addresses_changed",
            "web_addresses",
            [sa.text(CHANGED_SQL)],
            unique=False,
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    """Drop it CONCURRENTLY, outside the transaction for the same reason."""
    with op.get_context().autocommit_block():
        op.drop_index(
            "ix_web_addresses_changed",
            table_name="web_addresses",
            postgresql_concurrently=True,
            if_exists=True,
        )
