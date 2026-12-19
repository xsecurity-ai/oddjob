"""partial index web_addresses gobuster rows

Revision ID: d1bceaac8a5d
Revises: c746efaad8f5
Create Date: 2026-12-18 23:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd1bceaac8a5d'
down_revision: Union[str, Sequence[str], None] = 'c746efaad8f5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Spelled out here rather than imported from app.models: a migration is a
# record of what was done, and must not change if the model's constant does.
GOBUSTER_SOURCES_SQL = "sources ILIKE '%gobuster%'"


def upgrade() -> None:
    """Index content discovery's rows of web_addresses, and only those.

    `webtargets.crawl_seeds` runs on every standing-orders cycle and asks
    for the project's `gobuster` rows. `sources ILIKE '%gobuster%'` cannot
    use an ordinary index, so each cycle was a pass over every exchange in
    the project -- ~1.4M rows, ~2.5 s inside Postgres, 30+ times every 15
    minutes on a large engagement (#516). A partial index whose predicate
    is that clause holds a few percent of the table and turns the read
    into a scan of content discovery's rows alone.

    Additive and data-free: no column, no backfill, no UPDATE. Built
    CONCURRENTLY, and therefore OUTSIDE the migration's transaction via
    autocommit_block(), for the same reason as b4f0fdbcb408: web_addresses
    takes constant ghost-import writes and a plain CREATE INDEX would block
    them for the length of the build (one pass over the table). IF NOT
    EXISTS so a retry after an interrupted deploy does not fail -- an
    INVALID leftover from an interrupted CONCURRENTLY build must be
    dropped by hand.
    """
    with op.get_context().autocommit_block():
        op.create_index(
            "ix_web_addresses_gobuster",
            "web_addresses",
            ["target_id"],
            unique=False,
            postgresql_where=sa.text(GOBUSTER_SOURCES_SQL),
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    """Drop it CONCURRENTLY, outside the transaction for the same reason."""
    with op.get_context().autocommit_block():
        op.drop_index(
            "ix_web_addresses_gobuster",
            table_name="web_addresses",
            postgresql_concurrently=True,
            if_exists=True,
        )
