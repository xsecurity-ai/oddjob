"""partial indexes so the three asset/page backlogs count index-only

`assetwork.pending()` counts what the asset worker still owes: assets
not fetched, asset files not scanned, and 2xx pages not read. The page
count was the expensive one (#529): ~107 ms mean over 7,896 calls in
production, ~1.1 s a call while the page-scan queue was deep. It went
through `ix_web_addresses_unscanned` (`id WHERE scanned_at IS NULL`,
9c2e1f4ab7d3), which is built for the sweep's ORDER BY id LIMIT 100
claim and holds every unscanned row, including the non-2xx ones that
are never read. So a COUNT had to visit the heap for every entry to
re-check status and body, on an ~11 GB table, and the deeper the
backlog the slower the count -- exactly when someone is watching it.

These indexes hold only the owed rows, with predicates that are exactly
the WHERE the counts use (`models.PAGE_BACKLOG_SQL` and its siblings),
keyed on the column the count filters by. The planner answers the count
with an index-only scan and never touches the heap or a TOASTed body.
Measured on a synthetic 400,000-exchange project, 300,000 pages owed:
~1,400 buffers and ~15 ms, against ~101,000 buffers (the whole heap)
and ~120-200 ms before. The page index was 2.2 MB there; like
9c2e1f4ab7d3 it SHRINKS as the queue drains.

The predicates are spelled out here rather than imported from
app.models: a migration is a record of what was done, and must not
change if the module's constants do.

Additive and data-free: no column, no backfill, no UPDATE. Built
CONCURRENTLY, and therefore OUTSIDE the migration's transaction via
autocommit_block(), because web_addresses takes constant ghost-import
writes and a plain CREATE INDEX would block them for the length of the
build. IF NOT EXISTS so a retry after an interrupted deploy does not
fail -- an INVALID leftover from an interrupted CONCURRENTLY build must
be dropped by hand.

Revision ID: 9e287ef6fcca
Revises: 6bd97cf26836
Create Date: 2026-12-19 18:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '9e287ef6fcca'
down_revision: Union[str, Sequence[str], None] = '6bd97cf26836'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

PAGE_BACKLOG_SQL = ("scanned_at IS NULL AND status_code >= 200 "
                    "AND status_code < 300 "
                    "AND (response IS NOT NULL OR response_enc IS NOT NULL)")
ASSET_UNFETCHED_SQL = ("fetched_at IS NULL "
                       "AND kind IN ('other', 'script', 'stylesheet')")
ASSET_FILE_UNSCANNED_SQL = "scanned_at IS NULL"

INDEXES = (
    ("ix_web_addresses_page_backlog", "web_addresses", "target_id",
     PAGE_BACKLOG_SQL),
    ("ix_web_assets_unfetched", "web_assets", "project_id",
     ASSET_UNFETCHED_SQL),
    ("ix_web_asset_files_unscanned", "web_asset_files", "project_id",
     ASSET_FILE_UNSCANNED_SQL),
)


def upgrade() -> None:
    """Build the three partial indexes CONCURRENTLY, outside the txn."""
    with op.get_context().autocommit_block():
        for name, table, col, where in INDEXES:
            op.create_index(
                name, table, [col], unique=False,
                postgresql_where=sa.text(where),
                postgresql_concurrently=True,
                if_not_exists=True,
            )


def downgrade() -> None:
    """Drop them CONCURRENTLY, outside the transaction for the same reason."""
    with op.get_context().autocommit_block():
        for name, table, _col, _where in INDEXES:
            op.drop_index(name, table_name=table,
                          postgresql_concurrently=True, if_exists=True)
