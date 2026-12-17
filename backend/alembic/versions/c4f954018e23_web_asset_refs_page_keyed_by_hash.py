"""web_asset_refs page_url keyed by hash

`web_asset_refs.page_url` is unbounded `Text`, but both its unique
constraint (`uq_asset_ref_page`) and its index (`ix_web_asset_refs_page`)
were btrees on the raw URL. A Postgres btree entry is capped near 2.7 KB,
and a crawled page URL can blow past that -- a login redirect carrying a
multi-kilobyte JWT `stateToken` is a real one, observed at 5,816 bytes:

    index row size 5816 exceeds btree version 4 maximum 2704 for index "uq_asset_ref_page"

So the whole crawl-result import for that page fails -- the INSERT, not
the query -- and under a busy ghost crawl the repeated exception and
rollback pin the single worker, which is what made the app laggy. Same
fix `7e1d79f1be45` applied to `web_addresses.url`: `page_url` stays
`Text`, and a sha256 of it carries the index and the uniqueness.

This revision also MERGES the two heads that main carried when it was
written -- `84c0557f4e98` (the planner's fire-probe switch) and
`a3ed67c490b1` (report-pin preservation), which both branched off
`d1e4b6a8c2f9` and so left `alembic upgrade head` with two heads to pick
from. They touch unrelated tables (projects / report pins / web asset
refs), so unifying them here is just bookkeeping, and it restores a
single head for the deploy.

Revision ID: c4f954018e23
Revises: 84c0557f4e98, a3ed67c490b1
Create Date: 2026-12-17 16:30:00.000000
"""
import hashlib
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = 'c4f954018e23'
down_revision: str | Sequence[str] | None = ('84c0557f4e98', 'a3ed67c490b1')
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: Rows per backfill round trip.
BATCH = 2000


def _key(url: str) -> str:
    # The exact shape of weburl.url_key, duplicated here on purpose: a
    # migration has to keep hashing the way it always did even if the
    # application's helper later moves, or an old database re-keys to a
    # value the running code no longer computes.
    return hashlib.sha256((url or "").encode("utf-8", "surrogatepass")).hexdigest()


def _backfill() -> int:
    """Fill `page_url_hash` from sha256(`page_url`) for every row.

    Done in Python rather than SQL so the digest matches what the
    application computes exactly -- there is one implementation of the
    hash and this calls the same shape, the way `7e1d79f1be45` did.
    """
    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, page_url FROM web_asset_refs")).fetchall()
    for i in range(0, len(rows), BATCH):
        chunk = rows[i:i + BATCH]
        bind.execute(
            sa.text("UPDATE web_asset_refs SET page_url_hash = :h WHERE id = :i"),
            [{"i": r[0], "h": _key(r[1])} for r in chunk])
    return len(rows)


def upgrade() -> None:
    """Upgrade schema."""
    # Add nullable, backfill, then set NOT NULL: a NOT NULL column with no
    # default cannot be added to a populated table, and this one carries
    # tens of thousands of rows by the time anyone runs it.
    with op.batch_alter_table('web_asset_refs', schema=None) as batch_op:
        batch_op.add_column(sa.Column('page_url_hash', sa.String(length=64),
                                      nullable=True))

    n = _backfill()
    print(f"  backfilled page_url_hash for {n} web asset ref(s)")

    with op.batch_alter_table('web_asset_refs', schema=None) as batch_op:
        batch_op.alter_column('page_url_hash',
                              existing_type=sa.String(length=64),
                              nullable=False)
        batch_op.drop_index(batch_op.f('ix_web_asset_refs_page'))
        batch_op.drop_constraint(batch_op.f('uq_asset_ref_page'), type_='unique')
        batch_op.create_unique_constraint('uq_asset_ref_page',
                                          ['asset_id', 'page_url_hash'])
        batch_op.create_index(batch_op.f('ix_web_asset_refs_page_url_hash'),
                              ['page_url_hash'], unique=False)


def downgrade() -> None:
    """Downgrade schema.

    The index and the unique constraint go back onto the URL itself. A
    page_url longer than the btree limit cannot exist in the table (its
    INSERT would have failed under the old shape), so rebuilding the raw
    index cannot fail on existing rows.
    """
    with op.batch_alter_table('web_asset_refs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_web_asset_refs_page_url_hash'))
        batch_op.drop_constraint('uq_asset_ref_page', type_='unique')
        batch_op.create_unique_constraint(batch_op.f('uq_asset_ref_page'),
                                          ['asset_id', 'page_url'])
        batch_op.create_index(batch_op.f('ix_web_asset_refs_page'),
                              ['page_url'], unique=False)
        batch_op.drop_column('page_url_hash')
