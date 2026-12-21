"""web_addresses.has_detection: a stored, trigger-maintained, indexed flag

Revision ID: 974597fd1106
Revises: 0be6fb172e25
Create Date: 2026-12-19 18:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '974597fd1106'
down_revision: Union[str, Sequence[str], None] = '0be6fb172e25'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Spelled out here rather than imported from app.models (WEB_DETECTS_SQL): a
# migration is a record of what was done, and must not change if the
# module's does. A later change to the definition is a new migration that
# replaces the function and recomputes the column.
DETECTS_NEW = ("NEW.tech IS NOT NULL OR NEW.extra LIKE '%\"fingerprints\"%'"
               " OR NEW.extra LIKE '%\"nuclei\"%'")
DETECTS = ("tech IS NOT NULL OR extra LIKE '%\"fingerprints\"%'"
           " OR extra LIKE '%\"nuclei\"%'")

#: Ids per backfill UPDATE. Each batch is its own short transaction, so no
#: row lock and no snapshot is held for the length of the whole table.
BATCH = 20000


def _has_column(bind) -> bool:
    return any(c["name"] == "has_detection"
               for c in sa.inspect(bind).get_columns("web_addresses"))


def upgrade() -> None:
    """Add `has_detection`, maintain it by trigger, backfill it, index it (#555).

    Why: the exposure rebuild and the Known Software import selected the
    exchanges that can carry a detection with `tech IS NOT NULL OR extra
    LIKE '%"fingerprints"%' OR extra LIKE '%"nuclei"%'`, evaluated on every
    row of the project on every pass, detoasting `extra` to do it. Evaluated
    once per write instead, and stored, the readers filter on a boolean and
    a partial index.

    Lock and cost, for a table of ~1.4M rows / ~12 GB:

      1. ADD COLUMN ... NOT NULL DEFAULT false is a catalogue change on
         Postgres 11+ (the default is stored once, not written into every
         row): a momentary ACCESS EXCLUSIVE lock, no rewrite. Guarded, as
         production has hand-added columns. NOT a `GENERATED ALWAYS AS
         (...) STORED` column, which would be simpler to maintain but
         REWRITES the whole table under ACCESS EXCLUSIVE to add.
      2. A BEFORE INSERT / BEFORE UPDATE OF tech, extra, has_detection
         trigger computes it from the row, so every writer -- importers,
         ghost ingest, merges, the fingerprint sweep, raw SQL -- keeps it
         right without code of its own. An UPDATE that sets neither column
         (the page sweep stamping `scanned_at`) does not fire it and pays
         nothing. Created BEFORE the backfill and committed, so no row
         written from here on can be missed by it.
      3. The backfill sets `true` only where the predicate holds -- the few
         percent of rows that carry a detection; every other row already
         reads `false` from the catalogue default and is never rewritten.
         Batched by primary-key range, BATCH ids a transaction, OUTSIDE the
         migration's transaction (autocommit_block): each batch holds row
         locks on at most BATCH rows for a moment, and no long snapshot pins
         vacuum. It reads every row's `extra` once -- the cost the readers
         paid per pass, paid once.
      4. The partial index is built CONCURRENTLY, outside the transaction,
         as d1bceaac8a5d and 7f935850f061 are: no write is blocked for the
         length of the build. IF NOT EXISTS so a retry after an interrupted
         deploy does not fail (an INVALID leftover from an interrupted
         CONCURRENTLY build must be dropped by hand).

    Re-runnable from any point: every step is guarded or idempotent.
    """
    bind = op.get_bind()
    if not _has_column(bind):
        op.add_column("web_addresses", sa.Column(
            "has_detection", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute(f"""
        CREATE OR REPLACE FUNCTION web_addresses_detection() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            NEW.has_detection := COALESCE({DETECTS_NEW}, false);
            RETURN NEW;
        END
        $$""")
    op.execute("DROP TRIGGER IF EXISTS web_addresses_detection ON web_addresses")
    op.execute("""
        CREATE TRIGGER web_addresses_detection
        BEFORE INSERT OR UPDATE OF tech, extra, has_detection ON web_addresses
        FOR EACH ROW EXECUTE FUNCTION web_addresses_detection()""")
    with op.get_context().autocommit_block():
        bind = op.get_bind()
        top = bind.execute(sa.text("SELECT coalesce(max(id), 0) FROM web_addresses")).scalar()
        lo = 0
        while lo <= top:
            # `NOT has_detection` makes a re-run skip what an earlier one set.
            bind.execute(sa.text(
                "UPDATE web_addresses SET has_detection = true"
                " WHERE id >= :lo AND id < :hi AND NOT has_detection"
                f" AND ({DETECTS})"), {"lo": lo, "hi": lo + BATCH})
            lo += BATCH
        op.create_index(
            "ix_web_addresses_detects",
            "web_addresses",
            ["target_id", "id"],
            unique=False,
            postgresql_where=sa.text("has_detection"),
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index(
            "ix_web_addresses_detects",
            table_name="web_addresses",
            postgresql_concurrently=True,
            if_exists=True,
        )
    op.execute("DROP TRIGGER IF EXISTS web_addresses_detection ON web_addresses")
    op.execute("DROP FUNCTION IF EXISTS web_addresses_detection()")
    if _has_column(op.get_bind()):
        op.drop_column("web_addresses", "has_detection")
