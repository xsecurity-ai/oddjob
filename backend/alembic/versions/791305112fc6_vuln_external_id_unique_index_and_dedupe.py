"""vuln external_id unique index and dedupe

`external_id` is the finding de-duplication key: "one row per
(target_id, external_id), re-import amends in place". It was only ever
enforced in the importers, so two imports that both saw no row and both
inserted (the concurrent-import race in #441) left two rows sharing one
key -- which then crash-looped the asset/NSE workers on
`MultipleResultsFound` (#470). This migration closes that for good: it
merges the duplicates already stored, then adds the DB-level constraint
that stops new ones.

Two steps, in order, because the index cannot be created while a
duplicate exists:

1. **Merge existing duplicates.** For each (target_id, external_id) group
   with more than one row (external_id not null), keep the OLDEST row
   (lowest id -- the one the workers already prefer) and fold the rest
   into it:
     * evidence quotes and PoCs are reassigned to the keeper (PoCs would
       otherwise be orphaned by their SET NULL, and a proof is worth
       keeping);
     * the keeper's secret is kept; if it has none, the oldest loser's is
       moved over (finding_secrets is one-per-vuln);
     * tags are NOT carried over -- they were annotations on a row that
       should never have existed, and `tags` is polymorphic with a unique
       (entity_type, entity_id, tag) that a blind reassign would collide
       on; they CASCADE-delete with the loser;
   then the loser rows are deleted (their remaining CASCADE children go
   with them).

2. **Add the partial UNIQUE index** on (target_id, external_id) where
   external_id is not null. Partial so the many rows with no external_id
   (manually-entered findings, agent findings) are unaffected -- NULLs are
   not de-duplicated.

Idempotent and dialect-portable (SQLite for tests, Postgres in
production): guarded against a hand-added index, and uses only SQL both
accept.

Revision ID: 791305112fc6
Revises: c89442f6015c
Create Date: 2026-12-17 23:57:36.018175

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = '791305112fc6'
down_revision: str | Sequence[str] | None = 'c89442f6015c'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

INDEX_NAME = "uq_vulns_target_external_id"


def _dedupe(bind) -> None:
    """Fold duplicate (target_id, external_id) vulns into the oldest."""
    groups = bind.execute(sa.text(
        "SELECT target_id, external_id FROM vulns "
        "WHERE external_id IS NOT NULL "
        "GROUP BY target_id, external_id HAVING COUNT(*) > 1"
    )).fetchall()

    for target_id, external_id in groups:
        ids = [r[0] for r in bind.execute(sa.text(
            "SELECT id FROM vulns WHERE target_id = :t AND external_id = :e "
            "ORDER BY id"), {"t": target_id, "e": external_id}).fetchall()]
        keep, losers = ids[0], ids[1:]
        if not losers:
            continue

        # finding_secrets is one-per-vuln (unique vuln_id). Keep the
        # keeper's; if it has none, move the oldest loser's over. The
        # value is the same across duplicates (same fingerprint), so the
        # others are dropped with their rows.
        keeper_has_secret = bind.execute(sa.text(
            "SELECT 1 FROM finding_secrets WHERE vuln_id = :k"),
            {"k": keep}).first()
        if keeper_has_secret is None:
            mover = bind.execute(sa.text(
                "SELECT id FROM finding_secrets WHERE vuln_id IN :ls "
                "ORDER BY vuln_id LIMIT 1").bindparams(
                    sa.bindparam("ls", expanding=True)),
                {"ls": losers}).first()
            if mover is not None:
                bind.execute(sa.text(
                    "UPDATE finding_secrets SET vuln_id = :k WHERE id = :i"),
                    {"k": keep, "i": mover[0]})

        # Evidence quotes and PoCs carry over to the keeper. Neither has a
        # unique on vuln_id, so a bulk reassign is safe.
        for tbl in ("finding_evidence_quotes", "pocs"):
            bind.execute(sa.text(
                f"UPDATE {tbl} SET vuln_id = :k WHERE vuln_id IN :ls"
            ).bindparams(sa.bindparam("ls", expanding=True)),
                {"k": keep, "ls": losers})

        # Delete the losers. Their remaining finding_secrets/quotes/tags
        # go with them (CASCADE); any PoC we didn't move is already
        # reassigned above.
        bind.execute(sa.text(
            "DELETE FROM vulns WHERE id IN :ls").bindparams(
                sa.bindparam("ls", expanding=True)), {"ls": losers})


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    # Merge first -- a unique index refuses to build over an existing
    # duplicate, and production has them.
    _dedupe(bind)

    existing = {i["name"] for i in insp.get_indexes("vulns")}
    if INDEX_NAME not in existing:
        op.create_index(
            INDEX_NAME, "vulns", ["target_id", "external_id"], unique=True,
            postgresql_where=sa.text("external_id IS NOT NULL"),
            sqlite_where=sa.text("external_id IS NOT NULL"))


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if INDEX_NAME in {i["name"] for i in insp.get_indexes("vulns")}:
        op.drop_index(INDEX_NAME, table_name="vulns")
    # The merged duplicates are not restored -- they should not have
    # existed, and nothing downstream depends on them coming back.
