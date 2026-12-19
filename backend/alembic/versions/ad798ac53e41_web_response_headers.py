"""web_response_headers: searchable response headers per captured exchange

Issue #431. Two changes:

  * `web_addresses.headers_indexed_at` -- when the exchange's headers
    were last copied into the new table. Nullable, NO default: on
    Postgres that is a catalogue-only ALTER, so adding it to a table of
    millions of rows rewrites nothing and holds its lock for an instant.
    Guarded, because production has had columns added by hand.
  * `web_response_headers` -- one row per (exchange, header), built
    EMPTY. There is deliberately no backfill here: copying headers out of
    every stored response would read gigabytes of TOAST inside the
    deploy's `alembic upgrade head`. The fingerprint sweep
    (`app/softwarework.py`) does it instead, in its ordinary paced
    batches, picking up every row whose `headers_indexed_at` is NULL --
    and the header search reports how many in scope are still owed.

No long text is indexed: `value` can exceed the ~2.7 KB btree cap (a
CSP routinely does) and is matched by substring anyway. The table is new
and empty, so its indexes are built inside the transaction -- there is
nothing for CONCURRENTLY to protect.

Revision ID: ad798ac53e41
Revises: b4f0fdbcb408
Create Date: 2026-12-18
"""
import sqlalchemy as sa

from alembic import op

revision = "ad798ac53e41"
down_revision = "b4f0fdbcb408"
branch_labels = None
depends_on = None


def _has_column(table: str, column: str) -> bool:
    return any(c["name"] == column
               for c in sa.inspect(op.get_bind()).get_columns(table))


def _has_table(table: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table)


def upgrade() -> None:
    if not _has_column("web_addresses", "headers_indexed_at"):
        op.add_column("web_addresses",
                      sa.Column("headers_indexed_at",
                                sa.DateTime(timezone=True), nullable=True))

    if not _has_table("web_response_headers"):
        op.create_table(
            "web_response_headers",
            sa.Column("id", sa.BigInteger(), primary_key=True),
            sa.Column("web_address_id", sa.Integer(),
                      sa.ForeignKey("web_addresses.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("target_id", sa.Integer(),
                      sa.ForeignKey("targets.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("name", sa.String(128), nullable=False),
            sa.Column("value", sa.Text(), nullable=False, server_default=""),
        )
        # Every FK indexed: rows are deleted through both.
        op.create_index("ix_web_response_headers_web_address_id",
                        "web_response_headers", ["web_address_id"])
        op.create_index("ix_web_response_headers_target_name",
                        "web_response_headers", ["target_id", "name"])


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS web_response_headers")
    if _has_column("web_addresses", "headers_indexed_at"):
        op.drop_column("web_addresses", "headers_indexed_at")
