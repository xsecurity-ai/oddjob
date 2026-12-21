"""partial index on the web exchanges the fingerprint sweep still owes

Revision ID: 6bd97cf26836
Revises: 67559589a212
Create Date: 2026-12-19 18:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6bd97cf26836'
down_revision: Union[str, Sequence[str], None] = '67559589a212'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Spelled out here rather than imported from app.models: a migration is a
# record of what was done, and must not change if the model's does.
FP_DUE_SQL = ("fingerprinted_at IS NULL OR headers_indexed_at IS NULL"
              " OR updated_at > fingerprinted_at"
              " OR updated_at > headers_indexed_at")


def upgrade() -> None:
    """Index the ids of exchanges never fingerprinted/header-indexed or changed since.

    The fingerprint / header-index sweep (`softwarework.run_fingerprints`)
    asked for "the next rows that need work" with a five-way OR no index
    could serve, so once it had caught up every call walked the project's
    whole primary key -- ~1.4M exchanges, ~1.4 s inside Postgres -- to find
    nothing (#527). The row-local arms of that OR are this predicate; a
    partial index on it holds only the rows still owed and is empty in
    steady state. The rules-revision arm is tracked per project instead.
    Keyed (target_id, id) so a project's sweep reads only its own owed rows
    and never another project's backlog.

    Additive and data-free: no column, no backfill, no UPDATE. Built
    CONCURRENTLY, and therefore OUTSIDE the migration's transaction via
    autocommit_block(), as d1bceaac8a5d and 7f935850f061 are: web_addresses
    takes constant ghost-import writes and a plain CREATE INDEX would block
    them for the length of the build. IF NOT EXISTS so a retry after an
    interrupted deploy does not fail -- an INVALID leftover from an
    interrupted CONCURRENTLY build must be dropped by hand.
    """
    with op.get_context().autocommit_block():
        op.create_index(
            "ix_web_addresses_fp_due",
            "web_addresses",
            ["target_id", "id"],
            unique=False,
            postgresql_where=sa.text(FP_DUE_SQL),
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    """Drop it CONCURRENTLY, outside the transaction for the same reason."""
    with op.get_context().autocommit_block():
        op.drop_index(
            "ix_web_addresses_fp_due",
            table_name="web_addresses",
            postgresql_concurrently=True,
            if_exists=True,
        )
