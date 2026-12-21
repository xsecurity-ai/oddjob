"""projects.ghost_post_install: operator bash run on each AWS Ghost's host

Nullable Text, and NULL/empty is a complete no-op: nothing is appended to
the cloud-init user-data, so a project that set nothing provisions exactly
as before. Nullable for that reason -- no backfill, no behaviour change on
upgrade.

Guarded, like `a7e2d94c1f30`: the live database has had columns added to it
by hand before, and an unguarded `add_column` over one that is already there
fails the migration and stops the app from starting.

No `server_default`: the column is nullable, so there is no populated-table
NOT NULL problem to solve.

Revision ID: 4b7683795e50
Revises: c62947917219
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "4b7683795e50"
down_revision: str | Sequence[str] | None = "c62947917219"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COLUMN = "ghost_post_install"


def _has(table: str, column: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return column in {c["name"] for c in insp.get_columns(table)}


def upgrade() -> None:
    if not _has("projects", _COLUMN):
        op.add_column("projects", sa.Column(_COLUMN, sa.Text(), nullable=True))


def downgrade() -> None:
    if _has("projects", _COLUMN):
        op.drop_column("projects", _COLUMN)
