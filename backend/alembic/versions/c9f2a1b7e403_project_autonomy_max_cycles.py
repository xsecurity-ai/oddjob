"""project.autonomy_max_cycles (feat-06 autonomous planner, opt-in switch)

One additive column on `projects`: `autonomy_max_cycles`, the ceiling on
how many bounded planner cycles an engagement may run unattended. 0 is
OFF, which is the default on purpose -- an engine that drives agent
actions against a client's estate must never start because a column was
forgotten. With it 0 the planner only proposes.

NOT NULL needs a server_default, or the ADD COLUMN fails on a populated
table (CLAUDE.md). `server_default="0"` leaves every existing engagement
exactly as it was -- proposing only, never acting. The column is guarded
with `_has_column` like the siblings on this chain, because the live
database has had objects created by hand and an unguarded `add_column`
over one already present fails the migration and stops the app starting.
Not indexed: it is read only when the planner runs for one named project,
never filtered on.

Chained off `b4e1c9a7d350` (engagement templates / categories), the
single head on main. A sibling (feat-10) builds in parallel; re-point
this `down_revision` on rebase if it lands first, to keep `heads == 1`.

Revision ID: c9f2a1b7e403
Revises: b4e1c9a7d350
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c9f2a1b7e403"
down_revision: str | Sequence[str] | None = "b4e1c9a7d350"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _has_column(table: str, column: str) -> bool:
    return column in {c["name"]
                      for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if not _has_column("projects", "autonomy_max_cycles"):
        op.add_column(
            "projects",
            sa.Column("autonomy_max_cycles", sa.Integer(), nullable=False,
                      server_default="0"))


def downgrade() -> None:
    if _has_column("projects", "autonomy_max_cycles"):
        op.drop_column("projects", "autonomy_max_cycles")
