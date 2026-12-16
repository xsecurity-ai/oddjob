"""finding verification: POE level, status, evidence quotes

The formal verification model on a finding (`models.Vuln`): a
proof-of-exploitation level, a verification status, and a one-to-many
table of verbatim evidence quotes. See `app/verification.py`.

Additive, so every existing finding stays valid: the two new NOT NULL
columns carry a server_default, which backfills the rows already there
(`none` and `unverified`) rather than failing the `ADD COLUMN` the way a
Python-side default would. `verified_at` is nullable -- a finding nobody
has verified has no such timestamp, and that is the correct answer, not
zero.

Guarded per column and per index, like `33f35dedd1a8`: the live database
has had columns added by hand, and an unguarded `add_column` over one
already present fails the migration and stops the app from starting.

Chained off the current single head `45621108b157` (exploration graph).
Siblings may land first -- re-point `down_revision` at the head shown by
`alembic heads` before merge to keep `heads == 1`.

Revision ID: c7f1a2b9d4e6
Revises: 45621108b157
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c7f1a2b9d4e6"
down_revision: str | Sequence[str] | None = "45621108b157"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COLUMNS = (
    ("poe_level", sa.String(length=16),
     sa.Column("poe_level", sa.String(length=16), nullable=False,
               server_default="none")),
    ("verification_status", sa.String(length=16),
     sa.Column("verification_status", sa.String(length=16), nullable=False,
               server_default="unverified")),
    ("verified_at", sa.DateTime(timezone=True),
     sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True)),
)

_INDEX = "ix_vulns_verification_status"


def _vuln_columns() -> set[str]:
    insp = sa.inspect(op.get_bind())
    return {c["name"] for c in insp.get_columns("vulns")}


def _indexes(table: str) -> set[str]:
    insp = sa.inspect(op.get_bind())
    return {i["name"] for i in insp.get_indexes(table)}


def _has_table(name: str) -> bool:
    return name in sa.inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    have = _vuln_columns()
    missing = [col for name, _type, col in _COLUMNS if name not in have]
    if missing:
        with op.batch_alter_table("vulns") as b:
            for col in missing:
                b.add_column(col)

    if ("verification_status" in _vuln_columns()
            and _INDEX not in _indexes("vulns")):
        op.create_index(_INDEX, "vulns", ["verification_status"], unique=False)

    if not _has_table("finding_evidence_quotes"):
        op.create_table(
            "finding_evidence_quotes",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("vuln_id", sa.Integer(), nullable=False),
            sa.Column("quote", sa.Text(), nullable=False),
            sa.Column("present", sa.Boolean(), nullable=True),
            sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["vuln_id"], ["vulns.id"],
                                    ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(op.f("ix_finding_evidence_quotes_vuln_id"),
                        "finding_evidence_quotes", ["vuln_id"], unique=False)


def downgrade() -> None:
    if _has_table("finding_evidence_quotes"):
        op.drop_index(op.f("ix_finding_evidence_quotes_vuln_id"),
                      table_name="finding_evidence_quotes")
        op.drop_table("finding_evidence_quotes")

    if _INDEX in _indexes("vulns"):
        op.drop_index(_INDEX, table_name="vulns")

    have = _vuln_columns()
    present = [name for name, _type, _col in _COLUMNS if name in have]
    if present:
        with op.batch_alter_table("vulns") as b:
            for name in reversed(present):
                b.drop_column(name)
