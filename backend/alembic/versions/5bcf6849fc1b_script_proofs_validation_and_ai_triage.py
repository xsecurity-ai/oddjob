"""script proofs, validation and ai triage

Revision ID: 5bcf6849fc1b
Revises: b21f21e08e03
Create Date: 2026-12-26 10:22:15.978928

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op


# revision identifiers, used by Alembic.
revision: str = '5bcf6849fc1b'
down_revision: str | Sequence[str] | None = 'b21f21e08e03'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


#: (table, column). Every step is guarded: a half-applied or re-run upgrade
#: must not stop the app from starting.
def _columns():
    false = sa.text("false")
    return [
        ("approvals", sa.Column("poc_id", sa.Integer(), nullable=True)),
        ("import_jobs", sa.Column("origin", sa.String(length=8), nullable=True)),
        ("pocs", sa.Column("held", sa.Boolean(), server_default=false,
                           nullable=False)),
        ("pocs", sa.Column("auto_approved", sa.Boolean(), server_default=false,
                           nullable=False)),
        ("projects", sa.Column("auto_triage", sa.Boolean(),
                               server_default=sa.text("true"), nullable=False)),
        ("vulns", sa.Column("validation_state", sa.String(length=24),
                            nullable=True)),
        ("vulns", sa.Column("validation_reason", sa.Text(), nullable=True)),
        ("vulns", sa.Column("validation_evidence", sa.Text(), nullable=True)),
        ("vulns", sa.Column("validation_queued_at",
                            sa.DateTime(timezone=True), nullable=True)),
        ("vulns", sa.Column("validation_attempts", sa.Integer(),
                            server_default="0", nullable=False)),
        ("vulns", sa.Column("validation_task_id", sa.Integer(), nullable=True)),
        ("vulns", sa.Column("validation_poc_id", sa.Integer(), nullable=True)),
        ("vulns", sa.Column("validation_finished_at",
                            sa.DateTime(timezone=True), nullable=True)),
        ("vulns", sa.Column("ai_triage_queued_at",
                            sa.DateTime(timezone=True), nullable=True)),
        ("vulns", sa.Column("ai_triage_attempts", sa.Integer(),
                            server_default="0", nullable=False)),
    ]


INDEXES = [("ix_vulns_ai_triage_queued_at", "ai_triage_queued_at"),
           ("ix_vulns_validation_state", "validation_state")]


def _has_column(table: str, column: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(c["name"] == column for c in insp.get_columns(table))


def _has_index(name: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(i["name"] == name for i in insp.get_indexes("vulns"))


def upgrade() -> None:
    """Additive only. Existing findings keep validation_state NULL."""
    for table, column in _columns():
        if not _has_column(table, column.name):
            op.add_column(table, column)
    for name, column in INDEXES:
        if not _has_index(name):
            op.create_index(name, "vulns", [column], unique=False)
    insp = sa.inspect(op.get_bind())
    if not any(k["constrained_columns"] == ["poc_id"]
               for k in insp.get_foreign_keys("approvals")):
        op.create_foreign_key("fk_approvals_poc_id_pocs", "approvals", "pocs",
                              ["poc_id"], ["id"], ondelete="CASCADE")
    if not any(i["name"] == "ix_approvals_poc_id"
               for i in insp.get_indexes("approvals")):
        op.create_index("ix_approvals_poc_id", "approvals", ["poc_id"])


def downgrade() -> None:
    """Dropping these publishes every candidate and suppressed finding:
    the columns are what hid them."""
    for name, _column in INDEXES:
        if _has_index(name):
            op.drop_index(name, table_name="vulns")
    for table, column in reversed(_columns()):
        if _has_column(table, column.name):
            op.drop_column(table, column.name)
