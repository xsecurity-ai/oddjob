"""target log book: what was tried against a target, and how it went

One new table, `target_logbook`. Each row is an attempt -- manual, by the
in-product assistant, over MCP, or written automatically when a PoC run
or a replay reports back -- with an outcome (success, failure, partial,
inconclusive, info). See `app/logbook.py` and `LogbookEntry`.

Purely additive: nothing existing is read or rewritten, so the upgrade
is safe on a populated database and the downgrade drops only the table.
Guarded on the table already existing, as the other create_table
migrations are, because production has had hand-made schema before.

Revision ID: 9eb84518483f
Revises: 2d330316ee3b
"""
import sqlalchemy as sa

from alembic import op

revision = "9eb84518483f"
down_revision = "2d330316ee3b"
branch_labels = None
depends_on = None

_T = "target_logbook"


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def upgrade() -> None:
    if _T in _tables():
        return
    op.create_table(
        _T,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("author_user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("source", sa.String(16), nullable=False,
                  server_default="manual"),
        sa.Column("actor", sa.String(128), nullable=True),
        sa.Column("action", sa.String(200), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("technique", sa.String(64), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("web_id", sa.Integer(), nullable=True),
        sa.Column("task_id", sa.Integer(), nullable=True),
        sa.Column("vuln_id", sa.Integer(), nullable=True),
        sa.Column("poc_id", sa.Integer(), nullable=True),
        sa.Column("tags", sa.Text(), nullable=True),
        sa.Column("auto_key", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("auto_key"),
    )
    for col in ("target_id", "project_id", "author_user_id", "outcome",
                "technique"):
        op.create_index(f"ix_{_T}_{col}", _T, [col])
    op.create_index("ix_target_logbook_target_created", _T,
                    ["target_id", "created_at"])


def downgrade() -> None:
    if _T in _tables():
        op.drop_table(_T)
