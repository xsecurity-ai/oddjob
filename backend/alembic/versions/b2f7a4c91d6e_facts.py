"""Engagement fact-graph: working memory (fact/intent/hint) per project

Revision ID: b2f7a4c91d6e
Revises: d1e8c4b7a9f2
Create Date: 2026-12-16
"""
import sqlalchemy as sa

from alembic import op

revision = "b2f7a4c91d6e"
down_revision = "d1e8c4b7a9f2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "facts" in set(sa.inspect(op.get_bind()).get_table_names()):
        return
    op.create_table(
        "facts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("subject", sa.String(200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("source", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    for c in ("project_id", "kind", "subject"):
        op.create_index(f"ix_facts_{c}", "facts", [c])


def downgrade() -> None:
    if "facts" in set(sa.inspect(op.get_bind()).get_table_names()):
        op.drop_table("facts")
