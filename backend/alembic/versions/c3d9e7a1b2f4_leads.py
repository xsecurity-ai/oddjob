"""Leads: what later stages learned that earlier ones can use

Revision ID: c3d9e7a1b2f4
Revises: a5134e3eefa5
Create Date: 2026-12-09
"""
import sqlalchemy as sa

from alembic import op

revision = "c3d9e7a1b2f4"
down_revision = "a5134e3eefa5"
branch_labels = None
depends_on = None


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _cols(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if "leads_auto_accept" not in _cols("projects"):
        op.add_column("projects", sa.Column(
            "leads_auto_accept", sa.Boolean(), nullable=False,
            server_default="false"))
    if "leads" not in _tables():
        op.create_table(
            "leads",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("value", sa.String(255), nullable=False),
            sa.Column("target_id", sa.Integer(),
                      sa.ForeignKey("targets.id", ondelete="CASCADE"),
                      nullable=True),
            sa.Column("source", sa.String(16), nullable=False),
            sa.Column("note", sa.Text(), nullable=True),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("created_by_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL"),
                      nullable=True),
            sa.Column("decided_by_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL"),
                      nullable=True),
            sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_leads_project_id", "leads", ["project_id"])
        op.create_index("ix_leads_kind", "leads", ["kind"])
        op.create_index("ix_leads_target_id", "leads", ["target_id"])
        op.create_index("ix_leads_status", "leads", ["status"])


def downgrade() -> None:
    if "leads" in _tables():
        op.drop_table("leads")
    if "leads_auto_accept" in _cols("projects"):
        op.drop_column("projects", "leads_auto_accept")
