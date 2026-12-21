"""Project-owned software research dossiers.

Revision ID: c8d91b7e4a02
Revises: d3a8e5f17c42
"""
from alembic import op
import sqlalchemy as sa

revision = "c8d91b7e4a02"
down_revision = "d3a8e5f17c42"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "known_software",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("name_key", sa.String(64), nullable=False),
        sa.Column("document", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "name_key", name="uq_software_project_name"),
    )
    op.create_index("ix_known_software_project_id", "known_software", ["project_id"])


def downgrade() -> None:
    op.drop_table("known_software")
