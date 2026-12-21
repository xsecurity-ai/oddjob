"""Operator colour tags on targets, and a per-project legend

Revision ID: a5134e3eefa5
Revises: 1bcfddde899b
Create Date: 2026-12-08
"""
import sqlalchemy as sa

from alembic import op

revision = "a5134e3eefa5"
down_revision = "1bcfddde899b"
branch_labels = None
depends_on = None


def _cols(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if "color" not in _cols("targets"):
        op.add_column("targets", sa.Column("color", sa.String(16), nullable=True))
        op.create_index("ix_targets_color", "targets", ["color"])
    if "target_color_legend" not in _cols("projects"):
        op.add_column("projects",
                      sa.Column("target_color_legend", sa.Text(), nullable=True))


def downgrade() -> None:
    if "target_color_legend" in _cols("projects"):
        op.drop_column("projects", "target_color_legend")
    if "color" in _cols("targets"):
        op.drop_index("ix_targets_color", table_name="targets")
        op.drop_column("targets", "color")
