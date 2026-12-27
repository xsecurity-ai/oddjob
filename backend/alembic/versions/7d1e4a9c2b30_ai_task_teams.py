"""AI tasks as a team: a per-project switch, off.

Revision ID: 7d1e4a9c2b30
Revises: 240c1df85bc0
"""
from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "7d1e4a9c2b30"
down_revision = "240c1df85bc0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("agentic_lead", sa.Boolean(),
                                        nullable=False, server_default="0"))


def downgrade() -> None:
    op.drop_column("projects", "agentic_lead")
