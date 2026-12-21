"""optional operator-reported hands-on minutes on logbook entries

Revision ID: 5e4c7d921a8b
Revises: 9e287ef6fcca
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "5e4c7d921a8b"
down_revision: str | Sequence[str] | None = "9e287ef6fcca"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("target_logbook", sa.Column("hands_on_minutes", sa.Integer(), nullable=True))
    op.create_check_constraint("ck_target_logbook_hands_on_minutes", "target_logbook",
                               "hands_on_minutes >= 0")


def downgrade() -> None:
    op.drop_constraint("ck_target_logbook_hands_on_minutes", "target_logbook", type_="check")
    op.drop_column("target_logbook", "hands_on_minutes")
