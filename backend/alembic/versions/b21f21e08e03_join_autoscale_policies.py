"""join autoscale policies

Revision ID: b21f21e08e03
Revises: 0c66d6e78b2c, a4d81c6e0b35
"""
from collections.abc import Sequence

revision: str = "b21f21e08e03"
down_revision: str | Sequence[str] | None = ("0c66d6e78b2c", "a4d81c6e0b35")
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
