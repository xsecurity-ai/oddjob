"""join tool crud and session service scope

Revision ID: 0c66d6e78b2c
Revises: 2b3c28cd628f, c7a41e52d9b0
"""
from collections.abc import Sequence

revision: str = "0c66d6e78b2c"
down_revision: str | Sequence[str] | None = ("2b3c28cd628f", "c7a41e52d9b0")
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
