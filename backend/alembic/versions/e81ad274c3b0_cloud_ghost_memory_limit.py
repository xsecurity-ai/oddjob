"""Add an optional memory limit for AWS Ghosts."""

import sqlalchemy as sa
from alembic import op


revision = "e81ad274c3b0"
down_revision = "c3d8f1a65b92"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cloud_accounts", sa.Column("ghost_memory_limit_mib", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("cloud_accounts", "ghost_memory_limit_mib")
