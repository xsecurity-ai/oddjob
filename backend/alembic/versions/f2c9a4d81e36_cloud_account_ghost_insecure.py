"""cloud_accounts: ghost_insecure

`cloud_accounts.ghost_insecure` makes the Ghosts an account provisions
skip TLS verification of the server -- the only way one can reach an
Oddjob on a self-signed certificate. NOT NULL with a server default of
false, so every existing account keeps verifying.

Revision ID: f2c9a4d81e36
Revises: b3e8d51f0a27
"""
import sqlalchemy as sa

from alembic import op

revision = "f2c9a4d81e36"
down_revision = "b3e8d51f0a27"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cloud_accounts", sa.Column(
        "ghost_insecure", sa.Boolean(), nullable=False,
        server_default="false"))


def downgrade() -> None:
    op.drop_column("cloud_accounts", "ghost_insecure")
