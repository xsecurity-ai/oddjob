"""rules of engagement: may a found secret be checked with its issuer

`projects.validate_secrets`. A katana crawl can be asked to confirm a
secret it found is live by sending it to the service that issued it.
That is a request to a third party, logged against the credential's
owner, and no technique ceiling about the client's systems covers it,
so it is a per-engagement authorisation of its own. See `app/roe.py`.

NOT NULL with server_default true: the operator's chosen default,
and existing projects get it too. Nothing is validated unless a task
also asks, which is off by default.

Revision ID: d3a8e5f17c42
Revises: c3e8a1f5d27b
"""
import sqlalchemy as sa

from alembic import op

revision = "d3a8e5f17c42"
down_revision = "c3e8a1f5d27b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # server_default, because the table has rows. See c7f23a19d4e6.
    op.add_column("projects", sa.Column(
        "validate_secrets", sa.Boolean(), nullable=False,
        server_default="true"))


def downgrade() -> None:
    op.drop_column("projects", "validate_secrets")
