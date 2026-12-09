"""projects: standing-order nmap of a new host is aggressive (-sV -O -A)

`projects.nmap_aggressive` decides whether the TCP scans `auto_nmap`
queues ask the ghost for OS detection, traceroute and the default
script category on top of the version scan. On by default -- the
operator asked for `-sV -O -A` as the standing order -- and a per-project
opt-out for an estate where OS fingerprinting is unwelcome.

server_default, because the table has rows and the column is NOT NULL.

Revision ID: c4f9a2d7e1b6
Revises: b3e8d51f0a27
"""
import sqlalchemy as sa

from alembic import op

revision = "c4f9a2d7e1b6"
down_revision = "b3e8d51f0a27"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("projects", sa.Column(
        "nmap_aggressive", sa.Boolean(), nullable=False,
        server_default="true"))


def downgrade() -> None:
    op.drop_column("projects", "nmap_aggressive")
