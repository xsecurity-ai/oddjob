"""ghost decoy welcome page and the IP hold that preserves takeover evidence

`agents` gains four columns:

  * `welcome_enabled` / `welcome_port` — the static "Welcome to Oddjob" page a
    Ghost serves (default on, default 9443) so a dangling client DNS record
    that now resolves to the Ghost's address can be proved: the page is one
    only our Ghost answers with. Both non-null with server defaults, so
    existing rows adopt "on, 9443" with no backfill.
  * `ip_hold_at` / `ip_hold_reason` — the hold that forbids the Ghost's egress
    IP from rotating while set, so the evidence of a confirmed takeover is not
    moved out from under the finding on the next scheduled cycle. Nullable;
    NULL means not held.

Revision ID: b3d8f1a09c57
Revises: a1f7c3e9b204
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'b3d8f1a09c57'
down_revision: Union[str, Sequence[str], None] = "a1f7c3e9b204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "agents",
        sa.Column("welcome_enabled", sa.Boolean(), nullable=False,
                  server_default="true"))
    op.add_column(
        "agents",
        sa.Column("welcome_port", sa.Integer(), nullable=False,
                  server_default="9443"))
    op.add_column(
        "agents",
        sa.Column("ip_hold_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "agents",
        sa.Column("ip_hold_reason", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "ip_hold_reason")
    op.drop_column("agents", "ip_hold_at")
    op.drop_column("agents", "welcome_port")
    op.drop_column("agents", "welcome_enabled")
