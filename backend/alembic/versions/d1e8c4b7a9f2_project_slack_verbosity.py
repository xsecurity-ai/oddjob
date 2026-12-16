"""project.slack_verbosity — how much an engagement's channel is told

A nullable string beside the other per-project Slack columns: debug |
default | quality, NULL meaning "inherit the site default"
(`slack.verbosity`). Nullable on purpose and with no server_default: NULL
is a real value here (inherit), not a gap to backfill, so every existing
row keeps inheriting and nothing changes behaviour until someone chooses.

Guarded, because production has hand-added columns and this must not fail
if one collides.

Revision ID: d1e8c4b7a9f2
Revises: c3f9a2b5e8d1
Create Date: 2026-12-16 20:40:03.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd1e8c4b7a9f2'
down_revision: Union[str, Sequence[str], None] = 'c3f9a2b5e8d1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(table: str, column: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(c["name"] == column for c in insp.get_columns(table))


def upgrade() -> None:
    """Upgrade schema."""
    if _has_column("projects", "slack_verbosity"):
        return
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("slack_verbosity", sa.String(length=16), nullable=True)
        )


def downgrade() -> None:
    """Downgrade schema."""
    if not _has_column("projects", "slack_verbosity"):
        return
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.drop_column("slack_verbosity")
