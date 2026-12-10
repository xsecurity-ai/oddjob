"""host shells: ghost kind on sessions, capability on agents

Two columns for the interactive terminal to a Ghost's own box.

`shell_sessions.kind` separates a shell the Ghost CAUGHT (`reverse`, the
original and only meaning until now) from one the operator OPENED to the
Ghost's own login shell (`host`). NOT NULL with a server default of
`reverse`, so every existing row is correctly a caught shell with no
backfill -- the distinction decides whether a session flips a target's
pwned flag, and defaulting the other way would mislabel history.

`agents.host_shell` is the Ghost's own report of whether it will open one
(`GHOST_HOST_SHELL`). Nullable: NULL is "a build too old to say", which the
UI reads as unknown rather than as no, so the terminal is not offered on a
Ghost that cannot serve it.

Revision ID: e1f2a3b4c5d6
Revises: b3e7c91d4f20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'e1f2a3b4c5d6'
down_revision: Union[str, Sequence[str], None] = "c5a8e2f17b93"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "shell_sessions",
        sa.Column("kind", sa.String(16), nullable=False,
                  server_default="reverse"))
    op.add_column(
        "agents",
        sa.Column("host_shell", sa.Boolean(), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "host_shell")
    op.drop_column("shell_sessions", "kind")
