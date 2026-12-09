"""proxy_connections: how long, how much, and which TLS name

A `ProxyConnection` row said a connection was allowed or refused and
where to, and nothing after that. An allowed row that carried four
bytes and one that carried four hundred megabytes looked the same, and
an HTTPS connection -- whose contents are ciphertext and are not
captured -- left no trace of which virtual host was actually asked for.

  closed_at   when the relay ended. NULL on a refusal (there was no
              relay) and on a connection still open.
  bytes_up    client -> target, as relayed.
  bytes_down  target -> client, as relayed.
  tls_sni     the server_name from the client's TLS ClientHello, which
              crosses the relay in the clear. It can differ from the
              host the CONNECT named, and the scope gate ruled on the
              latter; recording the former is what makes the
              difference visible.

All nullable and none backfilled: a row written before this has no
answer to any of them, and a zero would claim one.

Revision ID: e7b3c1d94a56
Revises: c8d91b7e4a02
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e7b3c1d94a56"
down_revision: str | Sequence[str] | None = "c8d91b7e4a02"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("proxy_connections") as b:
        b.add_column(sa.Column("closed_at", sa.DateTime(timezone=True),
                               nullable=True))
        b.add_column(sa.Column("bytes_up", sa.BigInteger(), nullable=True))
        b.add_column(sa.Column("bytes_down", sa.BigInteger(), nullable=True))
        b.add_column(sa.Column("tls_sni", sa.String(253), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("proxy_connections") as b:
        b.drop_column("tls_sni")
        b.drop_column("bytes_down")
        b.drop_column("bytes_up")
        b.drop_column("closed_at")
