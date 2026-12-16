"""web_addresses: nullable columns for body encryption at rest

Four nullable columns on `web_addresses`, added and nothing else:

  request_enc    the envelope-encrypted request body, when a key was set at
                 write time. NULL means the body is in `request`, in the clear.
  response_enc   likewise for the response body.
  enc_alg        which construction sealed them.
  enc_key_id     a non-secret fingerprint of the key that sealed them.

**Additive only, and deliberately so.** No existing data is read, moved,
re-encrypted or backfilled. Every current row keeps its plaintext
`request`/`response` and gets NULL in all four new columns, which is exactly
what a row with no key configured means and what every read already falls back
to. A merge of this therefore changes no stored byte: encryption at rest is
inert until an operator sets ``ODDJOB_SECRET_ENC_KEY`` (the SAME key feat-13
uses -- see `app/trafficcrypto.py`), and sealing existing bodies is a separate,
opt-in script (`scripts/encrypt-web-bodies.py`), never this migration and
never startup.

These columns are deliberately NOT indexed: they hold long bodies, Postgres
btree entries cap near 2.7 KB, and nothing looks a body up by its content --
the same reason the plaintext `request`/`response` columns beside them are
unindexed.

The nullability is the point: the columns are NULL-free precisely so no
existing row needs filling. Guarded, so a re-run on a database that already
has them is a no-op rather than an error.

Revision ID: e1b3c7d2f498
Revises: 50934cf60ded
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e1b3c7d2f498"
down_revision: str | Sequence[str] | None = "50934cf60ded"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW = ("request_enc", "response_enc", "enc_alg", "enc_key_id")


def _have() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("web_addresses")}


def upgrade() -> None:
    have = _have()
    with op.batch_alter_table("web_addresses") as b:
        if "request_enc" not in have:
            b.add_column(sa.Column("request_enc", sa.Text(), nullable=True))
        if "response_enc" not in have:
            b.add_column(sa.Column("response_enc", sa.Text(), nullable=True))
        if "enc_alg" not in have:
            b.add_column(sa.Column("enc_alg", sa.String(64), nullable=True))
        if "enc_key_id" not in have:
            b.add_column(sa.Column("enc_key_id", sa.String(64), nullable=True))


def downgrade() -> None:
    have = _have()
    with op.batch_alter_table("web_addresses") as b:
        for col in _NEW:
            if col in have:
                b.drop_column(col)
