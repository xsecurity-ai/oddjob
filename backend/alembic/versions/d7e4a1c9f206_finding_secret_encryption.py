"""finding_secrets: nullable columns for encryption at rest

Three nullable columns on `finding_secrets`, added and nothing else:

  secret_enc   the envelope-encrypted value, when a key was set at write
               time. NULL means the value is in `secret`, in the clear.
  enc_alg      which construction sealed it.
  enc_key_id   a non-secret fingerprint of the key that sealed it.

**Additive only, and deliberately so.** No existing data is read, moved,
re-encrypted or backfilled. Every current row keeps its plaintext `secret`
and gets NULL in all three new columns, which is exactly what a row with no
key configured means and what every read already falls back to. A merge of
this therefore changes no stored byte: encryption at rest is inert until an
operator sets ``ODDJOB_SECRET_ENC_KEY``, and sealing existing rows is a
separate, opt-in script (`scripts/encrypt-finding-secrets.py`), never this
migration and never startup.

The nullability is the point: the columns are NULL-free precisely so no
existing row needs filling. Guarded, so a re-run on a database that already
has them is a no-op rather than an error.

Revision ID: d7e4a1c9f206
Revises: c9f2a1b7e403
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d7e4a1c9f206"
down_revision: str | Sequence[str] | None = "c9f2a1b7e403"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW = ("secret_enc", "enc_alg", "enc_key_id")


def _have() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("finding_secrets")}


def upgrade() -> None:
    have = _have()
    with op.batch_alter_table("finding_secrets") as b:
        if "secret_enc" not in have:
            b.add_column(sa.Column("secret_enc", sa.Text(), nullable=True))
        if "enc_alg" not in have:
            b.add_column(sa.Column("enc_alg", sa.String(64), nullable=True))
        if "enc_key_id" not in have:
            b.add_column(sa.Column("enc_key_id", sa.String(64), nullable=True))


def downgrade() -> None:
    have = _have()
    with op.batch_alter_table("finding_secrets") as b:
        for col in _NEW:
            if col in have:
                b.drop_column(col)
