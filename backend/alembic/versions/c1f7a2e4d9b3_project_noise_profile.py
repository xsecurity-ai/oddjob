"""per-project noise governor profile

`projects.noise_profile`, one of `quiet | balanced | aggressive`. The
rules-of-engagement dial for how hard Oddjob's own fetchers may lean on
a target host -- per-host rate, burst, in-flight cap, jitter and
429/503 back-off. See `app/noise.py`.

NOT NULL with server_default 'balanced': a Python-side default would
emit ADD COLUMN NOT NULL with no DDL default, which Postgres refuses
against a populated table. 'balanced' is close to the pace the fetchers
used before this column existed, so existing projects are unchanged by
getting it.

Revision ID: c1f7a2e4d9b3
Revises: 45621108b157
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c1f7a2e4d9b3"
down_revision: str | None = "45621108b157"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("projects") as b:
        b.add_column(sa.Column(
            "noise_profile", sa.String(length=16), nullable=False,
            server_default="balanced"))


def downgrade() -> None:
    with op.batch_alter_table("projects") as b:
        b.drop_column("noise_profile")
