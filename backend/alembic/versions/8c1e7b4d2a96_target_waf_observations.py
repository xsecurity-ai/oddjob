"""dated, endpoint-scoped WAF observations per target

`targets` already carries the operator's CURRENT conclusion about web
application filtering (`observed_waf`, `reachability`, `waf_notes`, added by
`f5cb1a027e64`). Those stay as they are: nothing in this migration writes
them, and nothing added here rolls up into them.

This table records the evidence behind a conclusion instead: one row per
endpoint per act of looking, so "the API is behind Example Edge and the form
POST is refused" is two facts rather than a lossy summary of both.

  * `target_id` — bound to the target's identity, CASCADE with it.
  * `project_id` — the engagement that observed it, explicitly, because a
    target can be shared and one project's conclusion is not the other's.
  * `endpoint` — Text and unbounded. A locator is a path or a URI, and a
    btree entry caps near 2.7 KB, so this is never indexed as text.
  * `web_address_id` — SET NULL and indexed. Evidence can outlive an
    exchange a later prune removes; losing it would throw away the
    conclusion to keep the bookkeeping tidy.
  * `product`, `observed_result`, `source`, `observed_at`, `recorded_by`,
    `note` — all nullable except `source`, and `source` has a server
    default because a NOT NULL column with no DDL default fails against a
    populated table.

Both indexes are named the way the model declares them, so autogenerate
agrees with what this revision created.

Revision ID: 8c1e7b4d2a96
Revises: f5cb1a027e64
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "8c1e7b4d2a96"
down_revision: Union[str, Sequence[str], None] = "f5cb1a027e64"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "target_waf_observations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("endpoint", sa.Text(), nullable=False),
        sa.Column("web_address_id", sa.Integer(),
                  sa.ForeignKey("web_addresses.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("product", sa.String(255), nullable=True),
        sa.Column("observed_result", sa.String(16), nullable=True),
        sa.Column("source", sa.String(16), nullable=False,
                  server_default="observation"),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raised_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("recorded_by", sa.String(128), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_target_waf_observations_target_id",
                    "target_waf_observations", ["target_id"])
    op.create_index("ix_target_waf_observations_project_id",
                    "target_waf_observations", ["project_id"])
    op.create_index("ix_target_waf_observations_web_address_id",
                    "target_waf_observations", ["web_address_id"])
    op.create_index("ix_target_waf_observations_raised_by_id",
                    "target_waf_observations", ["raised_by_id"])
    op.create_index("ix_waf_obs_target_observed", "target_waf_observations",
                    ["target_id", "observed_at", "id"])
    op.create_index("ix_waf_obs_project", "target_waf_observations",
                    ["project_id"])


def downgrade() -> None:
    op.drop_index("ix_waf_obs_project", "target_waf_observations")
    op.drop_index("ix_waf_obs_target_observed", "target_waf_observations")
    op.drop_index("ix_target_waf_observations_raised_by_id",
                  "target_waf_observations")
    op.drop_index("ix_target_waf_observations_web_address_id",
                  "target_waf_observations")
    op.drop_index("ix_target_waf_observations_project_id",
                  "target_waf_observations")
    op.drop_index("ix_target_waf_observations_target_id",
                  "target_waf_observations")
    op.drop_table("target_waf_observations")
