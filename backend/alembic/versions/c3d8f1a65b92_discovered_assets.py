"""discovered_assets: collateral-damage sightings (out-of-scope fqdn/ip/cloud)

A reverse lookup names hosts the scope list bars, a forward lookup returns
addresses outside it, a JS bundle names a vendor's bucket — each was
refused and dropped, its reason reaching one API response and nowhere a
second operator could read it. This table is the record of the refusal:
the asset, where it was seen (a DNS task's output, or a page asset at a
byte offset), and whether scope named it explicitly (`barred`) or merely
did not admit it. The "Collateral Damage" view reads it.

`value` is unbounded Text with `value_hash` (sha256) carrying the
uniqueness and the index, the WebAddress.url/url_hash shape, because an ARN
or a long bucket name exceeds a btree entry. `barred` is NOT NULL with a
server default so there is no backfill.

Revision ID: c3d8f1a65b92
Revises: a1c7e2f49b83
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = 'c3d8f1a65b92'
down_revision: str | Sequence[str] | None = "a1c7e2f49b83"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "discovered_assets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("value_hash", sa.String(length=64), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=True),
        sa.Column("source", sa.String(length=24), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("barred", sa.Boolean(), nullable=False,
                  server_default="false"),
        sa.Column("seen_near", sa.Text(), nullable=True),
        sa.Column("task_id", sa.Integer(),
                  sa.ForeignKey("agent_tasks.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("web_assets.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("file_id", sa.Integer(),
                  sa.ForeignKey("web_asset_files.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("asset_url", sa.Text(), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("page_url", sa.Text(), nullable=True),
        sa.Column("match_offset", sa.Integer(), nullable=True),
        sa.Column("match_text", sa.String(length=200), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("times_seen", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "kind", "value_hash",
                            name="uq_discovered_asset"),
    )
    op.create_index("ix_discovered_assets_project_id", "discovered_assets",
                    ["project_id"])
    op.create_index("ix_discovered_assets_value_hash", "discovered_assets",
                    ["value_hash"])
    op.create_index("ix_discovered_assets_task_id", "discovered_assets",
                    ["task_id"])
    op.create_index("ix_discovered_assets_asset_id", "discovered_assets",
                    ["asset_id"])
    op.create_index("ix_discovered_assets_file_id", "discovered_assets",
                    ["file_id"])
    op.create_index("ix_discasset_project_kind", "discovered_assets",
                    ["project_id", "kind"])


def downgrade() -> None:
    op.drop_index("ix_discasset_project_kind", table_name="discovered_assets")
    op.drop_index("ix_discovered_assets_file_id", table_name="discovered_assets")
    op.drop_index("ix_discovered_assets_asset_id", table_name="discovered_assets")
    op.drop_index("ix_discovered_assets_task_id", table_name="discovered_assets")
    op.drop_index("ix_discovered_assets_value_hash",
                  table_name="discovered_assets")
    op.drop_index("ix_discovered_assets_project_id",
                  table_name="discovered_assets")
    op.drop_table("discovered_assets")
