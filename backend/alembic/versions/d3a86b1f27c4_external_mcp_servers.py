"""external mcp servers

Revision ID: d3a86b1f27c4
Revises: c47d0e91a5b8
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "d3a86b1f27c4"
down_revision: str | Sequence[str] | None = "c47d0e91a5b8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _when(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "mcp_servers",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("slug", sa.String(20), nullable=False, unique=True),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("url", sa.String(500), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("agents", sa.JSON(), nullable=False),
        sa.Column("header", sa.String(64), nullable=False),
        sa.Column("secret", sa.Text(), nullable=False),
        sa.Column("secret_enc", sa.Text()),
        sa.Column("enc_alg", sa.String(64)),
        sa.Column("enc_key_id", sa.String(64)),
        sa.Column("tools", sa.JSON()),
        _when("tools_at"), _when("last_ok_at"), _when("last_error_at"),
        sa.Column("last_error", sa.String(500)),
        sa.Column("latency_ms", sa.Integer()),
        sa.Column("created_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        _when("created_at", False), _when("updated_at", False))
    op.create_index("ix_mcp_servers_created_by_id", "mcp_servers", ["created_by_id"])
    op.create_table(
        "project_mcp_servers",
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("server_id", sa.Integer(),
                  sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("allowed_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        _when("allowed_at", False))
    op.create_index("ix_project_mcp_servers_server_id", "project_mcp_servers", ["server_id"])
    op.create_index("ix_project_mcp_servers_allowed_by_id", "project_mcp_servers",
                    ["allowed_by_id"])


def downgrade() -> None:
    op.drop_table("project_mcp_servers")
    op.drop_table("mcp_servers")
