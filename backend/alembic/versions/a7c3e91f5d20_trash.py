"""trash for deleted targets, findings and reports

Two new tables, one nullable column and two partial indexes. Nothing existing
is rewritten; the indexes are built CONCURRENTLY.

Revision ID: a7c3e91f5d20
Revises: b21f21e08e03
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a7c3e91f5d20"
down_revision: str | Sequence[str] | None = "b21f21e08e03"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NODE_INDEXES = (("ix_expl_nodes_vuln", "vuln_id"),
                 ("ix_expl_nodes_logbook", "logbook_id"))


def upgrade() -> None:
    op.add_column("projects", sa.Column("trash_retention_days", sa.Integer(), nullable=True))
    op.create_table(
        "trash_items",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("root_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=True),
        sa.Column("parent_name", sa.Text(), nullable=True),
        sa.Column("state", sa.String(12), server_default="trashed", nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("deleted_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("deleted_by", sa.String(128), nullable=True),
        sa.Column("via", sa.String(16), nullable=False),
        sa.Column("via_detail", sa.String(200), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("closed_out", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("note", sa.String(300), nullable=True),
        sa.Column("counts", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("lost", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.UniqueConstraint("kind", "root_id", name="uq_trash_items_kind_root"),
    )
    op.create_index("ix_trash_items_project_deleted", "trash_items",
                    ["project_id", "deleted_at"])
    op.create_index("ix_trash_items_state_deleted", "trash_items", ["state", "deleted_at"])
    op.create_index("ix_trash_items_parent", "trash_items", ["parent_id"])
    op.create_index("ix_trash_items_deleted_by_id", "trash_items", ["deleted_by_id"])
    op.create_table(
        "trash_rows",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("item_id", sa.Integer(),
                  sa.ForeignKey("trash_items.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tbl", sa.String(80), nullable=False),
        sa.Column("pk", sa.BigInteger(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.create_index("ix_trash_rows_item", "trash_rows", ["item_id", "tbl", "pk"])
    with op.get_context().autocommit_block():
        for name, column in _NODE_INDEXES:
            op.create_index(name, "exploration_nodes", [column],
                            postgresql_where=sa.text(f"{column} IS NOT NULL"),
                            postgresql_concurrently=True, if_not_exists=True)


def downgrade() -> None:
    """What is in the trash is lost."""
    with op.get_context().autocommit_block():
        for name, _ in _NODE_INDEXES:
            op.drop_index(name, table_name="exploration_nodes",
                          postgresql_concurrently=True, if_exists=True)
    op.drop_table("trash_rows")
    op.drop_table("trash_items")
    op.drop_column("projects", "trash_retention_days")
