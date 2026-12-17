"""Canonical target intel files, immutable revisions and derived mentions.

Revision ID: b688bc306d9e
Revises: c4f954018e23
"""
import sqlalchemy as sa

from alembic import op

revision = "b688bc306d9e"
down_revision = "c4f954018e23"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intel_files",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.Integer(), sa.ForeignKey("targets.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("path", sa.String(512), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.String(255), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("origin_key", sa.String(100), nullable=True),
        sa.Column("origin_hash", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_intel_files_target_id", "intel_files", ["target_id"])
    op.create_index("ix_intel_files_target_origin", "intel_files", ["target_id", "origin_key"])
    live = sa.text("deleted_at IS NULL")
    op.create_index("uq_intel_files_live_path", "intel_files", ["target_id", "path"],
                    unique=True, postgresql_where=live)
    # pg_trgm was installed by e7a3f92c81d4. These indexes are declared in
    # model metadata too, so Alembic can compare them without an exclusion.
    for column in ("body", "path"):
        op.create_index(f"ix_intel_files_live_{column}_trgm", "intel_files", [column],
                        postgresql_using="gin", postgresql_ops={column: "gin_trgm_ops"},
                        postgresql_where=live)
    op.create_table(
        "intel_revisions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("file_id", sa.Integer(), sa.ForeignKey("intel_files.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("path", sa.String(512), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("operation", sa.String(16), nullable=False),
        sa.Column("actor", sa.String(255), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("file_id", "revision"),
    )
    op.create_table(
        "intel_links",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("file_id", sa.Integer(), sa.ForeignKey("intel_files.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("ref_id", sa.Integer(), nullable=False),
        sa.UniqueConstraint("file_id", "kind", "ref_id"),
        sa.CheckConstraint("kind IN ('finding', 'web', 'logbook', 'poc', 'intel-file')",
                           name="ck_intel_links_kind"),
    )
    op.create_index("ix_intel_links_reference", "intel_links", ["kind", "ref_id"])


def downgrade() -> None:
    op.drop_table("intel_links")
    op.drop_table("intel_revisions")
    op.drop_table("intel_files")
