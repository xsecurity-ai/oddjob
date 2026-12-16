"""engagement templates and project categories (feat-12 first slice)

Three additive tables, nothing touched on anything that exists:

  * `categories`              -- site-level labels for grouping engagements
  * `project_category_links`  -- many-to-many project <-> category
  * `project_templates`       -- named, reusable presets for new engagements

No existing table is altered and no column is added anywhere, so every
current project is unchanged: a project in no category and created from
no template is exactly what every project is today. Each table is guarded
with `_has_table`, like the siblings on this chain, because the live
database has had objects created by hand and an unguarded `create_table`
over one already present fails the migration and stops the app starting.

Every foreign key is indexed. `project_templates.body` is NOT NULL with a
server default of `{}` -- an empty preset -- so the column needs no
backfill step.

Chained off `c7f1a2b9d4e6` (finding verification), the single head on
main. Re-point this `down_revision` on rebase if a sibling lands first,
to keep `heads == 1`.

Revision ID: b4e1c9a7d350
Revises: c7f1a2b9d4e6
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "b4e1c9a7d350"
down_revision: str | Sequence[str] | None = "c7f1a2b9d4e6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _has_table(name: str) -> bool:
    return name in sa.inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    if not _has_table("categories"):
        op.create_table(
            "categories",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("name", sa.String(length=80), nullable=False),
            sa.Column("slug", sa.String(length=80), nullable=False),
            sa.Column("color", sa.String(length=16), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("name"),
        )
        # slug is `unique=True, index=True` on the model, which is a single
        # UNIQUE index (not a named constraint + a plain index).
        op.create_index(op.f("ix_categories_slug"), "categories", ["slug"],
                        unique=True)

    if not _has_table("project_category_links"):
        op.create_table(
            "project_category_links",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("project_id", sa.Integer(), nullable=False),
            sa.Column("category_id", sa.Integer(), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"],
                                    ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["category_id"], ["categories.id"],
                                    ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("project_id", "category_id",
                                name="uq_project_category"),
        )
        op.create_index(op.f("ix_project_category_links_project_id"),
                        "project_category_links", ["project_id"], unique=False)
        op.create_index(op.f("ix_project_category_links_category_id"),
                        "project_category_links", ["category_id"], unique=False)

    if not _has_table("project_templates"):
        op.create_table(
            "project_templates",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("slug", sa.String(length=120), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("body", sa.Text(), nullable=False,
                      server_default="{}"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("name"),
        )
        op.create_index(op.f("ix_project_templates_slug"), "project_templates",
                        ["slug"], unique=True)


def downgrade() -> None:
    if _has_table("project_templates"):
        op.drop_index(op.f("ix_project_templates_slug"),
                      table_name="project_templates")
        op.drop_table("project_templates")

    if _has_table("project_category_links"):
        op.drop_index(op.f("ix_project_category_links_category_id"),
                      table_name="project_category_links")
        op.drop_index(op.f("ix_project_category_links_project_id"),
                      table_name="project_category_links")
        op.drop_table("project_category_links")

    if _has_table("categories"):
        op.drop_index(op.f("ix_categories_slug"), table_name="categories")
        op.drop_table("categories")
