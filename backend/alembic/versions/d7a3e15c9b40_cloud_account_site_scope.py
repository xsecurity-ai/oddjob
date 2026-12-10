"""cloud_accounts: a site-wide account beside the per-project ones

`cloud_accounts.project_id` becomes nullable. A row with a project is
that project's own account (an override); the one row with NO project is
the site's account, used by every project that has none of its own.

Existing rows all have a project, so they stay exactly what they were --
project accounts -- and no data moves. `uq_cloud_account_project` still
keeps one account per project (Postgres treats NULLs as distinct, so it
says nothing about site rows); the partial unique index
`uq_cloud_account_site` is what keeps the site to one account per
provider.

Downgrade deletes the site row before restoring NOT NULL: it has no
project to belong to. Ghosts launched on it keep running and lose their
`cloud_account_id` (ON DELETE SET NULL), exactly as deleting the account
in the UI would leave them.

Revision ID: d7a3e15c9b40
Revises: c4e7a92d1b58
"""
import sqlalchemy as sa

from alembic import op

revision = "d7a3e15c9b40"
down_revision = "c4e7a92d1b58"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("cloud_accounts", "project_id",
                    existing_type=sa.Integer(), nullable=True)
    op.create_index("uq_cloud_account_site", "cloud_accounts", ["provider"],
                    unique=True,
                    postgresql_where=sa.text("project_id IS NULL"))


def downgrade() -> None:
    op.drop_index("uq_cloud_account_site", table_name="cloud_accounts")
    op.execute("DELETE FROM cloud_accounts WHERE project_id IS NULL")
    op.alter_column("cloud_accounts", "project_id",
                    existing_type=sa.Integer(), nullable=False)
