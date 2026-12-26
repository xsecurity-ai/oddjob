"""Cloud accounts for DigitalOcean, Google Cloud and Azure.

One account per provider per project (was one per project), somewhere to keep
a provider's identifiers, and room for ids longer than EC2's.

Revision ID: c1d0f5a7e2b9
Revises: 8d5e8468c654
"""
import sqlalchemy as sa

from alembic import op

revision = "c1d0f5a7e2b9"
down_revision = "8d5e8468c654"
branch_labels = None
depends_on = None

_WIDER = (
    ("agents", "cloud_instance_id", 32, 128, True),
    ("agents", "cloud_eip_alloc_id", 32, 128, True),
    ("cloud_accounts", "instance_type", 32, 64, False),
    ("cloud_accounts", "ami_id", 32, 255, True),
    ("cloud_accounts", "subnet_id", 32, 255, True),
    ("cloud_accounts", "security_group_id", 32, 255, True),
)


def upgrade() -> None:
    op.add_column("cloud_accounts", sa.Column("provider_config", sa.Text()))
    op.add_column("agents", sa.Column("cloud_provider", sa.String(16)))
    op.drop_constraint("uq_cloud_account_project", "cloud_accounts", type_="unique")
    op.create_unique_constraint("uq_cloud_account_project_provider",
                                "cloud_accounts", ["project_id", "provider"])
    for table, column, old, new, nullable in _WIDER:
        op.alter_column(table, column, existing_type=sa.String(old),
                        type_=sa.String(new), existing_nullable=nullable)


def downgrade() -> None:
    op.execute("DELETE FROM cloud_accounts WHERE provider <> 'aws'")
    # Their rows stay (ON DELETE SET NULL); their ids do not fit VARCHAR(32).
    op.execute("UPDATE agents SET cloud_instance_id = NULL, cloud_eip_alloc_id = NULL "
               "WHERE cloud_provider <> 'aws'")
    for table, column, old, new, nullable in _WIDER:
        op.alter_column(table, column, existing_type=sa.String(new),
                        type_=sa.String(old), existing_nullable=nullable)
    op.drop_constraint("uq_cloud_account_project_provider", "cloud_accounts",
                       type_="unique")
    op.create_unique_constraint("uq_cloud_account_project", "cloud_accounts",
                                ["project_id"])
    op.drop_column("cloud_accounts", "provider_config")
    op.drop_column("agents", "cloud_provider")
