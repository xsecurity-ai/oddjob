"""agents: Elastic IPs a terminate or IP cycle could not release

`agents.cloud_eip_leaked` holds the allocation ids (comma-separated) EC2
refused to release after every retry. An allocated Elastic IP is billed
by the hour; recording it means the periodic sweep can retry it and an
operator can see it, instead of it being swallowed.

Nullable, no default: NULL is "nothing leaked", which is what every
existing row means.

Revision ID: b3e8d51f0a27
Revises: e9b4c27a1f63
"""
import sqlalchemy as sa

from alembic import op

revision = "b3e8d51f0a27"
down_revision = "e9b4c27a1f63"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("cloud_eip_leaked", sa.Text(),
                                      nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "cloud_eip_leaked")
