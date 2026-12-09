"""cloud-provisioned ghosts, blocks and ip cycling

Three things an engagement needs when a target starts blocking a Ghost's
address. `cloud_accounts` holds the credentials and launch defaults Oddjob
provisions EC2 Ghosts from. The `agents` cloud columns link a Ghost to the
instance it runs on, so Oddjob can cycle its public IP or terminate it.
`ghost_blocks` records that a Ghost — from its own baseline — is being
refused by a host, which both excludes it from being handed that work again
and is the signal to cycle an address.

Revision ID: a9f31c7e52b8
Revises: d3a8e5f17c42
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'a9f31c7e52b8'
down_revision: Union[str, Sequence[str], None] = 'd3a8e5f17c42'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "cloud_accounts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("provider", sa.String(16), server_default="aws",
                  nullable=False),
        sa.Column("access_key_id", sa.String(128)),
        sa.Column("secret_key_sealed", sa.Text()),
        sa.Column("region", sa.String(32), server_default="us-east-1",
                  nullable=False),
        sa.Column("instance_type", sa.String(32), server_default="t3.small",
                  nullable=False),
        sa.Column("ami_id", sa.String(32)),
        sa.Column("subnet_id", sa.String(32)),
        sa.Column("security_group_id", sa.String(32)),
        sa.Column("key_name", sa.String(128)),
        sa.Column("ghost_image", sa.String(255),
                  server_default="cr0n1cx/ghost:develop", nullable=False),
        sa.Column("server_url", sa.String(300)),
        sa.Column("max_instances", sa.Integer(), server_default="10",
                  nullable=False),
        sa.Column("rotate_minutes", sa.Integer(), server_default="10",
                  nullable=False),
        sa.UniqueConstraint("project_id", name="uq_cloud_account_project"),
    )
    op.create_index("ix_cloud_accounts_project_id", "cloud_accounts",
                    ["project_id"])

    op.create_table(
        "ghost_blocks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("agent_id", sa.Integer(),
                  sa.ForeignKey("agents.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("waf", sa.String(64)),
        sa.Column("status", sa.Integer()),
        sa.Column("evidence", sa.String(500)),
        sa.Column("hits", sa.Integer(), server_default="1", nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cleared_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("agent_id", "host",
                            name="uq_ghost_block_agent_host"),
    )
    op.create_index("ix_ghost_blocks_agent_id", "ghost_blocks", ["agent_id"])
    op.create_index("ix_ghost_blocks_project_id", "ghost_blocks",
                    ["project_id"])
    op.create_index("ix_ghost_blocks_project_host", "ghost_blocks",
                    ["project_id", "host"])

    with op.batch_alter_table("agents") as b:
        b.add_column(sa.Column("cloud_account_id", sa.Integer(),
                               sa.ForeignKey("cloud_accounts.id",
                                             ondelete="SET NULL")))
        b.add_column(sa.Column("cloud_instance_id", sa.String(32)))
        b.add_column(sa.Column("cloud_region", sa.String(32)))
        b.add_column(sa.Column("cloud_eip_alloc_id", sa.String(32)))
        b.add_column(sa.Column("cloud_state", sa.String(16)))
        b.add_column(sa.Column("cloud_note", sa.String(500)))
        b.add_column(sa.Column("cloud_ip_cycled_at",
                               sa.DateTime(timezone=True)))
        b.add_column(sa.Column("cloud_ip_cycles", sa.Integer(),
                               server_default="0", nullable=False))
    op.create_index("ix_agents_cloud_account_id", "agents",
                    ["cloud_account_id"])


def downgrade() -> None:
    op.drop_index("ix_agents_cloud_account_id", table_name="agents")
    with op.batch_alter_table("agents") as b:
        b.drop_column("cloud_ip_cycles")
        b.drop_column("cloud_ip_cycled_at")
        b.drop_column("cloud_note")
        b.drop_column("cloud_state")
        b.drop_column("cloud_eip_alloc_id")
        b.drop_column("cloud_region")
        b.drop_column("cloud_instance_id")
        b.drop_column("cloud_account_id")
    op.drop_index("ix_ghost_blocks_project_host", table_name="ghost_blocks")
    op.drop_index("ix_ghost_blocks_project_id", table_name="ghost_blocks")
    op.drop_index("ix_ghost_blocks_agent_id", table_name="ghost_blocks")
    op.drop_table("ghost_blocks")
    op.drop_index("ix_cloud_accounts_project_id", table_name="cloud_accounts")
    op.drop_table("cloud_accounts")
