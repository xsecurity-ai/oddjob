"""Autoscaling across every cloud a project can use.

Four new tables and no data: a project without a policy is still sized from
its accounts' own autoscale settings, so the upgrade changes no fleet. Those
columns are left as they are, which also makes the downgrade a return to them.

Revision ID: a4d81c6e0b35
Revises: 43e99600bb1a
"""
import sqlalchemy as sa

from alembic import op

revision = "a4d81c6e0b35"
down_revision = "43e99600bb1a"
branch_labels = None
depends_on = None


def upgrade() -> None:
    ts = sa.DateTime(timezone=True)
    op.create_table(
        "autoscale_policies",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE")),
        sa.Column("inherit", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("mode", sa.String(8), server_default="auto", nullable=False),
        sa.Column("min_ghosts", sa.Integer(), server_default="1", nullable=False),
        sa.Column("max_ghosts", sa.Integer()),
        sa.Column("hours", sa.Float(), server_default="0.25", nullable=False),
        sa.Column("recycle_stale", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("server_url", sa.String(300)),
        sa.Column("created_at", ts, nullable=False),
        sa.Column("updated_at", ts, nullable=False))
    op.create_index("uq_autoscale_policy_project", "autoscale_policies",
                    ["project_id"], unique=True)
    op.create_index("uq_autoscale_policy_site", "autoscale_policies",
                    [sa.text("(project_id IS NULL)")], unique=True,
                    postgresql_where=sa.text("project_id IS NULL"))
    op.create_table(
        "autoscale_clouds",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("policy_id", sa.Integer(),
                  sa.ForeignKey("autoscale_policies.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("account_id", sa.Integer(),
                  sa.ForeignKey("cloud_accounts.id", ondelete="SET NULL")),
        sa.Column("share", sa.Integer(), server_default="0", nullable=False),
        sa.Column("cap", sa.Integer()),
        sa.Column("regions", sa.String(600)),
        sa.Column("instance_type", sa.String(64)),
        sa.UniqueConstraint("policy_id", "provider",
                            name="uq_autoscale_cloud_policy_provider"))
    op.create_index("ix_autoscale_clouds_account_id", "autoscale_clouds",
                    ["account_id"])
    op.create_table(
        "autoscale_states",
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("clouds", sa.Text()),
        sa.Column("decisions", sa.Text()))
    op.create_table(
        "autoscale_leases",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("token", sa.String(32), nullable=False),
        sa.Column("taken_at", ts, nullable=False),
        sa.Column("expires_at", ts, nullable=False))


def downgrade() -> None:
    for table in ("autoscale_leases", "autoscale_states", "autoscale_clouds",
                  "autoscale_policies"):
        op.drop_table(table)
