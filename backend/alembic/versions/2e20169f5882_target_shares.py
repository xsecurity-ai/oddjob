"""targets can be shared between engagements

`target_shares` makes a target a member of a further project. The
target row is NOT copied: services, findings and web data hang off it
and are therefore the same in every project it belongs to. See
app/targetshare.py.

Both foreign keys are indexed -- each cascades, and the membership
predicate reads by project on every target query.

Revision ID: 2e20169f5882
Revises: d2d5677d01f9
Create Date: 2026-12-08
"""
import sqlalchemy as sa

from alembic import op

revision = "2e20169f5882"
down_revision = "d2d5677d01f9"
branch_labels = None
depends_on = None


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def upgrade() -> None:
    if "target_shares" in _tables():
        return
    op.create_table(
        "target_shares",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("shared_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("target_id", "project_id",
                            name="uq_target_share_target_project"),
    )
    op.create_index("ix_target_shares_target_id", "target_shares",
                    ["target_id"])
    op.create_index("ix_target_shares_project_id", "target_shares",
                    ["project_id"])


def downgrade() -> None:
    if "target_shares" in _tables():
        op.drop_index("ix_target_shares_project_id",
                      table_name="target_shares")
        op.drop_index("ix_target_shares_target_id",
                      table_name="target_shares")
        op.drop_table("target_shares")
