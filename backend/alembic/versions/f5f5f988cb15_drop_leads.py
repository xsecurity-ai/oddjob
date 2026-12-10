"""drop leads: the Leads feature is removed

Drops the `leads` table and `projects.leads_auto_accept`. **The lead
rows are deleted and a downgrade does not bring them back**: the
downgrade recreates the empty table and the column (defaulting to
false), so the previous code starts against it, and nothing more.

Lead re-runs still waiting in the queue are cancelled first. A queued
`gobuster` task carrying `lead_words_only`, or an `amass` task carrying
`brute_only`, asked for "only these few new words". The server no
longer holds such a task back from a Ghost that does not understand
those arguments, and a Ghost built without the lead re-run code ignores
them -- so it would run the task as a FULL sweep or a full passive
enumeration at the client, labelled as the small thing that was asked
for. Cancelled rather than deleted, so the record of what was queued
stays; the downgrade leaves them cancelled.

Revision ID: f5f5f988cb15
Revises: 2d330316ee3b
"""
import sqlalchemy as sa

from alembic import op

revision = "f5f5f988cb15"
down_revision = "2d330316ee3b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A regex on the text rather than a jsonb cast: `args` is free text
    # that has held malformed JSON before, and one bad row would fail
    # the cast and with it the whole migration.
    op.execute(
        "UPDATE agent_tasks SET status = 'cancelled', "
        "error = 'cancelled: the Leads feature was removed' "
        "WHERE status = 'queued' AND ("
        "(kind = 'gobuster' AND args ~ '\"lead_words_only\"\\s*:\\s*true') OR "
        "(kind = 'amass' AND args ~ '\"brute_only\"\\s*:\\s*true'))")
    op.drop_index("ix_leads_status", table_name="leads")
    op.drop_index("ix_leads_target_id", table_name="leads")
    op.drop_index("ix_leads_kind", table_name="leads")
    op.drop_index("ix_leads_project_id", table_name="leads")
    op.drop_table("leads")
    op.drop_column("projects", "leads_auto_accept")


def downgrade() -> None:
    # The schema only. The rows dropped on the way up are gone.
    op.add_column("projects", sa.Column(
        "leads_auto_accept", sa.Boolean(), nullable=False,
        server_default="false"))
    op.create_table(
        "leads",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("value", sa.String(255), nullable=False),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"),
                  nullable=True),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("decided_by_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_leads_project_id", "leads", ["project_id"])
    op.create_index("ix_leads_kind", "leads", ["kind"])
    op.create_index("ix_leads_target_id", "leads", ["target_id"])
    op.create_index("ix_leads_status", "leads", ["status"])
