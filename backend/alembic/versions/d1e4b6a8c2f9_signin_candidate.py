"""Stage a sign-in separately from the account's working flow and session."""
import sqlalchemy as sa
from alembic import op

revision = "d1e4b6a8c2f9"
down_revision = ("c9d2a4e6f8b1", "b2f7a4c91d6e")
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agent_tasks", sa.Column("browser_validation_state", sa.String(24)))
    op.add_column("agent_tasks", sa.Column("browser_visit_path", sa.String(512)))
    op.add_column("test_accounts", sa.Column("candidate_task_id", sa.Integer(),
                  sa.ForeignKey("agent_tasks.id", ondelete="SET NULL")))
    op.create_index("ix_test_accounts_candidate_task_id", "test_accounts", ["candidate_task_id"])
    op.add_column("test_accounts", sa.Column("candidate_sealed", sa.LargeBinary()))
    op.add_column("test_accounts", sa.Column("candidate_nonce", sa.String(64)))
    op.add_column("test_accounts", sa.Column("candidate_key_version", sa.Integer()))


def downgrade() -> None:
    op.drop_index("ix_test_accounts_candidate_task_id", table_name="test_accounts")
    for field in ("candidate_key_version", "candidate_nonce", "candidate_sealed", "candidate_task_id"):
        op.drop_column("test_accounts", field)
    op.drop_column("agent_tasks", "browser_visit_path")
    op.drop_column("agent_tasks", "browser_validation_state")
