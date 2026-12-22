"""Revoke pre-Argon2 proxy grants without losing traffic attribution."""

from alembic import op

revision = "6c8b851f23a0"
down_revision = "1ca228b5ae31"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        UPDATE proxy_grants
        SET revoked_at = CURRENT_TIMESTAMP
        WHERE revoked_at IS NULL AND password_hash ~ '^[0-9a-f]{64}$'
    """)


def downgrade() -> None:
    # Never reactivate a revoked credential when downgrading.
    pass
