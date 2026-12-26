"""scrub released credentials from stored chat threads

`agent_turns.content` kept the raw result of `get_finding_secret`, and prose
or later calls could quote it. The values stay on their findings; only the
copies in the transcripts are replaced.

Revision ID: 43e99600bb1a
Revises: fcc741792a76
"""
from alembic import op

from app.agent.historyscrub import scrub_stored

revision = "43e99600bb1a"
down_revision = "fcc741792a76"
branch_labels = None
depends_on = None


def upgrade() -> None:
    scrub_stored(op.get_bind())


def downgrade() -> None:
    # The removed copies are not coming back, and should not.
    pass
