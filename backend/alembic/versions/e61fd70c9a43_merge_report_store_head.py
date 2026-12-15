"""Join the Reports workspace migration with the current main migration.

Keep both revision histories so a database on either head can upgrade.
"""

revision = "e61fd70c9a43"
down_revision = ("a7c1e4d92b60", "b3d8f1a09c57")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
