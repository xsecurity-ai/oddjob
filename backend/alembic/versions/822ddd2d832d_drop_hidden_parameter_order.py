"""Drop the standing order that searched pages for hidden parameters.

It took in far more pages than a project could ever have checked. The Ghost's
`params` check itself stays, for a person to run on a page.

Revision ID: 822ddd2d832d
Revises: 2a033f9f7051
"""
import json

import sqlalchemy as sa
from alembic import op

revision = "822ddd2d832d"
down_revision = "2a033f9f7051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    c = op.get_bind()
    # A saved template that names the setting could not be applied any more.
    for tid, body in c.execute(sa.text(
            "SELECT id, body FROM project_templates WHERE body LIKE '%auto_params%'")).all():
        preset = json.loads(body)
        (preset.get("settings") or {}).pop("auto_params", None)
        c.execute(sa.text("UPDATE project_templates SET body = :b WHERE id = :i"),
                  {"b": json.dumps(preset), "i": tid})
    # Pages waiting for a check that no longer comes. Nothing else reads them.
    c.execute(sa.text("DELETE FROM scan_candidates WHERE kind = 'params'"))
    c.execute(sa.text("ALTER TABLE projects DROP COLUMN IF EXISTS auto_params"))


def downgrade() -> None:
    op.add_column("projects", sa.Column(
        "auto_params", sa.Boolean(), nullable=False, server_default=sa.false()))
