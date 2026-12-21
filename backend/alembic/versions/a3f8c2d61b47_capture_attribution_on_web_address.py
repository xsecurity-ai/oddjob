"""capture attribution on the exchange, and drop a duplicate index

Two changes, both narrow and both after `8c1e7b4d2a96`:

1. `web_addresses.captured_project_id` -- WHICH engagement's own tools
   captured THIS exchange, set only by the real, authenticated,
   project-aware proxy writer (`app/proxycapture.py`). This is the durable
   fact the WAF attribution rule reads (`app/wafattrib.py`,
   `app/wafobs.py`). It is a column on the exchange itself and NOT a row in
   `target_origins`: that table is target DISCOVERY and is read across
   every project that shares the target by `/api/targets/origins` and the
   detail view, so a capture filed there would leak one engagement's
   captured URLs to the other and turn the origins panel into a capture
   list. Nullable and unbackfilled: a capture no attributing writer made --
   an importer, a crawler, or a pre-attribution proxy -- stays NULL, which
   is the honest "source unknown", and the rule fails closed on a shared
   target rather than guessing.

   `SET NULL`, not `CASCADE`: deleting the capturing project must not
   delete evidence another engagement's shared target can still see. The
   attribution becomes unknown and the rule treats it as such. Indexed
   because it is a foreign key rows are deleted through.

2. Drop `ix_waf_obs_project`. `target_waf_observations.project_id` carries
   `index=True`, which already created `ix_target_waf_observations_project_id`;
   `8c1e7b4d2a96` also created an identical `ix_waf_obs_project` on the same
   column -- two btrees over one column, the write cost paid twice for one
   read path. `8c1e7b4d2a96` is left untouched (it is a preview-applied
   revision), and the redundant index is dropped here instead.

Revision ID: a3f8c2d61b47
Revises: 8c1e7b4d2a96
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a3f8c2d61b47"
down_revision: Union[str, Sequence[str], None] = "8c1e7b4d2a96"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "web_addresses",
        sa.Column("captured_project_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_web_addresses_captured_project_id",
        "web_addresses", "projects",
        ["captured_project_id"], ["id"],
        ondelete="SET NULL")
    op.create_index("ix_web_addresses_captured_project_id",
                    "web_addresses", ["captured_project_id"])
    # The duplicate index from `8c1e7b4d2a96`; the column keeps its own
    # `ix_target_waf_observations_project_id` from `index=True`.
    op.drop_index("ix_waf_obs_project", "target_waf_observations")


def downgrade() -> None:
    op.create_index("ix_waf_obs_project", "target_waf_observations",
                    ["project_id"])
    op.drop_index("ix_web_addresses_captured_project_id",
                  "web_addresses")
    op.drop_constraint("fk_web_addresses_captured_project_id",
                       "web_addresses", type_="foreignkey")
    op.drop_column("web_addresses", "captured_project_id")
