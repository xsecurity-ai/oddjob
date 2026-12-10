"""CVE CPE version ranges

NVD states most affected releases as a wildcard CPE plus
versionStart/versionEnd bounds in the same cpeMatch entry. The CVE table
kept only the CPE string, so `cpe:2.3:a:apache:http_server:*:…` covered
"every version" and no range could ever be tested. `cpe_ranges` keeps
the bounds (JSON list) so Known Software can say "2.4.49 is inside
[2.4.0, 2.4.50)" instead of "product only".

Existing rows hold NULL, which every reader treats as "range not
recorded" (never as "not affected"). Resetting the NVD cursor makes the
next scheduled sync re-fetch the corpus once and fill the column; the
sync is resumable and paced exactly as a first sync is.

Revision ID: c4d2a7e19b63
Revises: f5f5f988cb15
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'c4d2a7e19b63'
down_revision: Union[str, Sequence[str], None] = "f5f5f988cb15"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cve_records", sa.Column("cpe_ranges", sa.Text(), nullable=True))
    # Re-fetch once so the new column is filled. Only the cursor moves;
    # rows, KEV and EPSS annotations stay where they are.
    op.execute("UPDATE feed_state SET cursor = NULL WHERE source = 'nvd'")


def downgrade() -> None:
    op.drop_column("cve_records", "cpe_ranges")
