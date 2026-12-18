"""drop dead single-column indexes

Eight single-column indexes that no query uses. Verified against the code:
`web_addresses.path` is only read in a SELECT case() (its index was 458 MB
for 28 lifetime scans); `web_addresses.method` is filtered via .in_()
alongside the far more selective target_id/url_hash; `web_addresses.port`
only appears in a group_by(scheme, port) a single-column index cannot
serve; `cve_records.modified`/`severity` are never filtered or ordered
(the feed upserts by cve_id, exposure reads `products`); `targets.provider`
is not filtered (the cloud views key off CloudAccount); `target_addresses.
geo_asn` and `vulns.last_seen_at` (a per-row CASE comparison, not an
indexable predicate) are likewise unused. All eight had 0-28 lifetime
scans on a large production instance.

Deliberately NOT dropped: ix_web_addresses_captured_project_id and
ix_agent_tasks_requested_by -- both are foreign keys deleted through
(SET NULL), so their index prevents a sequential scan on project/user
deletion even though they see no SELECT scans (CLAUDE.md: index every FK
you delete through).

IF EXISTS on both directions so this is safe against a database that was
built or hand-patched without one of them.

Revision ID: 77d33509be64
Revises: 791305112fc6
Create Date: 2026-12-18 08:43:24.508462

"""
from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "77d33509be64"
down_revision: str | Sequence[str] | None = "791305112fc6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


#: (index name, table, column) -- the column is only needed by downgrade.
_DEAD = [
    ("ix_web_addresses_path", "web_addresses", "path"),
    ("ix_web_addresses_port", "web_addresses", "port"),
    ("ix_web_addresses_method", "web_addresses", "method"),
    ("ix_cve_records_modified", "cve_records", "modified"),
    ("ix_cve_records_severity", "cve_records", "severity"),
    ("ix_targets_provider", "targets", "provider"),
    ("ix_target_addresses_geo_asn", "target_addresses", "geo_asn"),
    ("ix_vulns_last_seen_at", "vulns", "last_seen_at"),
]


def upgrade() -> None:
    """Drop the dead indexes."""
    for name, _table, _col in _DEAD:
        op.execute(f'DROP INDEX IF EXISTS "{name}"')


def downgrade() -> None:
    """Recreate them."""
    for name, table, col in _DEAD:
        op.execute(
            f'CREATE INDEX IF NOT EXISTS "{name}" ON "{table}" ("{col}")')
