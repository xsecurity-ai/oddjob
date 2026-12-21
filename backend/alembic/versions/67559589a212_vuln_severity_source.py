"""record who set a finding's severity, so a re-import cannot undo a person's

Revision ID: 67559589a212
Revises: 7f935850f061
Create Date: 2026-12-19 18:00:00.000000

"""
import re
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '67559589a212'
down_revision: Union[str, Sequence[str], None] = '7f935850f061'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The shape `routers.findings._record_judgement` wrote for
# `PATCH /api/vulns/{id}/severity` up to this revision. Spelled out here
# rather than imported: a migration is a record of what was done, and must
# not change if the router's wording does. That route always touched
# exactly one finding, so the id list is a single id.
_DETAIL = re.compile(
    r"^severity set to (critical|high|medium|low|info) on 1 finding\(s\): "
    r"(\d+)(?: -- (.*))?$", re.S)


def _has_column(table: str, column: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(c["name"] == column for c in insp.get_columns(table))


def upgrade() -> None:
    """Add `severity_source`, `scanner_severity`, `severity_reason` to vulns.

    #526: an import that found a finding again overwrote its severity,
    including one a person had set by hand, while `triage` beside it
    survived. These columns let the import tell the two apart.

    Additive, and each add is guarded -- production has had columns added
    out of band before. `severity_source` is NOT NULL with a server_default
    of 'scanner', so every existing row is scanner-set; nothing else is
    inferred about the past EXCEPT the one thing the audit log records
    reliably:

    Every `PATCH /api/vulns/{id}/severity` wrote an audit entry
    `vuln.severity` / "severity set to <sev> on 1 finding(s): <id>[ --
    <reason>]". For each finding, the LATEST such entry is taken, and the
    finding is marked operator-set (with that reason) only if its severity
    still EQUALS what the person set. One that a re-import already reverted
    -- the bug itself -- is left scanner-set: its current value is the
    tool's, and labelling it the operator's would misstate who chose it.
    Restoring the person's value is a judgement for a person, not a
    migration. Edits through `PATCH /api/vulns/{id}` recorded which fields
    changed but not the value, so they cannot be checked and are not
    backfilled. `scanner_severity` starts NULL and fills on the next import.

    Bounded: reads only `vuln.severity` audit rows (action is indexed) and
    updates only the findings they name -- a handful, against a vulns table
    of ~10k rows.
    """
    with op.batch_alter_table('vulns', schema=None) as batch_op:
        if not _has_column('vulns', 'severity_source'):
            batch_op.add_column(sa.Column(
                'severity_source', sa.String(length=16), nullable=False,
                server_default='scanner'))
        if not _has_column('vulns', 'scanner_severity'):
            batch_op.add_column(sa.Column(
                'scanner_severity', sa.String(length=16), nullable=True))
        if not _has_column('vulns', 'severity_reason'):
            batch_op.add_column(sa.Column(
                'severity_reason', sa.Text(), nullable=True))

    bind = op.get_bind()
    if not sa.inspect(bind).has_table('audit_events'):
        return
    rows = bind.execute(sa.text(
        "SELECT detail FROM audit_events WHERE action = 'vuln.severity' "
        "AND detail LIKE 'severity set to %' ORDER BY at, id")).fetchall()
    latest: dict[int, tuple[str, str | None]] = {}
    for (detail,) in rows:
        m = _DETAIL.match(detail or "")
        if m:
            latest[int(m.group(2))] = (m.group(1), m.group(3) or None)
    upd = sa.text(
        "UPDATE vulns SET severity_source = 'operator', "
        "severity_reason = :reason WHERE id = :id AND severity = :sev")
    for vid, (sev, reason) in latest.items():
        bind.execute(upd, {"id": vid, "sev": sev, "reason": reason})


def downgrade() -> None:
    with op.batch_alter_table('vulns', schema=None) as batch_op:
        batch_op.drop_column('severity_reason')
        batch_op.drop_column('scanner_severity')
        batch_op.drop_column('severity_source')
