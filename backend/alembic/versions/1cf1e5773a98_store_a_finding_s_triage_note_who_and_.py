"""store a finding's triage note, who and when

Revision ID: 1cf1e5773a98
Revises: 5e4c7d921a8b
Create Date: 2026-12-19 09:08:29.099143

"""
import re
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '1cf1e5773a98'
down_revision: Union[str, Sequence[str], None] = '5e4c7d921a8b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The timeline summary `routers.findings._set_triage` wrote for every
# verdict that moved, up to this revision: "<title>: triage <old> → <new>",
# clipped at 400 characters, with the note (if any) as the event's detail,
# the username as its actor and `vuln:<id>` as its source. Spelled out here
# rather than imported: a migration records what was done and must not
# change if the router's wording does. A title long enough to clip the
# verdict off the end simply does not match, and that finding is left blank.
_SUMMARY = re.compile(r": triage [a-z_]+ → ([a-z_]+)$")
_SOURCE = re.compile(r"^vuln:(\d+)$")


def _has_column(table: str, column: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(c["name"] == column for c in insp.get_columns(table))


def upgrade() -> None:
    """Add `triage_note`, `triage_by`, `triage_at` to vulns (#533).

    The triage routes accepted a note and wrote it only to the host's
    timeline and the audit log; nothing that read a finding could see it.
    These columns hold the latest one on the finding itself.

    Additive, nullable, each add guarded -- production has had columns
    added out of band before.

    Backfilled from the TIMELINE, not the audit log: the timeline has one
    entry per finding per verdict change, with the note, the actor and the
    time, whereas the audit entry is one per project per decision with the
    id list capped at fifty. For each finding the LATEST triage entry is
    taken, and copied only if the verdict it moved to is still the
    finding's verdict -- otherwise something changed it since (an edit
    path that did not write the timeline) and that entry's note would
    explain the wrong verdict. Bounded: reads only `kind = 'vuln'` events
    (kind is indexed) whose summary is a triage change, and updates only
    the findings they name.
    """
    with op.batch_alter_table('vulns', schema=None) as batch_op:
        if not _has_column('vulns', 'triage_note'):
            batch_op.add_column(sa.Column('triage_note', sa.Text(), nullable=True))
        if not _has_column('vulns', 'triage_by'):
            batch_op.add_column(sa.Column('triage_by', sa.String(length=128),
                                          nullable=True))
        if not _has_column('vulns', 'triage_at'):
            batch_op.add_column(sa.Column('triage_at', sa.DateTime(timezone=True),
                                          nullable=True))

    bind = op.get_bind()
    if not sa.inspect(bind).has_table('events'):
        return
    rows = bind.execute(sa.text(
        "SELECT source, summary, detail, actor, at FROM events "
        "WHERE kind = 'vuln' AND source LIKE 'vuln:%' "
        "AND summary LIKE '%: triage % → %' ORDER BY at, id")).fetchall()
    latest: dict[int, tuple] = {}
    for source, summary, detail, actor, at in rows:
        s = _SOURCE.match(source or "")
        m = _SUMMARY.search(summary or "")
        if s and m:
            latest[int(s.group(1))] = (m.group(1), detail, actor, at)
    # `triage_at IS NULL` so a re-run (downgrade, upgrade) over rows the
    # app has since written does not put an older note back.
    upd = sa.text(
        "UPDATE vulns SET triage_note = :note, triage_by = :actor, "
        "triage_at = :at WHERE id = :id AND triage = :triage "
        "AND triage_at IS NULL")
    for vid, (verdict, note, actor, at) in latest.items():
        note = (note or "").strip() or None
        bind.execute(upd, {"id": vid, "triage": verdict, "note": note,
                           "actor": actor, "at": at})


def downgrade() -> None:
    with op.batch_alter_table('vulns', schema=None) as batch_op:
        batch_op.drop_column('triage_at')
        batch_op.drop_column('triage_by')
        batch_op.drop_column('triage_note')
