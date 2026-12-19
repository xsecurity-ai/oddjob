"""finding_secrets.detector: free-text spellings to one display name

The same kind of credential was stored under each scanner's own
spelling (`JWT` beside `JSON Web Token`), so the secrets list grouped
one type as several. New writes go through
`app.secretdetector.stored_detector`; this brings existing rows into
line with it.

Data only, no schema change. **Rule ids (`np.zendesk.1`) are left
exactly as stored** -- the Ghost's validator keys on them -- so only
free-text values are rewritten, and the read path already displays
rule ids by product name. finding_secrets is hundreds of rows with a
few dozen distinct detectors, so this is one UPDATE per distinct value
that changes, not a batched job. Idempotent: a second run finds
nothing to change. Not reversible (the old spelling is not kept), and
the downgrade is a no-op because nothing reads the old spelling.

Revision ID: c746efaad8f5
Revises: bc632c9b6c8e
"""
import sqlalchemy as sa

from alembic import op

revision = "c746efaad8f5"
down_revision = "bc632c9b6c8e"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The app's own mapping, imported rather than copied: a frozen copy
    # would drift from what the read path shows, and this migration only
    # ever moves a value TO the display name, so running it against a
    # newer mapping can only finish the job, never undo it.
    from app.secretdetector import stored_detector

    bind = op.get_bind()
    if not sa.inspect(bind).has_table("finding_secrets"):
        return
    raws = [r[0] for r in bind.execute(sa.text(
        "SELECT DISTINCT detector FROM finding_secrets "
        "WHERE detector IS NOT NULL"))]
    for raw in raws:
        new = stored_detector(raw)
        if new and new != raw:
            bind.execute(sa.text(
                "UPDATE finding_secrets SET detector = :new "
                "WHERE detector = :raw"), {"new": new, "raw": raw})


def downgrade() -> None:
    pass
