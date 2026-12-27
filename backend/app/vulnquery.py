"""Shared Vuln lookups that must survive a duplicated upsert key.

`external_id` is the application's own de-duplication key for a finding
-- "one row per (target, external_id), re-import amends rather than
duplicates".

For a long time that key was enforced only in the importers, so it was a
*soft* key: two imports that both saw no row and both inserted (the
concurrent-import race in issue #441) left two rows sharing one
external_id, and a plain `scalar_one_or_none()` on the key then raises
`MultipleResultsFound`. In the background workers that was fatal: the
asset worker and the NSE backlog sweep hit it on EVERY iteration, failed
the whole cycle, and crash-looped -- retrying the same batch forever and
never releasing what it accumulated, a contributor to the OOM in #470.

The key is now enforced by a partial UNIQUE index on
`(target_id, external_id) WHERE external_id IS NOT NULL` (the migration
in `..._vuln_external_id_unique`). Two helpers live here:

* `upsert_vuln` is the WRITE path -- insert, or amend the existing row,
  and on the race (the loser's INSERT raising `IntegrityError` against
  the unique index) reload and amend rather than duplicate or crash.
  Every site that inserts a vuln with a non-null external_id should use
  it, so the constraint is never hit as an unhandled 500.
* `existing_vuln` is the READ path, kept tolerant of a historical
  duplicate (one that predates the index and its clean-up migration):
  oldest-wins, with a warning, never a raise.
"""
import inspect
import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Vuln

from . import holding

log = logging.getLogger("oddjob.vulnquery")

#: `Vuln.severity_source` values. A tool's reading, or a person's.
SEVERITY_SCANNER = "scanner"
SEVERITY_OPERATOR = "operator"


def scanner_says(v: Vuln, severity: str) -> bool:
    """Record a tool's severity for an EXISTING finding. -> True if
    `v.severity` changed.

    Every import/sweep path that re-asserts a severity on a row it found
    again goes through here, so there is one place that decides whether a
    tool may move it. The reading is always kept in `scanner_severity`;
    `severity` follows it only while nobody has overridden it. An
    operator's value stands until a person puts it back (#526) -- the same
    rule `triage` has always had, and for the same reason: a re-run of the
    same parser has learned nothing the person did not already weigh.
    """
    v.scanner_severity = severity
    if v.severity_source == SEVERITY_OPERATOR or v.severity == severity:
        return False
    v.severity = severity
    return True


def operator_sets(v: Vuln, severity: str, reason: str | None) -> None:
    """A person chose this severity. Marks it so no import undoes it.

    Called even when the value is unchanged: "I looked, and medium is
    right" is a judgement too, and the next scan should not be able to
    move it either. The first override keeps what the tool had said in
    `scanner_severity`, so the original reading is not lost with it.
    """
    # Only for a row a tool produced (`scanner` or a source id): the
    # severity of a hand-filed finding was never a tool's reading.
    if (v.severity_source != SEVERITY_OPERATOR and v.scanner_severity is None
            and (v.scanner or v.external_id)):
        v.scanner_severity = v.severity
    # A new value replaces the reason; re-confirming the same value
    # without one keeps the reason that still explains it.
    if reason is not None or v.severity != severity:
        v.severity_reason = reason
    v.severity = severity
    v.severity_source = SEVERITY_OPERATOR


#: Longest triage note kept. The same cap as `severity_reason`'s input
#: (`SeverityIn.reason`): a paragraph of rationale fits comfortably, a
#: pasted response body does not belong here -- that is evidence.
TRIAGE_NOTE_MAX = 4000


def record_triage(v: Vuln, triage: str, note: str | None,
                  actor: str | None, at: datetime | None = None) -> tuple[bool, bool]:
    """A person reached a verdict on this finding, optionally saying why.
    -> (verdict_moved, note_recorded).

    The one place that writes `triage_note` / `triage_by` / `triage_at`
    (#533), so the single route, the bulk route and the tools that call
    them cannot disagree about it. Rules, mirroring `operator_sets`:

    * a new verdict replaces the note -- with the one sent, or with NULL
      when none was, because a reason for the OLD verdict does not explain
      the new one;
    * the same verdict with a (different) note records the note. That is
      the case the issue was about: "I looked again, and this is why it
      is a false positive" used to answer `changed: 0` and drop the note;
    * the same verdict with no note, or the note already on record, is a
      no-op -- who/when are not bumped for a click that said nothing new.

    `note` is expected stripped, with "" already turned into None.
    """
    moved = v.triage != triage
    noted = (not moved and note is not None and note != v.triage_note)
    if not (moved or noted) and v.recheck_commit:
        # "Code changed, check again": the same verdict given now IS news,
        # and the note already there still explains it.
        noted, note = True, v.triage_note
    if moved or noted:
        v.triage = triage
        v.triage_note = note
        v.triage_commit, v.recheck_commit = v.repo_commit, None
        v.triage_by = actor
        v.triage_at = at or datetime.now(UTC)
    return moved, noted


async def _maybe_await(value):
    """Call result that may be a value or a coroutine; return the value."""
    return await value if inspect.isawaitable(value) else value


async def existing_vuln(session: AsyncSession, target_id: int,
                        external_id: str) -> Vuln | None:
    """The vuln with this (target_id, external_id), oldest-wins, or None.

    Never raises on a duplicated key: `limit(2)` is enough to notice the
    duplication and warn about it without loading an unbounded run of
    rows, and `order_by(Vuln.id)` makes "which one" deterministic.
    """
    rows = (await session.execute(
        select(Vuln)
        .where(Vuln.target_id == target_id, Vuln.external_id == external_id)
        .order_by(Vuln.id)
        .limit(2)
        # Candidates and suppressed rows too: a rescan must find them
        # again, not file them a second time.
        .execution_options(**holding.SEE))).scalars().all()
    if len(rows) > 1:
        # Not an error here -- the finding still gets amended -- but the
        # database now holds a duplicate that should be merged. (#441)
        log.warning(
            "duplicate vulns share external_id %r on target %s; amending "
            "the oldest (id=%s) -- merge the duplicate, see #441",
            external_id, target_id, rows[0].id)
    return rows[0] if rows else None


async def upsert_vuln(session: AsyncSession, target_id: int, external_id: str,
                      build, amend) -> tuple[Vuln, bool]:
    """Insert a vuln, or amend the one already holding this key.

    Returns ``(vuln, created)``. This is the race-safe write path for the
    de-duplication key (#441): the database now enforces a UNIQUE index on
    ``(target_id, external_id)`` where ``external_id`` is set, so the
    window between "SELECT found nothing" and "INSERT" can no longer leave
    a duplicate -- the losing INSERT raises ``IntegrityError`` instead, and
    we turn that back into an amend.

    ``external_id`` MUST be non-null; a vuln without one is not de-duplicated
    and is added directly by its caller, not through here.

    ``build()`` returns a NEW, un-added ``Vuln``; ``amend(v)`` updates an
    existing one in place. Either may be a plain function or a coroutine
    function (some callers need to touch the database in the amend). Both
    are called at most once. The INSERT is done inside a SAVEPOINT so that
    catching the conflict does not poison the surrounding transaction --
    the caller's other work in the same session survives a lost race
    untouched. The returned vuln is flushed (it has an id) on both paths,
    so a caller can hang a child row off it.
    """
    existing = await existing_vuln(session, target_id, external_id)
    if existing is not None:
        await _maybe_await(amend(existing))
        return existing, False

    v = await _maybe_await(build())
    # Every caller of this is a tool writing its own finding, so the
    # severity it built with is that tool's reading.
    if v.scanner_severity is None:
        v.scanner_severity = v.severity
    try:
        async with session.begin_nested():
            session.add(v)
            await session.flush()
    except IntegrityError:
        # Lost the race: between our SELECT and our flush another
        # transaction committed this exact key. The SAVEPOINT rolled our
        # failed INSERT back (and detached `v`), the outer transaction is
        # intact, and the winner's row is now visible -- reload and amend.
        existing = await existing_vuln(session, target_id, external_id)
        if existing is None:
            # Not our key -- a genuine integrity violation on some other
            # constraint. Don't swallow it as a dedupe.
            raise
        await _maybe_await(amend(existing))
        return existing, False
    return v, True
