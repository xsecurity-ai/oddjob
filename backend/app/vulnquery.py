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

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Vuln

log = logging.getLogger("oddjob.vulnquery")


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
        .limit(2))).scalars().all()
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
