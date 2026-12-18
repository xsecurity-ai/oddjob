"""Shared Vuln lookups that must survive a duplicated upsert key.

`external_id` is the application's own de-duplication key for a finding
-- "one row per (target, external_id), re-import amends rather than
duplicates". It is enforced in the importers, NOT by a database unique
constraint, so it is a *soft* key: a concurrent import race (issue #441)
can leave two rows sharing one external_id.

A plain `scalar_one_or_none()` on that key then raises
`MultipleResultsFound`. In the background workers that was fatal rather
than cosmetic: the asset worker and the NSE backlog sweep hit it on
EVERY iteration, failed the whole cycle, and crash-looped -- retrying
the same batch forever and never releasing what the cycle had
accumulated, a contributor to the OOM in issue #470.

The real fix is a unique index plus an `ON CONFLICT` upsert so the
duplicate can never exist (issue #441). Until that lands, these helpers
keep the workers alive by tolerating the duplicate: they take the
OLDEST row deterministically -- the lowest id, which is the row a merge
would keep -- and warn so the duplication stays visible.
"""
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Vuln

log = logging.getLogger("oddjob.vulnquery")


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
