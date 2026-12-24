"""Skill hints: a withdrawable "this technique applies here" marker on a host.

When a host's fingerprint matches a skill's triggers, `reconcile` attaches a
`skill:<slug>` tag to the target, so the suggestion surfaces in the UI and in
the agent's context without it having to ask. It is a *reconcile*, not an
append: a `skill:` tag whose skill no longer matches is removed, so a
fingerprint that goes away withdraws its hint. Idempotent — running it twice
changes nothing.

The match is `skillindex` over the host's own signals (services + web
addresses), the same ranking `list_skills(host)` shows live; this persists it
as a tag. The `skill:` tag prefix is managed by this module: a `skill:` tag
that no longer matches is reconciled away, so operators should not hand-type
one (use any other text for a manual note).
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import skillindex, skillstore
from . import tags as taglib
from .models import Service, Tag, Target, WebAddress

PREFIX = "skill:"


async def _signals(session: AsyncSession, target_id: int):
    svcs = (await session.execute(
        select(Service).where(Service.target_id == target_id))).scalars().all()
    # Only the three columns the signals read (#470). A plain
    # `select(WebAddress)` loads every captured request and response
    # body on the host -- a crawled site is thousands of exchanges of up
    # to 2 MB each -- and the software worker runs this for every target
    # a fingerprint sweep touches, in one session that keeps them all.
    webs = (await session.execute(
        select(WebAddress.url, WebAddress.title, WebAddress.webserver)
        .where(WebAddress.target_id == target_id))).all()
    return skillindex.host_signals(
        [{"port": s.port, "name": s.name, "product": s.product,
          "version": s.version, "banner": s.banner} for s in svcs],
        [{"url": w.url, "title": w.title, "webserver": w.webserver} for w in webs])


async def hint_index(session: AsyncSession) -> list[dict]:
    """The index hints are ranked against; build it once for a batch of hosts."""
    return skillindex.index(await skillstore.catalogue(session, "agent"))


async def reconcile(session: AsyncSession, target: Target, *,
                    user_id: int | None = None,
                    index: list[dict] | None = None) -> dict:
    """Sync `skill:<slug>` tags on `target` to the skills its fingerprint
    matches now. Caller commits. Returns {added, removed, hints}."""
    exp, blob = await _signals(session, target.id)
    if index is None:
        index = await hint_index(session)
    matched = {r["slug"] for r in skillindex.rank(index, exp, blob)}
    desired = {PREFIX + slug for slug in matched}

    rows = (await session.execute(
        select(Tag).where(Tag.entity_type == "target",
                          Tag.entity_id == target.id,
                          Tag.tag.like(PREFIX + "%")))).scalars().all()
    have = {r.tag: r for r in rows}

    added, removed = [], []
    for tag in desired - set(have):
        session.add(taglib.new_row("target", target.id, tag, user_id))
        added.append(tag)
    for tag in set(have) - desired:
        await session.delete(have[tag])
        removed.append(tag)
    return {"added": sorted(added), "removed": sorted(removed),
            "hints": sorted(desired)}
