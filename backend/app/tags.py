"""Free-text tags on targets, findings and services.

A tag is whatever the operator types -- "phase 2", "Needs retest",
"owned by J" -- kept as typed and matched exactly. The only change made
to one is trimming the ends, because " phase 2" and "phase 2" are one
tag to anybody looking at them and two to a database.

Tags belong to the row, not to the engagement, so a target shared
between engagements carries the same tags in each (app/targetshare.py).
Which rows a project can see is still decided per project: every read
here goes through `in_project` on the row's target.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Service, Tag, Target, Vuln

TYPES = ("target", "vuln", "service")
MAX_LEN = 200

#: The column on `tags` that points at each type, and its model.
FK = {"target": "target_id", "vuln": "vuln_id", "service": "service_id"}
MODEL = {"target": Target, "vuln": Vuln, "service": Service}


def clean(raw: str) -> str:
    """The tag as typed, ends trimmed. ValueError if nothing is left."""
    t = (raw or "").strip()
    if not t:
        raise ValueError("a tag cannot be empty")
    if len(t) > MAX_LEN:
        raise ValueError(f"a tag is at most {MAX_LEN} characters")
    if "\n" in t or "\r" in t:
        raise ValueError("a tag is one line")
    return t


def new_row(entity_type: str, entity_id: int, tag: str,
            user_id: int | None) -> Tag:
    return Tag(entity_type=entity_type, entity_id=entity_id, tag=tag,
               created_by_id=user_id, **{FK[entity_type]: entity_id})


async def move(session: AsyncSession, entity_type: str, src_id: int,
               dst_id: int) -> int:
    """Carry `src`'s tags onto `dst`, before `src` is deleted.

    For merges: the loser's row is deleted and its tags would go with
    it on the cascade. A tag the survivor already has is not doubled.
    Returns how many moved.
    """
    have = set((await session.execute(
        select(Tag.tag).where(Tag.entity_type == entity_type,
                              Tag.entity_id == dst_id))).scalars().all())
    moved = 0
    for row in (await session.execute(
            select(Tag).where(Tag.entity_type == entity_type,
                              Tag.entity_id == src_id))).scalars().all():
        if row.tag in have:
            await session.delete(row)
            continue
        row.entity_id = dst_id
        setattr(row, FK[entity_type], dst_id)
        have.add(row.tag)
        moved += 1
    return moved
