"""Seeding the built-in packs, and nothing else.

Called at startup. Idempotent: it compares each starter's digest against the
newest revision of its seeded clone and appends one only when the code's
starter has actually changed -- so a restart is a no-op, and shipping an
edited starter produces a new revision that reports do NOT silently move to
(upgrading is explicit; see the upgrade endpoint).

Why clone into rows at all instead of reading STARTER_PACKS at request time:

* a report must PIN a revision id, and a constant has no row to pin;
* a project's clone is editable and its history is real;
* an install upgrading from an older build keeps reading the revision it
  wrote against, which a code constant cannot promise.

The starter row itself is `builtin=True, project_id=NULL`: global, and
read-only through the API. Only this function writes it.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import ReportPack, ReportPackRevision
from . import packs


async def ensure_starters(session: AsyncSession) -> int:
    """Bring the seeded starters up to the code's current content. -> new revs."""
    made = 0
    for starter in packs.STARTER_PACKS:
        pack = (await session.execute(select(ReportPack).where(
            ReportPack.project_id.is_(None),
            ReportPack.slug == starter.id,
            ReportPack.builtin.is_(True)))).scalar_one_or_none()
        if pack is None:
            pack = ReportPack(project_id=None, slug=starter.id, name=starter.name,
                              builtin=True)
            session.add(pack)
            await session.flush()
        latest = (await session.execute(
            select(ReportPackRevision).where(ReportPackRevision.pack_id == pack.id)
            .order_by(ReportPackRevision.revision.desc()).limit(1))).scalar_one_or_none()
        want = packs.pack_digest(starter.manifest, starter.docs)
        if latest is not None and latest.sha256 == want:
            if pack.name != starter.name:
                pack.name = starter.name
            continue
        n = (latest.revision + 1) if latest else 1
        session.add(ReportPackRevision(
            pack_id=pack.id, revision=n,
            manifest=json.loads(packs.manifest_json(starter.manifest)),
            documents={d.path: d.text for d in starter.docs},
            sha256=want,
            note=("seeded" if latest is None
                  else "starter updated in a new build"),
            author="oddjob", created_at=datetime.now(UTC)))
        pack.updated_at = datetime.now(UTC)
        made += 1
    if made:
        await session.commit()
    return made
