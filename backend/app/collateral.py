"""Collateral damage — recording what we found but are not testing.

A reverse lookup on an in-scope address answers with names the scope list
bars; a forward lookup returns addresses outside it; a page bundle names a
bucket a vendor owns. Each is a real sighting with real provenance, and
each used to be refused and dropped. `remember` writes it down instead, so
the "Collateral Damage" view can show it and an operator can judge it.

One helper, three callers (the DNS apply path for fqdn/ip, the asset scan
for cloud). It is an upsert keyed on `(project, kind, value_hash)`: the
same asset seen again bumps `times_seen` and `last_seen` rather than making
a second row.
"""
from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .lookups import is_ip  # re-exported: callers classify fqdn vs ip
from .models import DiscoveredAsset, utcnow

__all__ = ["remember", "value_hash", "source_label", "is_ip"]


def value_hash(value: str) -> str:
    """sha256 of the asset value, the WebAddress.url_hash shape.

    `surrogatepass` so a name carrying a lone surrogate (which a scanner
    can emit) hashes rather than raising, the same choice app/weburl makes.
    """
    return hashlib.sha256(
        (value or "").encode("utf-8", "surrogatepass")).hexdigest()


#: How each `source` reads to a person. A task kind on the left, or
#: "asset" for a cloud identifier read from a page bundle.
_SOURCE_LABELS = {
    "reverse_ip": "Reverse-IP lookup",
    "nslookup": "DNS resolution",
    "dnsx": "DNS resolution",
    "asset": "Found in a page asset",
}


def source_label(source: str | None) -> str:
    """A human name for where the asset was seen."""
    s = (source or "").strip()
    return _SOURCE_LABELS.get(s, s.replace("_", " ").title() or "Unknown")


async def remember(
    session: AsyncSession,
    project_id: int,
    kind: str,
    value: str,
    *,
    source: str,
    provider: str | None = None,
    reason: str | None = None,
    barred: bool = False,
    seen_near: str | None = None,
    task_id: int | None = None,
    asset_id: int | None = None,
    file_id: int | None = None,
    asset_url: str | None = None,
    file_path: str | None = None,
    page_url: str | None = None,
    match_offset: int | None = None,
    match_text: str | None = None,
) -> None:
    """Record one out-of-scope sighting, or bump the one already there.

    Nil-safe: an empty value writes nothing (a forward lookup that
    returned nothing usable is not a sighting). The caller commits.
    """
    v = (value or "").strip()
    if not v:
        return
    vh = value_hash(v)
    row = (await session.execute(
        select(DiscoveredAsset).where(
            DiscoveredAsset.project_id == project_id,
            DiscoveredAsset.kind == kind,
            DiscoveredAsset.value_hash == vh))).scalar_one_or_none()
    now = utcnow()
    mt = match_text[:200] if match_text else None
    if row is None:
        session.add(DiscoveredAsset(
            project_id=project_id, kind=kind, value=v, value_hash=vh,
            provider=provider, source=source, reason=reason, barred=bool(barred),
            seen_near=seen_near, task_id=task_id, asset_id=asset_id,
            file_id=file_id, asset_url=asset_url, file_path=file_path,
            page_url=page_url, match_offset=match_offset, match_text=mt,
            first_seen=now, last_seen=now, times_seen=1))
        return
    # Seen again. Count it and refresh what the latest sighting knows;
    # keep the first evidence we have rather than overwriting a good
    # pointer with a later empty one.
    row.times_seen = (row.times_seen or 0) + 1
    row.last_seen = now
    row.barred = bool(barred)
    if provider and not row.provider:
        row.provider = provider
    if reason:
        row.reason = reason
    if seen_near and not row.seen_near:
        row.seen_near = seen_near
    if task_id and not row.task_id:
        row.task_id = task_id
    if file_id and not row.file_id:
        row.file_id = file_id
        row.asset_id = asset_id
        row.asset_url = asset_url
        row.file_path = file_path
        row.page_url = page_url
        row.match_offset = match_offset
        row.match_text = mt
