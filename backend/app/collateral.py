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

from sqlalchemy import ColumnElement, exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import targetlookup
from .hosts import InvalidHost, canonical_ip, validate_host
from .lookups import is_ip  # re-exported: callers classify fqdn vs ip
from .models import DiscoveredAsset, Project, ProjectScope, Target, User, utcnow
from .scope import classify
from .scopegate import index_for
from .targetshare import in_project
from .timeline import record

__all__ = ["remember", "value_hash", "source_label", "is_ip", "listed",
           "move", "move_back", "readmit", "NotMoved"]

#: `source` of a row only a person put here.
OPERATOR = "operator"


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
    OPERATOR: "Added by hand",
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
    if row.source == OPERATOR:
        row.source = source             # a tool has seen it now, too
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


# ------------------------------------------------ moved here by a person (#52)
class NotMoved(Exception):
    """Why one name was left where it is, said as it is."""


def listed(pid) -> ColumnElement[bool]:
    """Target is not one that project `pid` moved to Collateral Damage.

    For what lists targets to work on. Everything recorded about a moved
    target stays where it was, and it still opens by name. `pid` may be a
    column, as in `targetshare.in_project`."""
    return ~exists().where(DiscoveredAsset.target_id == Target.id,
                           DiscoveredAsset.project_id == pid,
                           DiscoveredAsset.moved_at.is_not(None))


async def move(session: AsyncSession, pr: Project, name: str, *, user: User,
               reason: str | None = None, bar: bool = False) -> DiscoveredAsset:
    """Move one target, or a bare name, to Collateral Damage. Caller commits.

    Only what scope refuses: a target in scope would go on being tested out of
    sight. `bar` puts the name on the out-of-scope list first; the caller has
    checked that `user` may edit scope and holds the project's scope lock.
    """
    t, why = await targetlookup.lookup(session, in_project(pr.id), name, follow=False)
    if t is None:
        if why:
            raise NotMoved(why)
        try:
            value = validate_host(name)
        except InvalidHost as e:
            raise NotMoved(str(e)) from e
        kind = "ip" if canonical_ip(value) else "fqdn"
        ips = [value] if kind == "ip" else []
    else:
        value, ips = t.host, t.ip_addresses
        kind = ("cloud" if t.kind == "cloud" else "ip" if canonical_ip(value) else "fqdn")
        # By the target, not the name: it may have been renamed since.
        if (await session.execute(select(DiscoveredAsset.id).where(
                DiscoveredAsset.project_id == pr.id, DiscoveredAsset.target_id == t.id,
                DiscoveredAsset.moved_at.is_not(None)))).first():
            raise NotMoved(f"{value} is already in Collateral Damage")
    entry = None
    if (await index_for(session, pr.id)).check(value, ips).allowed:
        if not bar:
            raise NotMoved(f"{value} is in scope. Take it out of scope first, or "
                           f"ask for it to be put on the out-of-scope list as well.")
        entry = await _bar(session, pr, value)
    row = (await session.execute(select(DiscoveredAsset).where(
        DiscoveredAsset.project_id == pr.id, DiscoveredAsset.kind == kind,
        DiscoveredAsset.value_hash == value_hash(value)))).scalar_one_or_none()
    if row is None:
        now = utcnow()
        row = DiscoveredAsset(project_id=pr.id, kind=kind, value=value,
                              value_hash=value_hash(value), source=OPERATOR,
                              first_seen=now, last_seen=now, times_seen=0)
        session.add(row)
    elif row.moved_at is not None and t is None:
        raise NotMoved(f"{value} is already in Collateral Damage")
    row.moved_at, row.moved_by = utcnow(), user.username
    row.moved_reason = (reason or "").strip() or None
    row.target_id = t.id if t else None
    if entry is not None:
        row.scope_entry_id = entry.id
    if t is not None:
        await record(session, t.id, "change", f"Moved to Collateral Damage in {pr.code}",
                     detail=row.moved_reason, actor=user, source="scope")
    await session.flush()
    return row


async def _bar(session: AsyncSession, pr: Project, value: str) -> ProjectScope:
    try:
        what = classify(value)
    except ValueError as e:
        raise NotMoved(f"{value} cannot be a scope entry: {e}") from e
    if (await session.execute(select(ProjectScope.id).where(
            ProjectScope.project_id == pr.id,
            ProjectScope.value == what.value))).first():
        raise NotMoved(f"{value} is itself on the in-scope list. Change that entry first.")
    entry = ProjectScope(project_id=pr.id, kind=what.kind, value=what.value,
                         included=False, include_subdomains=False,
                         notes="Added when it was moved to Collateral Damage")
    session.add(entry)
    await session.flush()
    return entry


async def move_back(session: AsyncSession, pr: Project, row: DiscoveredAsset, *,
                    user: User) -> None:
    """Undo `move`. Caller commits.

    The exclusion goes with it when the move added it and nobody has changed
    it since; the caller has checked that `user` may."""
    if row.moved_at is None:
        raise NotMoved(f"{row.value} was not moved here; it was only seen")
    if row.scope_entry_id is not None:
        entry = await session.get(ProjectScope, row.scope_entry_id)
        if entry is not None and not entry.included and not entry.include_subdomains:
            await session.delete(entry)
    await _clear(session, pr, row, f"Moved back from Collateral Damage in {pr.code}", user)


async def _clear(session: AsyncSession, pr: Project, row: DiscoveredAsset,
                 what: str, user: User) -> None:
    if row.target_id is not None:
        await record(session, row.target_id, "change", what, actor=user, source="scope")
    if row.source == OPERATOR and not row.times_seen:
        await session.delete(row)       # nothing but the move put it here
    else:
        row.moved_at = row.moved_by = row.moved_reason = None
        row.target_id = row.scope_entry_id = None
    await session.flush()


async def readmit(session: AsyncSession, pr: Project, *, user: User) -> list[str]:
    """Bring back every moved name the scope list now allows. -> their names.

    Called where scope is edited. What is in scope is tested, and must not be
    tested while its target is out of sight. Caller commits."""
    await session.flush()
    rows = (await session.execute(select(DiscoveredAsset, Target)
            .outerjoin(Target, Target.id == DiscoveredAsset.target_id)
            .where(DiscoveredAsset.project_id == pr.id,
                   DiscoveredAsset.moved_at.is_not(None)))).all()
    if not rows:
        return []
    idx = await index_for(session, pr.id)
    back = []
    for row, t in rows:
        name = t.host if t else row.value
        ips = t.ip_addresses if t else [name] if canonical_ip(name) else []
        if idx.check(name, ips).allowed:
            await _clear(session, pr, row, f"Back from Collateral Damage: now in "
                                           f"scope in {pr.code}", user)
            back.append(name)
    return back
