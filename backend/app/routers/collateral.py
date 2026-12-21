"""Collateral damage — assets we found but are not testing.

One read view over `DiscoveredAsset`: the out-of-scope FQDNs, IPs and cloud
buckets a lookup or an asset scan saw and the scope list refused. The two
actions a row offers (add to scope in or out, in-scope also spawning a
target) are the existing `POST /api/projects/{project}/scope` — there is no
write endpoint here.

Scope is re-checked LIVE on read, not trusted from the stored `barred`
flag: an operator who adds a barred value to the in-scope list expects it
to leave this view at once, and an operator who bars a new range expects
the rows it covers to flip to "explicitly out of scope" without a rescan.
So the stored row is the sighting and its provenance; the verdict is
computed now.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..collateral import source_label
from ..db import get_session
from ..lookups import is_ip
from ..models import AgentTask, DiscoveredAsset, Project, User, WebAssetFile
from ..scope import ALLOWED, BARRED
from ..scopegate import index_for
from ..security import get_current_user, require_project

router = APIRouter(prefix="/api/collateral", tags=["collateral"])

#: A ceiling on how many stored sightings one read reclassifies in memory.
#: Collateral is what the engagement is NOT testing and is far smaller than
#: the target estate; the live scope re-check and the in-scope exclusion
#: are easiest and correct done per row, so the set is bounded rather than
#: paged in SQL. Well above any real project's out-of-scope tail.
_MAX_SCAN = 5000

#: How far either side of the match to show in the evidence blob.
_EVIDENCE_WINDOW = 2000


class CollateralOut(BaseModel):
    id: int
    kind: str
    value: str
    provider: str | None
    source: str
    source_label: str
    reason: str | None
    barred: bool
    seen_near: str | None
    page_url: str | None
    file_path: str | None
    asset_url: str | None
    task_id: int | None
    has_evidence: bool
    first_seen: str | None
    last_seen: str | None
    times_seen: int


class CollateralPage(BaseModel):
    items: list[CollateralOut]
    total: int


class Evidence(BaseModel):
    source_label: str
    evidence_kind: str                 # "dns" | "asset" | "none"
    text: str | None
    match_text: str | None
    page_url: str | None
    file_path: str | None
    asset_url: str | None


def _iso(dt) -> str | None:
    return dt.isoformat() if dt is not None else None


def _out(row: DiscoveredAsset, barred: bool) -> CollateralOut:
    return CollateralOut(
        id=row.id, kind=row.kind, value=row.value, provider=row.provider,
        source=row.source, source_label=source_label(row.source),
        reason=row.reason, barred=barred, seen_near=row.seen_near,
        page_url=row.page_url, file_path=row.file_path, asset_url=row.asset_url,
        task_id=row.task_id,
        has_evidence=(row.task_id is not None or row.file_id is not None
                      or row.asset_id is not None),
        first_seen=_iso(row.first_seen), last_seen=_iso(row.last_seen),
        times_seen=row.times_seen or 0)


_SORTS = {
    "value": lambda r: (r.value or "").lower(),
    "kind": lambda r: r.kind,
    "source": lambda r: r.source,
    "times_seen": lambda r: r.times_seen or 0,
    "last_seen": lambda r: r.last_seen or r.first_seen,
}


@router.get("", response_model=CollateralPage)
@router.get("/", response_model=CollateralPage)
async def list_collateral(
    project: str = Query(..., description="project code"),
    q: str | None = Query(None, description="substring of the asset value"),
    kind: str | None = Query(None, description="fqdn | ip | cloud"),
    sort: str = Query("last_seen"),
    order: str = Query("desc"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    pr: Project = Depends(require_project("readonly")),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> CollateralPage:
    stmt = select(DiscoveredAsset).where(DiscoveredAsset.project_id == pr.id)
    if kind:
        stmt = stmt.where(DiscoveredAsset.kind == kind)
    if q:
        stmt = stmt.where(DiscoveredAsset.value.ilike(f"%{q}%"))
    rows = (await session.execute(stmt.limit(_MAX_SCAN))).scalars().all()

    # Live scope re-check: drop anything now in scope, and take `barred`
    # from the current verdict rather than the stored flag.
    idx = await index_for(session, pr.id)
    live: list[tuple[DiscoveredAsset, bool]] = []
    for r in rows:
        ruling = idx.check(r.value, ip=r.value if is_ip(r.value) else None)
        if ruling.verdict == ALLOWED:
            continue                        # in scope now; no longer collateral
        live.append((r, ruling.verdict == BARRED))

    keyfn = _SORTS.get(sort, _SORTS["last_seen"])
    live.sort(key=lambda rb: keyfn(rb[0]), reverse=(order != "asc"))
    total = len(live)
    page = live[offset:offset + limit]
    return CollateralPage(items=[_out(r, b) for r, b in page], total=total)


@router.get("/{asset_id}/evidence", response_model=Evidence)
async def collateral_evidence(
    asset_id: int,
    project: str = Query(...),
    pr: Project = Depends(require_project("readonly")),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> Evidence:
    row = (await session.execute(
        select(DiscoveredAsset).where(
            DiscoveredAsset.id == asset_id,
            DiscoveredAsset.project_id == pr.id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "no such discovered asset in this project")
    label = source_label(row.source)
    needle = row.match_text or row.value

    # A cloud identifier read from a page asset: open the file and window
    # on the stored offset (falling back to a search if the offset is
    # stale), so the view can highlight the exact span.
    if row.file_id is not None:
        f = (await session.execute(
            select(WebAssetFile).where(
                WebAssetFile.id == row.file_id,
                WebAssetFile.project_id == pr.id))).scalar_one_or_none()
        body = (f.body if f else None) or ""
        text = _window(body, row.match_offset, needle)
        return Evidence(
            source_label=label, evidence_kind="asset", text=text,
            match_text=needle, page_url=row.page_url,
            file_path=row.file_path, asset_url=row.asset_url)

    # An fqdn/ip from DNS: show the task output that named it.
    if row.task_id is not None:
        t = (await session.execute(
            select(AgentTask).where(
                AgentTask.id == row.task_id,
                AgentTask.project_id == pr.id))).scalar_one_or_none()
        out = (t.output if t else None) or ""
        text = _window(out, None, needle)
        return Evidence(
            source_label=label, evidence_kind="dns", text=text,
            match_text=needle, page_url=None, file_path=None, asset_url=None)

    return Evidence(
        source_label=label, evidence_kind="none", text=None,
        match_text=needle, page_url=row.page_url, file_path=row.file_path,
        asset_url=row.asset_url)


def _window(body: str, offset: int | None, needle: str) -> str | None:
    """A slice of `body` around the match, or the whole thing if small."""
    if not body:
        return None
    if len(body) <= 2 * _EVIDENCE_WINDOW:
        return body
    at = offset if (offset is not None and 0 <= offset < len(body)) else -1
    if at < 0 and needle:
        at = body.find(needle)
    if at < 0:
        return body[:2 * _EVIDENCE_WINDOW]
    start = max(0, at - _EVIDENCE_WINDOW)
    end = min(len(body), at + _EVIDENCE_WINDOW)
    return body[start:end]
