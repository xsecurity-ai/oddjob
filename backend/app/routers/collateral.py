"""Collateral damage — assets we found but are not testing.

One read view over `DiscoveredAsset`: the out-of-scope FQDNs, IPs and cloud
buckets a lookup or an asset scan saw and the scope list refused, and the
targets a person moved here (#52). Adding a row to scope, in or out, is the
existing `POST /api/projects/{project}/scope`; the two writes here move a
target or a name into this view and back, and touch nothing recorded on it.

Scope is re-checked LIVE on read, not trusted from the stored `barred`
flag: an operator who adds a barred value to the in-scope list expects it
to leave this view at once, and an operator who bars a new range expects
the rows it covers to flip to "explicitly out of scope" without a rescan.
So the stored row is the sighting and its provenance; the verdict is
computed now.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, collateral, proxypolicy
from ..collateral import source_label
from ..db import get_session
from ..events import broker
from ..hosts import normalise_host
from ..lookups import is_ip
from ..models import (
    ROLE_ORDER,
    AgentTask,
    DiscoveredAsset,
    Project,
    Target,
    User,
    Vuln,
    WebAssetFile,
)
from ..scope import ALLOWED, BARRED
from ..scopegate import index_for
from ..security import effective_role, get_current_user, require_project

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
    #: 0 when only a person has named it.
    times_seen: int
    #: Set when a person moved it here: who, when, why, and the target it is,
    #: whose findings and log book are unchanged.
    moved_at: str | None = None
    moved_by: str | None = None
    moved_reason: str | None = None
    target_host: str | None = None
    vulns: int = 0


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


def _out(row: DiscoveredAsset, barred: bool, target_host: str | None = None,
         vulns: int = 0) -> CollateralOut:
    return CollateralOut(
        moved_at=_iso(row.moved_at), moved_by=row.moved_by,
        moved_reason=row.moved_reason, target_host=target_host, vulns=vulns,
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
        if ruling.verdict == ALLOWED and row_seen_only(r):
            continue                        # in scope now; no longer collateral
        live.append((r, ruling.verdict == BARRED))

    keyfn = _SORTS.get(sort, _SORTS["last_seen"])
    live.sort(key=lambda rb: keyfn(rb[0]), reverse=(order != "asc"))
    total = len(live)
    page = live[offset:offset + limit]
    tids = [r.target_id for r, _b in page if r.target_id is not None]
    hosts = {tid: (host, n) for tid, host, n in (await session.execute(
        select(Target.id, Target.host, func.count(Vuln.id))
        .outerjoin(Vuln, Vuln.target_id == Target.id)
        .where(Target.id.in_(tids)).group_by(Target.id))).all()} if tids else {}
    return CollateralPage(
        items=[_out(r, b, *hosts.get(r.target_id, (None, 0))) for r, b in page],
        total=total)


def row_seen_only(row: DiscoveredAsset) -> bool:
    """A moved row is listed whatever scope says, or its target would be in
    neither list."""
    return row.moved_at is None


class MoveIn(BaseModel):
    """Targets of the project, or names it holds no target for."""
    hosts: list[str] = Field(min_length=1, max_length=200)
    reason: str | None = Field(None, max_length=2000)
    #: Also put a name that is in scope now on the out-of-scope list. Needs
    #: admin, as any scope edit does.
    bar: bool = False


class MoveBackIn(BaseModel):
    hosts: list[str] = Field(min_length=1, max_length=200)


class MoveOut(BaseModel):
    moved: list[str]
    #: name -> why it stayed where it was.
    refused: dict[str, str]


async def _may_edit_scope(session: AsyncSession, user: User, pr: Project) -> bool:
    role = await effective_role(session, user, pr.id)
    return role is not None and ROLE_ORDER[role] >= ROLE_ORDER["admin"]


async def _tell(session: AsyncSession, pr: Project, user: User, action: str,
                out: MoveOut, detail: str = "") -> None:
    if out.moved:
        await audit.record(session, "ui", action, user=user, project_code=pr.code,
                           detail=f"{', '.join(out.moved)[:1500]}{detail}")
    await session.commit()
    if out.moved:
        await broker.publish("targets", action="collateral", project=pr.code)
        await broker.publish("projects", action="scope", project=pr.code)


@router.post("/move", response_model=MoveOut)
async def move_to_collateral(body: MoveIn, project: str = Query(...),
                             pr: Project = Depends(require_project("user")),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)) -> MoveOut:
    """Move out-of-scope targets or names to Collateral Damage.

    Nothing is deleted: findings, log book and the rest stay on the target,
    which is left out of the target lists until it is moved back."""
    if body.bar:
        if not await _may_edit_scope(session, user, pr):
            raise HTTPException(403, "putting a name on the out-of-scope list needs "
                                     "admin on the project")
        await proxypolicy.lock_project(session, pr.id)
    out = MoveOut(moved=[], refused={})
    for name in dict.fromkeys(body.hosts):
        try:
            row = await collateral.move(session, pr, name, user=user,
                                        reason=body.reason, bar=body.bar)
            out.moved.append(row.value)
        except collateral.NotMoved as e:
            out.refused[name] = str(e)
    await _tell(session, pr, user, "collateral.move", out,
                f": {body.reason}" if body.reason else "")
    return out


@router.post("/move-back", response_model=MoveOut)
async def move_from_collateral(body: MoveBackIn, project: str = Query(...),
                               pr: Project = Depends(require_project("user")),
                               user: User = Depends(get_current_user),
                               session: AsyncSession = Depends(get_session)) -> MoveOut:
    """Undo a move: the target is listed again, as it was."""
    may = await _may_edit_scope(session, user, pr)
    await proxypolicy.lock_project(session, pr.id)
    out = MoveOut(moved=[], refused={})
    for name in dict.fromkeys(body.hosts):
        host = normalise_host(name)
        row = (await session.execute(
            select(DiscoveredAsset)
            .outerjoin(Target, Target.id == DiscoveredAsset.target_id)
            .where(DiscoveredAsset.project_id == pr.id,
                   or_(DiscoveredAsset.value == host, Target.host == host))
            .order_by(DiscoveredAsset.moved_at.desc().nulls_last())
            .limit(1))).scalar_one_or_none()
        if row is None:
            out.refused[name] = "not in Collateral Damage"
        elif row.scope_entry_id is not None and not may:
            out.refused[name] = ("the move put it on the out-of-scope list, and taking "
                                 "it off needs admin on the project")
        else:
            try:
                await collateral.move_back(session, pr, row, user=user)
                out.moved.append(host)
            except collateral.NotMoved as e:
                out.refused[name] = str(e)
    await _tell(session, pr, user, "collateral.move_back", out)
    return out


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
