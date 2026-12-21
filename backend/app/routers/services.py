"""Services, and the Ports view over the same rows.

/api/services  every row, any state, service name included
/api/ports     the same table filtered to state='open'

One table because a port and its service are one fact. See models.py.
Rows join through Target to carry host and project_code, since the service
itself only stores target_id.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..events import broker
from ..hosts import normalise_host
from ..models import Project, Service, Target, User
from ..query import apply_search, apply_sort, paginate
from ..schemas import (
    Page,
    ServiceCreate,
    ServiceOut,
    ServiceRecord,
    ServiceRecordOut,
    ServiceUpdate,
)
from ..scope import BARRED
from ..scopegate import BARRED_STATUS, index_for
from ..security import (
    assert_role_for_target,
    get_current_user,
    require_project,
    visible_project_ids,
)
from ..targetshare import in_project, in_projects
from ..timeline import record
from .projects import resolve_project

# Taken from the schema so a new column cannot be forgotten here; `host` and
# `project_code` come from the joined row rather than the Service itself.
_SERVICE_KEYS = tuple(k for k in ServiceOut.model_fields
                      if k not in ("host", "project_code"))

router = APIRouter(prefix="/api", tags=["services"])

SORTABLE = {
    "host": Target.host, "project_code": Project.code, "port": Service.port,
    "protocol": Service.protocol, "state": Service.state, "name": Service.name,
    "product": Service.product, "version": Service.version,
    "banner": Service.banner, "updated_at": Service.updated_at,
}
SEARCHABLE = [Target.host, Project.code, Service.port, Service.protocol, Service.state,
              Service.name, Service.product, Service.version, Service.banner]


def _base():
    return (select(Service, Target.host, Project.code)
            .join(Target, Target.id == Service.target_id)
            .join(Project, Project.id == Target.project_id))


def _out(row) -> ServiceOut:
    s = row[0]
    return ServiceOut(
        **{k: getattr(s, k) for k in _SERVICE_KEYS},
        host=row[1], project_code=row[2],
    )


async def _list(session, user, project, q, state, host, sort, order, limit, offset,
                port=None, name=None):
    stmt = _base()
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    if state:
        stmt = stmt.where(Service.state == state.lower())
    if host:
        stmt = stmt.where(Target.host == normalise_host(host))
    # Exact filters, distinct from `q`: q is a substring match across every
    # column, so q=443 also matches a banner mentioning 443.
    if port is not None:
        stmt = stmt.where(Service.port == port)
    if name:
        stmt = stmt.where(func.lower(Service.name) == name.strip().lower())
    stmt = apply_search(stmt, q, SEARCHABLE)
    stmt = apply_sort(stmt, sort, order, SORTABLE)
    # Stable secondary key, so equal sort values do not reshuffle on refetch.
    stmt = stmt.order_by(Target.host, Service.port, Service.protocol)
    rows, total = await paginate(session, stmt, limit, offset)
    return Page[ServiceOut](items=[_out(r) for r in rows], total=total,
                            limit=limit, offset=offset)


@router.get("/services", response_model=Page[ServiceOut])
async def list_services(
    project: str | None = Query(None),
    q: str | None = Query(None, description="full search across every column"),
    state: str | None = Query(None, description="open | closed | filtered"),
    host: str | None = Query(None),
    port: int | None = Query(None, description="exact port"),
    name: str | None = Query(None, description="exact service name"),
    sort: str | None = Query("host"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    limit: int = Query(20000, ge=0),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    return await _list(session, user, project, q, state, host, sort, order, limit,
                       offset, port, name)


@router.get("/ports", response_model=Page[ServiceOut])
async def list_ports(
    project: str | None = Query(None),
    q: str | None = Query(None),
    host: str | None = Query(None),
    sort: str | None = Query("host"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    limit: int = Query(20000, ge=0),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Open ports only -- state is pinned here, not client-supplied."""
    return await _list(session, user, project, q, "open", host, sort, order, limit, offset)


@router.post("/services", response_model=ServiceOut, status_code=201)
async def create_service(body: ServiceCreate, project: str = Query(...),
                         pr: Project = Depends(require_project("user")),
                         session: AsyncSession = Depends(get_session)):
    t = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == body.host))).scalar_one_or_none()
    if not t:
        raise HTTPException(
            404, f"no target {body.host!r} in {pr.code} — create it, or use /api/bulk")
    dup = (await session.execute(
        select(Service).where(Service.target_id == t.id, Service.port == body.port,
                              Service.protocol == body.protocol))).scalar_one_or_none()
    if dup:
        raise HTTPException(409, f"{body.host} {body.port}/{body.protocol} already exists")
    data = body.model_dump(exclude={"host"})
    s = Service(target_id=t.id, **data)
    session.add(s)
    await session.commit()
    await broker.publish("services", action="create", host=t.host, project=pr.code)
    row = (await session.execute(_base().where(Service.id == s.id))).first()
    return _out(row)


#: What a hand-recorded service says it was detected by. nmap writes
#: `table` or `probed` here; this is the third answer, and the Known
#: Software inventory repeats it as "Detection method".
MANUAL_METHOD = "manual"


def _cpes(raw: str | None) -> list[str]:
    try:
        v = json.loads(raw) if raw else []
    except (ValueError, TypeError):
        return []
    return [c for c in v if isinstance(c, str)] if isinstance(v, list) else []


@router.put("/services", response_model=ServiceRecordOut)
async def record_service(body: ServiceRecord, project: str = Query(...),
                         pr: Project = Depends(require_project("user")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Record software fingerprinted by hand: create, or update in place.

    Keyed by (host, port, protocol), the service's identity. A row that
    exists is UPDATED rather than refused with a 409, because the usual
    reason to call this is that a scan already recorded the port and
    could not say what was behind it -- an open 5061 nmap called
    `UNKNOWN` that a SIP OPTIONS over TLS then named.

    The host must already be a target here, exactly as for a finding:
    making a host and filing against it in one call would route around
    the scope gate's decision on `POST /api/targets`. A target on the
    out-of-scope list is refused even though it exists, for the reason
    `importers/policy.py` gives -- adding services to a barred host is
    scanning-by-proxy.

    Feeds everything that reads `services`: find_by_technology, the
    lead engines and the Known Software intake.
    """
    t = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == body.host))).scalar_one_or_none()
    if not t:
        raise HTTPException(
            404, f"no target {body.host!r} in {pr.code} — add it first "
                 f"(add_target / POST /api/targets, which applies the scope "
                 f"list), then record the service")
    ruling = (await index_for(session, pr.id)).check(t.host)
    if ruling.verdict == BARRED:
        raise HTTPException(BARRED_STATUS,
                            f"recording a service on {t.host!r} refused: "
                            f"{ruling.reason}")

    row = (await session.execute(
        select(Service).where(Service.target_id == t.id, Service.port == body.port,
                              Service.protocol == body.protocol))).scalar_one_or_none()
    label = f"{body.port}/{body.protocol}"
    what = " ".join(x for x in (body.product, body.version) if x)
    note = f"source: {body.source}" if body.source else None

    if row is None:
        row = Service(
            target_id=t.id, port=body.port, protocol=body.protocol, state="open",
            name=body.name or "UNKNOWN", product=body.product, version=body.version,
            cpe=json.dumps(body.cpe) if body.cpe else None, banner=body.evidence,
            notes=note, method=MANUAL_METHOD)
        session.add(row)
        action, changed = "created", [f"{label}: {what}"]
    else:
        action, changed = "updated", []
        want: dict = {"state": "open", "product": body.product,
                      "method": MANUAL_METHOD}
        # A version left over from a different product is worse than
        # none: the lead engines would search the new product name with
        # the old number. So a product change without a version clears it.
        if body.version is not None or row.product != body.product:
            want["version"] = body.version
        if body.name:
            want["name"] = body.name
        if body.evidence:
            want["banner"] = body.evidence
        if body.cpe:
            merged = list(dict.fromkeys(body.cpe + _cpes(row.cpe)))
            want["cpe"] = json.dumps(merged)
        if note and note not in (row.notes or "").splitlines():
            want["notes"] = f"{row.notes}\n{note}" if row.notes else note
        moved = {k: v for k, v in want.items() if getattr(row, k) != v}
        if moved.keys() & {"product", "version"}:
            # nmap's confidence was in ITS match; it says nothing about
            # the one a person has just recorded over it.
            moved["confidence"] = None
        for k, v in moved.items():
            if k in ("state", "name", "product", "version", "banner"):
                changed.append(f"{label} {k}: {getattr(row, k) or 'none'} → {v or 'none'}")
            elif k in ("cpe", "notes"):
                changed.append(f"{label} {k} updated")
            setattr(row, k, v)

    if changed:
        head = (f"service recorded by hand: {label} {what}" if action == "created"
                else f"service updated by hand: {label} {what}")
        await record(session, t.id, "service", head,
                     detail="\n".join(changed + ([note] if note else [])),
                     actor=user)
    if t.alive is not True:
        # Something answered on this port, or there would be no banner.
        t.alive = True
    await session.commit()
    await broker.publish("services", action="create" if action == "created" else "update",
                         host=t.host, project=pr.code)
    row_out = _out((await session.execute(_base().where(Service.id == row.id))).first())
    return ServiceRecordOut(action=action, changed=changed, service=row_out)


@router.patch("/services/{service_id}", response_model=ServiceOut)
async def update_service(service_id: int, body: ServiceUpdate,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    s = await session.get(Service, service_id)
    if not s:
        raise HTTPException(404, f"no service {service_id}")
    code = await assert_role_for_target(session, user, s.target_id, "user")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(s, k, v)
    await session.commit()
    await broker.publish("services", action="update", project=code)
    return _out((await session.execute(_base().where(Service.id == s.id))).first())


@router.delete("/services/{service_id}", status_code=204)
async def delete_service(service_id: int, user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    s = await session.get(Service, service_id)
    if not s:
        raise HTTPException(404, f"no service {service_id}")
    code = await assert_role_for_target(session, user, s.target_id, "user")
    await session.delete(s)
    await session.commit()
    await broker.publish("services", action="delete", project=code)
