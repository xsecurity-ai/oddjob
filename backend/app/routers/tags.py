"""Free-text tags on targets, findings and services. See app/tags.py.

    GET  /api/tags              every tag in the engagement, with counts by type
    GET  /api/tags/items        everything carrying one tag, optionally one type
    GET  /api/tags/on           the tags on one thing
    POST /api/tags              tag things
    POST /api/tags/remove       untag things
"""
from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit
from .. import tags as T
from ..db import get_session
from ..events import broker
from ..models import Project, Tag, Target, User
from ..security import get_current_user, require_project
from ..targetshare import in_project

router = APIRouter(prefix="/api/tags", tags=["tags"])

_TYPE = Query(None, pattern="^(target|vuln|service)$",
              description="target | vuln | service; omit for all three")


def _visible(entity_type: str, pid: int):
    """Ids of this type the project can see: its own and shared targets'."""
    if entity_type == "target":
        return select(Target.id).where(in_project(pid))
    m = T.MODEL[entity_type]
    return (select(m.id).join(Target, Target.id == m.target_id)
            .where(in_project(pid)))


def _types(entity_type: str | None) -> tuple[str, ...]:
    return (entity_type,) if entity_type else T.TYPES


class TagCount(BaseModel):
    tag: str
    target: int = 0
    vuln: int = 0
    service: int = 0
    total: int = 0


@router.get("", response_model=list[TagCount])
async def list_tags(project: str = Query(...), type: str | None = _TYPE,
                    q: str | None = Query(None, description="tags containing this text"),
                    pr: Project = Depends(require_project("readonly")),
                    session: AsyncSession = Depends(get_session)):
    """Every tag in use in this engagement, with how many of each type carry it."""
    out: dict[str, TagCount] = {}
    for et in _types(type):
        stmt = (select(Tag.tag, func.count())
                .where(Tag.entity_type == et,
                       Tag.entity_id.in_(_visible(et, pr.id)))
                .group_by(Tag.tag))
        if q:
            stmt = stmt.where(Tag.tag.contains(q))
        for tag, n in (await session.execute(stmt)).all():
            row = out.setdefault(tag, TagCount(tag=tag))
            setattr(row, et, n)
            row.total += n
    return sorted(out.values(), key=lambda r: (-r.total, r.tag))


class TaggedItem(BaseModel):
    type: str
    id: int
    host: str
    #: Every tag on this item, not just the one asked about.
    tags: list[str]
    # target
    kind: str | None = None
    # vuln
    title: str | None = None
    severity: str | None = None
    status: str | None = None
    # vuln and service
    port: int | None = None
    protocol: str | None = None
    # service
    name: str | None = None
    product: str | None = None
    state: str | None = None


class TaggedOut(BaseModel):
    tag: str
    counts: dict[str, int]
    items: list[TaggedItem]


async def _tags_of(session: AsyncSession, et: str, ids: list[int]
                   ) -> dict[int, list[str]]:
    out: dict[int, list[str]] = defaultdict(list)
    if ids:
        for eid, tag in (await session.execute(
                select(Tag.entity_id, Tag.tag)
                .where(Tag.entity_type == et, Tag.entity_id.in_(ids))
                # COLLATE "C": byte order, so a row's tags come back in the
                # same order on any database locale (a UTF-8 collation would
                # otherwise sort "owned" before "Phase", unlike C/SQLite).
                .order_by(Tag.tag.collate("C")))).all():
            out[eid].append(tag)
    return out


async def _items(session: AsyncSession, et: str, ids: list[int]) -> list[TaggedItem]:
    if not ids:
        return []
    tags = await _tags_of(session, et, ids)
    if et == "target":
        rows = (await session.execute(
            select(Target).where(Target.id.in_(ids)).order_by(Target.host)
        )).scalars().unique().all()
        return [TaggedItem(type=et, id=t.id, host=t.host, kind=t.kind,
                           tags=tags[t.id]) for t in rows]
    m = T.MODEL[et]
    rows = (await session.execute(
        select(m, Target.host).join(Target, Target.id == m.target_id)
        .where(m.id.in_(ids)).order_by(Target.host, m.id))).all()
    if et == "vuln":
        return [TaggedItem(type=et, id=v.id, host=h, title=v.title,
                           severity=v.severity, status=v.status, port=v.port,
                           protocol=v.protocol, tags=tags[v.id])
                for v, h in rows]
    return [TaggedItem(type=et, id=s.id, host=h, port=s.port,
                       protocol=s.protocol, name=s.name, product=s.product,
                       state=s.state, tags=tags[s.id]) for s, h in rows]


@router.get("/items", response_model=TaggedOut)
async def tagged(project: str = Query(...),
                 tag: str = Query(..., description="exact tag, as typed"),
                 type: str | None = _TYPE,
                 limit: int = Query(5000, ge=1, le=50000),
                 pr: Project = Depends(require_project("readonly")),
                 session: AsyncSession = Depends(get_session)):
    """Everything in this engagement carrying `tag`: targets, findings and
    services, or only one `type`. `counts` is the whole set; `items` stops
    at `limit` per type."""
    want = tag.strip()
    counts: dict[str, int] = {}
    items: list[TaggedItem] = []
    for et in _types(type):
        ids = list((await session.execute(
            select(Tag.entity_id).where(
                Tag.entity_type == et, Tag.tag == want,
                Tag.entity_id.in_(_visible(et, pr.id))))).scalars().all())
        counts[et] = len(ids)
        items += await _items(session, et, ids[:limit])
    return TaggedOut(tag=want, counts=counts, items=items)


@router.get("/map", response_model=dict[int, list[str]])
async def tags_map(project: str = Query(...),
                   type: str = Query("target", pattern="^(target|vuln|service)$"),
                   ids: str = Query("", description="comma-separated ids; "
                                                    "omit for every visible row"),
                   pr: Project = Depends(require_project("readonly")),
                   session: AsyncSession = Depends(get_session)):
    """The tags on each of these rows, keyed by id -- one call for a whole
    page of them rather than a `/on` per row.

    A row with no tags is simply absent from the map (not `[]`), so the
    payload is only the rows that carry something. Ids outside this
    engagement's view are dropped, the same `in_project` gate every other
    read here goes through.
    """
    want = [int(x) for x in ids.split(",")
            if x.strip().lstrip("-").isdigit()]
    stmt = _visible(type, pr.id)
    if want:
        stmt = stmt.where(T.MODEL[type].id.in_(want))
    visible = list((await session.execute(stmt)).scalars().all())
    return dict(await _tags_of(session, type, visible))


@router.get("/on", response_model=list[str])
async def tags_on(project: str = Query(...),
                  type: str = Query(..., pattern="^(target|vuln|service)$"),
                  id: int | None = Query(None),
                  host: str | None = Query(None, description="for type=target"),
                  pr: Project = Depends(require_project("readonly")),
                  session: AsyncSession = Depends(get_session)):
    """The tags on one target, finding or service."""
    ids = await _resolve(session, pr, type, [id] if id else [],
                         [host] if host else [])
    if not ids:
        raise HTTPException(404, f"no such {type} in {pr.code}")
    return (await _tags_of(session, type, ids))[ids[0]]


class TagIn(BaseModel):
    type: str = Field(pattern="^(target|vuln|service)$")
    #: Rows by id. For targets, `hosts` works as well.
    ids: list[int] = Field(default_factory=list, max_length=20000)
    hosts: list[str] = Field(default_factory=list, max_length=20000)
    tags: list[str] = Field(min_length=1, max_length=50)


async def _resolve(session: AsyncSession, pr: Project, et: str,
                   ids: list[int], hosts: list[str]) -> list[int]:
    """The ids, of those named, that this engagement can see."""
    if hosts and et != "target":
        raise HTTPException(422, "hosts name targets; use ids for "
                                 f"{et}s (they are listed with their ids)")
    out: list[int] = []
    if ids:
        out += list((await session.execute(
            _visible(et, pr.id).where(T.MODEL[et].id.in_(ids)))).scalars().all())
    if hosts:
        names = [h.strip().lower() for h in hosts if h.strip()]
        out += list((await session.execute(
            select(Target.id).where(in_project(pr.id),
                                    Target.host.in_(names)))).scalars().all())
    return sorted(set(out))


class TagResult(BaseModel):
    #: Rows the request named that this engagement could find.
    matched: int
    #: Ids / hosts named that it could not.
    not_found: list[str]
    changed: int


def _missing(body: TagIn, found: list[int], session_hosts: set[str]) -> list[str]:
    miss = [str(i) for i in body.ids if i not in found]
    miss += [h for h in body.hosts if h.strip().lower() not in session_hosts]
    return miss


async def _found_hosts(session: AsyncSession, ids: list[int]) -> set[str]:
    if not ids:
        return set()
    return set((await session.execute(
        select(Target.host).where(Target.id.in_(ids)))).scalars().all())


@router.post("", response_model=TagResult)
async def add_tags(body: TagIn, project: str = Query(...),
                   pr: Project = Depends(require_project("user")),
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Put each tag on each named row. Adding a tag a row already has is a
    no-op, not an error."""
    try:
        tags = list(dict.fromkeys(T.clean(t) for t in body.tags))
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    ids = await _resolve(session, pr, body.type, body.ids, body.hosts)
    hosts = await _found_hosts(session, ids) if body.type == "target" else set()
    have = set((await session.execute(
        select(Tag.entity_id, Tag.tag).where(
            Tag.entity_type == body.type, Tag.entity_id.in_(ids),
            Tag.tag.in_(tags)))).all()) if ids else set()
    n = 0
    for eid in ids:
        for t in tags:
            if (eid, t) not in have:
                session.add(T.new_row(body.type, eid, t, user.id))
                n += 1
    await session.commit()
    if n:
        await audit.record(session, "ui", "tag.add", user=user,
                           project_code=pr.code,
                           detail=f"{', '.join(tags)} on {len(ids)} "
                                  f"{body.type}(s)", commit=True)
        await broker.publish("tags", action="update", project=pr.code)
    return TagResult(matched=len(ids), changed=n,
                     not_found=_missing(body, ids, hosts))


@router.post("/remove", response_model=TagResult)
async def remove_tags(body: TagIn, project: str = Query(...),
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Take each tag off each named row."""
    tags = [t.strip() for t in body.tags if t.strip()]
    ids = await _resolve(session, pr, body.type, body.ids, body.hosts)
    hosts = await _found_hosts(session, ids) if body.type == "target" else set()
    n = 0
    if ids and tags:
        n = (await session.execute(
            delete(Tag).where(Tag.entity_type == body.type,
                              Tag.entity_id.in_(ids), Tag.tag.in_(tags))
        )).rowcount or 0
    await session.commit()
    if n:
        await audit.record(session, "ui", "tag.remove", user=user,
                           project_code=pr.code,
                           detail=f"{', '.join(tags)} off {len(ids)} "
                                  f"{body.type}(s)", commit=True)
        await broker.publish("tags", action="update", project=pr.code)
    return TagResult(matched=len(ids), changed=n,
                     not_found=_missing(body, ids, hosts))
