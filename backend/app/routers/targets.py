"""Targets: the asset table, scoped to a project, with live counts.

The WAF write routes name WHO acted from `audit.current_actor()`, not from
anything in the request. The in-product assistant (`app/agent/tools.py`)
calls these functions IN PROCESS, as the same `User` the person is signed
in as, so an audit row written with a hard-coded `"ui"` would say a human
typed something a model did. The assistant wraps its call in
`audit.acting_as_agent()`, which sets a contextvar the transport cannot
touch; a browser's own request reads the default `"ui"`. This is why
`source` is NOT a query parameter here: a value the caller sends is a
claim the caller makes about itself, exactly what an audit trail must not
take on trust. `user` is untouched -- being called in-process cannot skip
`require_project`, `get_current_user` or any check, because those are the
function's own parameters.
"""
from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime
from typing import get_args

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import (
    addresses,
    audit,
    collateral,
    dossier,
    intel,
    lifecycle,
    logbook,
    pocwork,
    ranking,
    targetlookup,
    trash,
    wafobs,
    webtargets,
)
from .. import merge as merge_mod
from ..db import get_session
from ..events import broker
from ..filtering import _clause, apply_filters
from ..hosts import host_port
from ..models import (
    ROLE_ORDER,
    Credential,
    Event,
    Implant,
    Poc,
    PortScanCoverage,
    Project,
    Service,
    Tag,
    Target,
    TargetAddress,
    TargetCredential,
    TargetOrigin,
    TargetShare,
    TargetWafObservation,
    User,
    Vuln,
    WebAddress,
    WebAssetRef,
    target_address_links,
)
from ..models import Poc as PocM
from ..models import Service as SvcM
from ..models import TargetWafObservation as WafObservation
from ..models import Vuln as VulnM
from ..portcoverage import LEVELS, Range, parse_ports, span, spec
from ..portcoverage import gaps as coverage_gaps
from ..query import apply_search, apply_sort, paginate
from ..schemas import (
    CredentialOut,
    DeletedOut,
    EventCreate,
    EventOut,
    ImplantOut,
    Page,
    PocOut,
    ServiceOut,
    TargetCreate,
    TargetDetail,
    TargetOriginOut,
    TargetOut,
    TargetReachability,
    TargetUpdate,
    VulnOut,
    WafObservationEdit,
    WafObservationIn,
    WafObservationOut,
)
from ..scopegate import assert_allowed, index_for
from ..security import (
    effective_role,
    get_current_user,
    require_project,
    visible_project_ids,
)
from ..targetshare import (
    best_role,
    in_project,
    in_projects,
    is_member,
    leave,
    projects_of,
    share_codes,
)
from ..tasking import NOT_TESTED_KINDS, not_tested, tasked_subjects
from ..timeline import describe_changes, record
from ..triagecounts import counts_toward_totals
from ..webtargets import (
    PROBE_KINDS,
    WEB_KINDS,
    derive_url,
    origin_of,
    web_service_clause,
)
from ..weburl import BadUrl
from ..weburl import parse as parse_url
from .projects import resolve_project

router = APIRouter(prefix="/api/targets", tags=["targets"])


#: Columns the client may filter on. `geo_country` is special: it is not
#: a plain column but an EXISTS subquery matching any of the target's
#: addresses, so `_apply_target_filters` handles it separately. `tag` is
#: the same shape -- an EXISTS over the `tags` table, not a column.
#: `ip_address` is also a subquery but is evaluated lazily by SQLAlchemy,
#: so it can be called at module level.
_TARGET_FILTERABLE: dict[str, object] = {
    "host": Target.host,
    "kind": Target.kind,
    "geo_country": None,  # any address's country: _country_filter
    "ip_address": None,   # any address: _address_filter
    "tag": None,          # any matching tag: _tag_filter
    "alive": Target.alive,
    "hacked": Target.hacked,
    "color": Target.color,
    "observed_waf": Target.observed_waf,
    "reachability": Target.reachability,
}


def _any_address(pred):
    """EXISTS: one of this target's addresses satisfies `pred`."""
    q = (select(TargetAddress.id)
         .join(target_address_links,
               target_address_links.c.address_id == TargetAddress.id)
         .where(target_address_links.c.target_id == Target.id))
    if pred is not None:
        q = q.where(pred)
    return q.exists()


def _country_filter(op: str, value):
    """Country matches when ANY of the target's addresses is in it -- a
    CDN-fronted host answering in JP and US is in both. Codes are stored
    upper-case and compared that way, so a typed "us" works."""
    has = TargetAddress.geo_country.isnot(None)
    if op == "isEmpty":
        return ~_any_address(has)
    if op == "isNotEmpty":
        return _any_address(has)
    vals = [str(v).strip().upper() for v in (value if isinstance(value, list) else [value])
            if str(v).strip()]
    if not vals:
        raise HTTPException(400, "a country filter needs a country code")
    if op in ("is", "equals", "="):
        return _any_address(TargetAddress.geo_country == vals[0])
    if op == "isAnyOf":
        return _any_address(TargetAddress.geo_country.in_(vals))
    if op in ("not", "doesNotEqual", "!="):
        return ~_any_address(TargetAddress.geo_country == vals[0])
    raise HTTPException(400, f"operator {op!r} does not apply to 'geo_country'")


#: For each negative operator, the positive one it negates.
_NEGATES = {"doesNotContain": "contains", "doesNotEqual": "equals", "not": "is"}


def _address_filter(op: str, value):
    """IP matches when ANY of the target's addresses does, like Country.
    It used to read only the first address, so a host was missed when
    the address searched for was its second. "Does not contain X" means
    no address contains X."""
    if op == "isEmpty":
        return ~_any_address(None)
    if op == "isNotEmpty":
        return _any_address(None)
    pos = _NEGATES.get(op)
    c = _clause(TargetAddress.address, pos or op, value, "ip_address")
    if c is None:
        raise HTTPException(400, f"operator {op!r} does not apply to 'ip_address'")
    return ~_any_address(c) if pos else _any_address(c)


def _tag_exists(tag: str):
    """EXISTS: this target carries this exact tag (app/tags.py)."""
    return (select(Tag.id)
            .where(Tag.entity_type == "target",
                   Tag.entity_id == Target.id,
                   Tag.tag == tag)
            .exists())


def _tag_filter(op: str, value):
    """A tag lives on the `tags` table, not a column, so it filters as an
    EXISTS like `geo_country`. Matched exactly and case-sensitively, the
    same way the tags router matches -- a filter that lower-cased would
    disagree with the picker it was chosen from."""
    any_tag = (select(Tag.id)
               .where(Tag.entity_type == "target", Tag.entity_id == Target.id)
               .exists())
    if op == "isEmpty":
        return ~any_tag
    if op == "isNotEmpty":
        return any_tag
    vals = [str(v).strip() for v in (value if isinstance(value, list) else [value])
            if str(v).strip()]
    if not vals:
        raise HTTPException(400, "a tag filter needs a tag")
    if op in ("is", "equals", "="):
        return _tag_exists(vals[0])
    if op in ("isAnyOf", "in"):
        return or_(*[_tag_exists(v) for v in vals])
    if op in ("not", "doesNotEqual", "!="):
        return ~_tag_exists(vals[0])
    raise HTTPException(400, f"operator {op!r} does not apply to 'tag'")


def _apply_target_filters(stmt, raw: str | None, logic: str = "and"):
    """Apply chained column filters to the targets query.

    `geo_country` and `ip_address` are not columns on the target but
    facts about any of its addresses; they go in through `custom` so
    they join the same AND/OR as everything else. They used to be
    applied separately -- always ORed among themselves and ANDed with
    the rest -- which made "US AND DE" return hosts in either.
    """
    allowed = {k: v for k, v in _TARGET_FILTERABLE.items() if v is not None}
    return apply_filters(stmt, raw, allowed, logic,
                         custom={"geo_country": _country_filter,
                                 "ip_address": _address_filter,
                                 "tag": _tag_filter})


def _counts_query():
    v = (select(Vuln.target_id.label("tid"),
                func.count().label("total_vulns"),
                func.sum(case((Vuln.severity == "critical", 1), else_=0)).label("total_criticals"),
                func.sum(case((Vuln.severity == "high", 1), else_=0)).label("total_highs"))
         .where(counts_toward_totals())
         .group_by(Vuln.target_id).subquery())
    p = (select(Poc.target_id.label("tid"), func.count().label("total_pocs"))
         .group_by(Poc.target_id).subquery())
    s = (select(Service.target_id.label("tid"), func.count().label("total_ports"))
         .where(Service.state == "open").group_by(Service.target_id).subquery())
    w = (select(WebAddress.target_id.label("tid"), func.count().label("web_count"))
         .group_by(WebAddress.target_id).subquery())
    # Open services that are web servers, crawled or not: a host with
    # 443 open and nothing crawled yet still has a site to open.
    ws = (select(Service.target_id.label("tid"), func.count().label("web_services"))
          .where(Service.state == "open", web_service_clause())
          .group_by(Service.target_id).subquery())
    stmt = (select(Target, Project.code,
                   func.coalesce(v.c.total_vulns, 0).label("total_vulns"),
                   func.coalesce(v.c.total_criticals, 0).label("total_criticals"),
                   func.coalesce(v.c.total_highs, 0).label("total_highs"),
                   func.coalesce(p.c.total_pocs, 0).label("total_pocs"),
                   func.coalesce(s.c.total_ports, 0).label("total_ports"),
                   func.coalesce(w.c.web_count, 0).label("web_count"),
                   func.coalesce(ws.c.web_services, 0).label("web_services"))
            .join(Project, Project.id == Target.project_id)
            .outerjoin(v, v.c.tid == Target.id)
            .outerjoin(p, p.c.tid == Target.id)
            .outerjoin(s, s.c.tid == Target.id)
            .outerjoin(w, w.c.tid == Target.id)
            .outerjoin(ws, ws.c.tid == Target.id))
    return stmt, v, p, s, w


# Derived from the schema rather than written out, so a column added to the
# model reaches the client without anyone remembering to extend a tuple here.
# The excluded names are the ones that come from the query, not the ORM row.
def _keys(model, *computed) -> tuple[str, ...]:
    return tuple(k for k in model.model_fields if k not in computed)


_TARGET_KEYS = _keys(TargetOut, "project_code", "total_vulns", "total_criticals",
                     "total_highs", "total_pocs", "total_ports", "web_count",
                     "web_services",
                     # Derived from target_shares per page, not a column.
                     "shared_projects")
_SERVICE_KEYS = _keys(ServiceOut, "host", "project_code")
# The lifecycle three are DERIVED -- worked out from the sweep table
# per request, not columns on the row -- so they are excluded here
# alongside the query-supplied names and filled in below. Leaving them
# in made `getattr(vuln, "lifecycle")` a 500 on every target detail,
# which is `_keys` doing exactly its job: a field added to the schema
# reaches the client without anyone remembering a tuple, and that cuts
# both ways.
# The lifecycle three and the PoC three are both DERIVED -- worked
# out per request rather than columns on the row -- so both sets are
# excluded here and filled in below. The PoC three were not, and that
# was a 500 on every target detail: `_keys` doing exactly its job,
# which is why the note above says it cuts both ways.

_VULN_KEYS = _keys(VulnOut, "host", "project_code",
                   "lifecycle", "lifecycle_why", "last_looked_at",
                   "poc_state", "poc_detail", "poc_id",
                   "secret_validation")
_POC_KEYS = _keys(PocOut, "host", "project_code")
_IMPLANT_KEYS = _keys(ImplantOut, "host", "project_code")
# `pages` and `pages_total` are read from `web_asset_refs` per request,
# not columns on the row.
_ORIGIN_KEYS = _keys(TargetOriginOut, "pages", "pages_total")


#: Sentinel for "the caller did not send this key". `None` cannot do
#: the job: clearing a target's address is a legitimate PATCH and sends
#: exactly that.
_UNSET = object()


def _address_like(needle):
    """Does any of this target's addresses contain the search text?

    EXISTS rather than a join, because a target with four addresses
    matching the needle must come back once. A join would return it
    four times and the row count would be wrong before anyone noticed
    the duplicates.
    """
    return (select(TargetAddress.id)
            .join(target_address_links,
                  target_address_links.c.address_id == TargetAddress.id)
            .where(target_address_links.c.target_id == Target.id,
                   func.lower(TargetAddress.address).like(needle))
            .exists())


def _first_country():
    """The country to sort on: the one belonging to the first address.

    Mirrors `_first_address` exactly, and for the same reason -- the
    column shows the country of the address it shows, so sorting it
    has to use that address and not whichever of four the database
    reached first.
    """
    return (select(TargetAddress.geo_country)
            .join(target_address_links,
                  target_address_links.c.address_id == TargetAddress.id)
            .where(target_address_links.c.target_id == Target.id)
            .order_by(target_address_links.c.id).limit(1)
            .correlate(Target).scalar_subquery())


def _first_address():
    """The address to sort on: the first one observed.

    The same one `Target.ip_address` shows, so sorting the column sorts
    by what the column displays. Sorting by "any address" would put a
    row in a different place depending on which of its four the
    database reached first.
    """
    return (select(TargetAddress.address)
            .join(target_address_links,
                  target_address_links.c.address_id == TargetAddress.id)
            .where(target_address_links.c.target_id == Target.id)
            .order_by(target_address_links.c.id).limit(1)
            .scalar_subquery())


def _out(row) -> TargetOut:
    t = row[0]
    return TargetOut(
        **{k: getattr(t, k) for k in _TARGET_KEYS},
        project_code=row[1],
        total_vulns=row[2], total_criticals=row[3], total_highs=row[4],
        total_pocs=row[5], total_ports=row[6], web_count=row[7],
        web_services=row[8],
    )


@router.get("", response_model=Page[TargetOut])
async def list_targets(
    project: str | None = Query(None, description="project code or id; omit for all projects"),
    q: str | None = Query(None, description="search host, IP, OS, notes, tags and WAF evidence"),
    hacked: bool | None = Query(None),
    alive: bool | None = Query(None),
    color: str | None = Query(
        None, description="one of the targetcolors keys (red, green, blue, "
                          "...); keep only targets carrying that color. The "
                          "operator's workflow state -- what each color means "
                          "is the project's own legend."),
    cloud: bool | None = Query(
        None, description="true for cloud-named rows only, false to exclude "
                          "them; omit for both. The Targets page shows the "
                          "two as separate tabs."),
    filters: str | None = Query(
        None,
        description='chained column filters, as JSON: '
                    '[{"field":"geo_country","op":"isAnyOf","value":["US","JP"]}]'),
    logic: str = Query("and", pattern="^(and|or)$"),
    sort: str | None = Query("host"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    limit: int = Query(5000, ge=0),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    # The subqueries are named because the sort map below orders by
    # their columns. Discarding them with `*_` (as v0.3.26 did when it
    # added `w`) left `v`, `p` and `s` undefined, and every call to
    # this route -- the Targets page itself -- became a 500.
    stmt, v, p, s, _w = _counts_query()
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    # Moved to Collateral Damage (#52); that view lists them.
    stmt = stmt.where(collateral.listed(pr.id if project else Target.project_id))
    if hacked is not None:
        stmt = stmt.where(Target.hacked == hacked)
    if alive is not None:
        stmt = stmt.where(Target.alive == alive)
    if color is not None:
        stmt = stmt.where(Target.color == color)
    if cloud is not None:
        stmt = stmt.where(Target.id.in_(
            await _cloud_ids(session, pr.id if project else None, vis, cloud)))
    stmt = apply_search(stmt, q, [Target.host, Target.os,
                                  Target.notes, Target.tags, Project.code,
                                  Target.observed_waf, Target.waf_notes],
                        extra=_address_like)
    stmt = _apply_target_filters(stmt, filters, logic)
    stmt = apply_sort(stmt, sort, order, {
        "host": Target.host, "ip_address": _first_address(),
        "ip_addresses": _first_address(), "alive": Target.alive,
        # Both of these are columns the grid offers and the server
        # used to refuse. That mismatch is a 422 the moment somebody
        # clicks the header, and it is the bug `lifecycle` shipped as
        # on the findings table — `targetsorttest` now compares the
        # two lists so the next column added cannot repeat it.
        "kind": Target.kind, "geo_country": _first_country(),
        "hacked": Target.hacked, "os": Target.os, "updated_at": Target.updated_at,
        "color": Target.color,
        "observed_waf": Target.observed_waf,
        "reachability": Target.reachability,
        "project_code": Project.code,
        "total_vulns": func.coalesce(v.c.total_vulns, 0),
        "total_criticals": func.coalesce(v.c.total_criticals, 0),
        "total_highs": func.coalesce(v.c.total_highs, 0),
        "total_pocs": func.coalesce(p.c.total_pocs, 0),
        "total_ports": func.coalesce(s.c.total_ports, 0),
    })
    rows, total = await paginate(session, stmt, limit, offset)
    items = [_out(r) for r in rows]
    shared = await share_codes(session, [i.id for i in items])
    for i in items:
        i.shared_projects = shared.get(i.id, [])
        # In one project's view a shared row is labelled as THAT
        # project's: every link the grid builds (the host window, the
        # agent session, a delete) is addressed by this code, and the
        # holding project may be one the reader cannot open.
        if project and i.shared_projects:
            i.project_code = pr.code
    return Page[TargetOut](items=items, total=total,
                           limit=limit, offset=offset)


async def _one(session: AsyncSession, target_id: int) -> TargetOut:
    """Build a TargetOut for one target.

    Endpoint functions must not be called internally: they carry Depends()
    defaults, so a positional call silently binds the wrong argument -- that
    is how `session` ended up on an ACL parameter and surfaced as
    "'Depends' object has no attribute 'execute'".
    """
    stmt, *_ = _counts_query()
    out = _out((await session.execute(stmt.where(Target.id == target_id))).first())
    out.shared_projects = (await share_codes(session, [target_id])).get(target_id, [])
    return out


async def _find(session: AsyncSession, project: str, host: str, *,
                follow: bool = True) -> Target:
    """The target called `host`, or the one holding that address (#46).
    `follow=False` where the call changes the target row itself."""
    pr = await resolve_project(session, project)
    t, why = await targetlookup.lookup(session, in_project(pr.id), host, follow=follow)
    if not t:
        raise HTTPException(404, targetlookup.missing(host, pr.code, why))
    return t


#: How many pages one origin lists before it stops and says how many
#: there are. One bundle is loaded by hundreds of pages; a row that
#: printed all of them would be the whole panel.
_ORIGIN_PAGES = 8


async def _origins_for(session: AsyncSession,
                       target_ids: list[int]) -> dict[int, list[TargetOriginOut]]:
    """Where each of these targets came from. -> {target_id: [origin]}

    A target missing from the result has NO recorded origin, which is
    not the same as having come from nowhere: provenance is written
    only by whatever discovered the target, and only the asset sweep
    does so. Callers must keep the two apart — the UI says "not
    recorded" for the first and would be lying if it said "none".

    Two queries whatever the number of targets. The pages are read
    live from `web_asset_refs` rather than snapshotted, because a page
    added to the crawl later genuinely is another site this resource
    was found on.
    """
    if not target_ids:
        return {}
    rows = (await session.execute(
        select(TargetOrigin)
        .where(TargetOrigin.target_id.in_(target_ids))
        .order_by(TargetOrigin.target_id, TargetOrigin.id))).scalars().all()
    if not rows:
        return {}

    asset_ids = {o.asset_id for o in rows if o.asset_id is not None}
    pages: dict[int, list[str]] = {}
    if asset_ids:
        for aid, page in (await session.execute(
                select(WebAssetRef.asset_id, WebAssetRef.page_url)
                .where(WebAssetRef.asset_id.in_(asset_ids))
                .order_by(WebAssetRef.asset_id, WebAssetRef.id))).all():
            pages.setdefault(aid, []).append(page)

    out: dict[int, list[TargetOriginOut]] = {}
    for o in rows:
        seen = pages.get(o.asset_id, []) if o.asset_id is not None else []
        # `first_page` belongs in the list too — it is a page this was
        # found on, and on an asset nothing has re-crawled it is the
        # only one. Deduplicated, order preserved.
        full: list[str] = []
        for u in ([o.page_url] if o.page_url else []) + seen:
            if u and u not in full:
                full.append(u)
        out.setdefault(o.target_id, []).append(TargetOriginOut(
            **{k: getattr(o, k) for k in _ORIGIN_KEYS},
            pages=full[:_ORIGIN_PAGES], pages_total=len(full)))
    return out


@router.get("/origins", response_model=dict[int, list[TargetOriginOut]])
async def target_origins(
    project: str | None = Query(None, description="project code or id; "
                                                  "omit for every visible project"),
    limit: int = Query(5000, ge=0, le=50000),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Where this project's targets came from, keyed by target id.

    One request for a whole page of rows, because the Targets view
    renders thousands and a fetch per row is a fetch per row.

    **A target absent from the mapping has no recorded origin.** That
    means nothing wrote down where it came from — a hand-made target,
    a scan import, or any row created before provenance was kept. It
    does NOT mean the target was found nowhere, and a client that
    renders it that way is wrong.
    """
    stmt = select(Target.id)
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    # Only the targets that HAVE one, so the cap is spent on rows that
    # say something rather than on the thousands that do not.
    stmt = stmt.where(select(TargetOrigin.id).where(
        TargetOrigin.target_id == Target.id).exists()).limit(limit)
    ids = [i for (i,) in (await session.execute(stmt)).all()]
    return await _origins_for(session, ids)


async def _cloud_ids(session: AsyncSession, project_id: int | None,
                    vis, want_cloud: bool) -> list[int]:
    """Target ids that are (or are not) cloud-named.

    **Classified in Python, by the same `cloudnames.classify` the API
    exposes as `cloud_family`.** The families are regexes, and the
    obvious alternative -- generating `host ~ pattern` from them --
    would be a second implementation of the same rules in Postgres
    regex syntax, and two rules that agree most of the time are worse
    than one.

    It costs a scan of one column: 4 ms over 10,338 hosts, measured.
    That is cheaper than the thing it replaces, which was sending all
    10,338 rows and 8.2 MB to the browser so it could do the same
    filter there.
    """
    from .. import cloudnames

    q = select(Target.id, Target.host, Target.kind)
    if vis is not None:
        q = q.where(in_projects(vis))
    if project_id is not None:
        q = q.where(in_project(project_id))
    out: list[int] = []
    async for tid, host, kind in await session.stream(q):
        # `kind == 'cloud'` as well as the name: a cloud resource
        # filed by ARN has no hostname to classify, and the Cloud tab
        # has always shown it. Same two conditions as the browser's.
        is_cloud = kind == "cloud" or cloudnames.classify(host or "")[0] is not None
        if is_cloud == want_cloud:
            out.append(tid)
    return out


@router.get("/hosts", response_model=dict)
async def host_names(pr: Project = Depends(require_project("readonly")),
                     _: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Every host name in the project, and nothing else.

    What the two places that need a whole-estate list actually want:
    the autocomplete for re-pointing a C2 session, and the one for
    mapping an unknown host during an import. Both read `t.host` and
    no other field.

    The full targets endpoint returns notes, addresses, classifications,
    and counts that neither autocomplete needs.

    One column, ordered so the response is stable between calls.

    **That order is the DATABASE's collation, not JavaScript's**, and
    the two are not the same: Postgres under a UTF-8 locale compares
    letters first and punctuation second, so `a-b.example` and
    `ab.example` land either side of each other depending on which
    engine sorted them. Both callers therefore still sort what they
    get. Saying "sorted" and leaving it there would have reshuffled
    two autocompletes by a rule nobody chose -- which is what the
    first version of this did, caught by a test asserting the reply
    came back in Python's order and finding it did not.
    """
    rows = (await session.execute(
        select(Target.host)
        .where(in_project(pr.id), Target.host.is_not(None))
        .order_by(Target.host))).scalars().all()
    return {"hosts": [h for h in rows if h]}


class RankedTarget(BaseModel):
    host: str
    ip: str | None = None
    kind: str | None = None
    score: int
    compromised: bool
    open_ports: int
    findings: int
    findings_by_severity: dict[str, int]
    web_services: int
    web_urls: int
    #: The reasons, in words. The order is meant to be argued with.
    why: list[str]


class RankedPage(Page[RankedTarget]):
    kind: str
    caveat: str
    note: str | None = None


@router.get("/rank", response_model=RankedPage)
async def rank_targets(kind: str = Query("all", pattern="^(all|web)$"),
                       limit: int = Query(25, ge=1, le=500),
                       offset: int = Query(0, ge=0),
                       pr: Project = Depends(require_project("readonly")),
                       _: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """The project's targets, highest-value first, each with its reasons.

    The rule is app/ranking.py -- the same one the in-product agent's
    `rank_targets` uses, so the two cannot disagree about where to
    start. `kind=web` keeps only hosts with an open web service or a
    captured URL; it filters and does not re-weight.

    Paged after ranking: `total` is how many targets were ranked, so the
    first page is the real top N and not the top of an arbitrary slice.
    """
    res = await ranking.rank(
        session, and_(in_project(pr.id), collateral.listed(pr.id)), kind=kind)
    rows = res["targets"]
    return RankedPage(items=[RankedTarget(**r) for r in rows[offset:offset + limit]],
                      total=res["ranked_of"], limit=limit, offset=offset,
                      kind=kind, caveat=res["caveat"], note=res.get("note"))


@router.get("/values", response_model=dict)
async def column_values(field: str = Query(..., pattern="^(geo_country|kind|color|os)$"),
                        pr: Project = Depends(require_project("readonly")),
                        _: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """The values a column actually holds in this project, with how many
    targets carry each: what a filter's picker offers.

    `geo_country` counts a target once per country any of its addresses
    is in, which is how the country filter matches.
    """
    if field == "geo_country":
        stmt = (select(TargetAddress.geo_country,
                       func.count(func.distinct(target_address_links.c.target_id)))
                .join(target_address_links,
                      target_address_links.c.address_id == TargetAddress.id)
                .join(Target, Target.id == target_address_links.c.target_id)
                .where(in_project(pr.id), TargetAddress.geo_country.isnot(None))
                .group_by(TargetAddress.geo_country))
    else:
        col = {"kind": Target.kind, "color": Target.color, "os": Target.os}[field]
        stmt = (select(col, func.count()).where(in_project(pr.id), col.isnot(None))
                .group_by(col))
    rows = (await session.execute(stmt)).all()
    vals = sorted(((str(v), int(n)) for v, n in rows if str(v or "").strip()),
                  key=lambda r: (-r[1], r[0]))[:1000]
    return {"field": field, "values": [{"value": v, "count": n} for v, n in vals]}


class WafProductCount(BaseModel):
    product: str
    count: int


class WafSummary(BaseModel):
    reachability: dict[TargetReachability, int]
    products: list[WafProductCount]
    no_product: int


@router.get("/waf-summary", response_model=WafSummary)
async def waf_summary(pr: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    """Saved observations across the project inventory, including shared targets."""
    rows = await session.execute(
        select(Target.reachability, Target.observed_waf, func.count())
        .where(in_project(pr.id))
        .group_by(Target.reachability, Target.observed_waf)
    )
    reachability = Counter(dict.fromkeys(get_args(TargetReachability), 0))
    products = Counter()
    no_product = 0
    for state, product, count in rows:
        reachability[state] += count
        if product is None:
            no_product += count
        else:
            products[product] += count
    return WafSummary(
        reachability=reachability,
        products=[WafProductCount(product=product, count=count) for product, count in
                  sorted(products.items(), key=lambda item: (-item[1], item[0]))],
        no_product=no_product,
    )


@router.get("/gaps", response_model=dict)
async def gaps(subjects: str | None = Query(
                   None, pattern="^(name|address|ports)$",
                   description="Also return the subjects themselves: "
                               "`name` for the addresses to look up, "
                               "`address` for the names to resolve, "
                               "`ports` for the hosts with no open port "
                               "recorded, to rescan. "
                               "Omitted, only the counts come back."),
               pr: Project = Depends(require_project("readonly")),
               _: User = Depends(get_current_user),
               session: AsyncSession = Depends(get_session)):
    """How many targets are missing a name, and how many an address.

    The two numbers the Enumerate menu is built on: "N have an address
    and no name" is what the FQDN actions are for, and its mirror is
    what the address actions are for.

    **The browser used to work these out**, which meant fetching every
    target in the project to count two things -- 10,338 rows and
    8.2 MB on this engagement, to render two integers beside a menu.

    Not SQL either, and that is the point of doing it here rather than
    as two `count(*)`s. Whether a host is an ADDRESS or a NAME is the
    question both answers turn on, and the authoritative answer is
    `ipaddress.ip_address` -- which understands IPv6 zones, rejects
    the malformed, and has no faithful regex. A CASE expression
    approximating it would be a second opinion on a rule that already
    decides what gets scanned, and the two would drift.

    So: four narrow columns, streamed, and the real predicate. The
    payload is the two integers.
    """
    import ipaddress

    def is_address(value: str | None) -> bool:
        v = (value or "").strip()
        if not v:
            return False
        try:
            ipaddress.ip_address(v.split("%", 1)[0])
        except ValueError:
            return False
        return True

    from .. import cloudnames

    needs_name = needs_address = needs_ports = 0
    # Collected only when asked for. The counts are read on every
    # visit to the page; the LISTS are read when somebody actually
    # chooses "all", and they are what a sweep gets queued from.
    name_subjects: list[str] = []
    address_subjects: list[str] = []
    ports_subjects: list[str] = []
    # One open-port count per target, joined in so the "no ports yet"
    # tally rides along the single pass this already makes. "Open"
    # only -- the Services table keeps closed and filtered rows too,
    # and a host whose every recorded service is closed has nothing
    # listening, which is exactly the host an operator means to
    # rescan. Mirrors `total_ports` in `_counts_query` so the menu's
    # count and the grid's Open column cannot disagree.
    open_ports = (select(Service.target_id.label("tid"),
                         func.count().label("n"))
                  .where(Service.state == "open")
                  .group_by(Service.target_id).subquery())
    # Columns, not whole rows. `cloud_ephemeral` is not one of them
    # because it is not stored -- it is `cloudnames.classify` over the
    # host, same as the computed field the API exposes, so it is
    # derived here from the same function rather than guessed.
    cols = (select(Target.host, Target.kind, _first_address().label("ip"),
                   func.coalesce(open_ports.c.n, 0).label("open_ports"))
            .outerjoin(open_ports, open_ports.c.tid == Target.id)
            .where(in_project(pr.id)))
    # `stream`, not `all`: this is the whole target table, and loading
    # it into a list to count a few things is the shape being removed.
    result = await session.stream(cols)
    async for host, kind, ip, open_count in result:
        if kind == "mobile":
            continue
        # Counted for every non-mobile target regardless of which
        # name/address branch it falls into below, which is why it is
        # here and not folded into one of them. A deliberate, operator
        # -triggered rescan -- not an automatic standing order, so the
        # "offer a dead host for ever" trap that keeps `/unscanned`
        # reading task history rather than port counts does not apply.
        if open_count == 0:
            needs_ports += 1
            if subjects == "ports":
                ports_subjects.append(host)
        named = not is_address(host)
        if not named:
            # An address on record and nothing but the address to call
            # it. A host whose name IS its address has both halves of
            # `addressOf` satisfied by the same string.
            needs_name += 1
            if subjects == "name":
                # The ADDRESS is the subject of a reverse lookup, and
                # for these rows the host IS the address.
                name_subjects.append(host)
            continue
        # A name and no address behind it. Cloud is excluded because an
        # ARN is not a hostname, and a provider-assigned name because
        # the provider derived it FROM the address -- see `needsAddress`
        # in TargetsView, which this replaces, and `dns_subject`.
        ephemeral = cloudnames.classify(host or "")[2]
        if kind != "cloud" and not ephemeral and not (ip or "").strip():
            needs_address += 1
            if subjects == "address":
                address_subjects.append(host)
    out: dict = {"needs_name": needs_name, "needs_address": needs_address,
                 "needs_ports": needs_ports}
    if subjects == "name":
        out["subjects"] = name_subjects
    elif subjects == "address":
        out["subjects"] = address_subjects
    elif subjects == "ports":
        out["subjects"] = ports_subjects
    return out


@router.get("/unscanned", response_model=dict)
async def unscanned(technique: str | None = None,
                    ports: str = "",
                    kitchen_sink: bool = False,
                    pr: Project = Depends(require_project("readonly")),
                    _: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Hosts this project has never run nmap or masscan against.

    `kitchen_sink` asks a different question: every host the project
    knows, whether or not anything has run against it. It is the same
    gate, the same mobile exclusion and the same ordering -- only the
    task-history filter is dropped -- so that "scan everything" and
    "scan what is unscanned" cannot disagree about what the estate is.
    It ignores `technique` and `ports`, because a coverage gap is not
    what is being asked about.

    With `technique` (syn | connect | version) the question becomes a
    sharper one: not "has anything ever been run here" but "has THIS
    been run, on these ports". A host swept with `-sS` is finished as
    far as the default answer is concerned and still owes a `-sT`,
    because the two learn different things — see app.portcoverage for
    the ordering and why it is a total one.

    `ports` is an nmap-style spec and defaults to the top ports a
    quick scan covers. The reply then carries, per host, exactly which
    ports still need the technique, so the caller queues the gap
    rather than the whole range again.

    **Never TASKED, not "has no ports."** The two are different and the
    difference is the point:

      * a host nmap scanned that answered on nothing has no services,
        so "no ports recorded" would offer it again on every pass --
        for ever, at a client, for a question already answered
      * a host whose services came from an imported report has ports
        and has never been scanned by us at all

    So this reads task history. `tasked_subjects` is the same function
    the standing orders use, deliberately: two implementations of "has
    this been done" would disagree, and the disagreement would be
    invisible -- one quietly re-scanning what the other considered
    finished.

    Mobile applications are left out. There is no address to send a
    packet to, and offering them inflates a count somebody is about to
    act on.

    Out-of-scope hosts are counted but not offered. The queue path
    gates every host anyway, so including them would mean a dialog
    that says 40 and queues 31 with no explanation.
    """
    rows = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.kind != "mobile")
        .order_by(Target.host))).scalars().unique().all()

    if kitchen_sink:
        # Every host, gated. Checked first: asked for everything, a
        # technique filter would quietly return a subset and the
        # caller would have no way to see that it had.
        never = list(rows)
    elif technique:
        return await _unscanned_by_technique(session, pr, rows, technique, ports)
    else:
        done = await tasked_subjects(session, pr.id, ("nmap", "masscan"))
        never = [t for t in rows
                 if ("nmap", t.host.lower()) not in done
                 and ("masscan", t.host.lower()) not in done]

    idx = await index_for(session, pr.id)
    hosts, refused = [], 0
    for t in never:
        if idx.check(t.host, ip=[a.address for a in t.addresses]).allowed:
            hosts.append(t.host)
        else:
            refused += 1

    return {"hosts": hosts, "count": len(hosts),
            "out_of_scope": refused, "considered": len(rows),
            "web_not_tested": await not_tested(session, pr.id),
            "kitchen_sink": bool(kitchen_sink)}


@router.get("/web-pending", response_model=dict)
async def web_pending(mode: str = "both",
                      kitchen_sink: bool = False,
                      pr: Project = Depends(require_project("readonly")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """URLs that still owe web discovery, and which kinds they owe.

    A URL rather than a host, because that is the unit both tools
    take: one host can serve several sites and neither katana nor
    gobuster can be pointed at a bare hostname.

    Two sources, merged and normalised identically -- URLs already
    recorded against the project, and URLs derived from open web
    services. The derived half is the point: a target with 443 open
    and nothing recorded has never been looked at, and is the one most
    worth looking at.

    **Owed, not scanned/unscanned.** katana follows what the
    application links to; gobuster asks for paths nothing links to.
    Neither subsumes the other, so a URL crawled with katana still
    owes a gobuster run under `mode=both`, and the reply says which
    kinds are outstanding per URL rather than collapsing it to a flag.

    `kitchen_sink` returns every URL owing every kind the mode names,
    which is a deliberate re-run of work already done.

    Out-of-scope URLs are counted but not offered, for the same reason
    `/unscanned` does it: a dialog that says 40 and queues 31 with no
    explanation is worse than one that says 31.
    """
    want = (mode or "").strip().lower()
    if want not in WEB_KINDS:
        raise HTTPException(
            422, f"mode is one of {', '.join(sorted(WEB_KINDS))}")

    pending = await webtargets.owed(session, pr.id, want,
                                    kitchen_sink=kitchen_sink)
    idx = await index_for(session, pr.id)
    urls: list[dict] = []
    refused = 0
    for url in sorted(pending):
        # Gated on the HOST the URL belongs to. The scope document
        # names hosts and addresses, not URLs, and asking it about a
        # URL string would refuse everything.
        try:
            host = parse_url(url).host
        except BadUrl:
            refused += 1
            continue
        if idx.check(host).allowed:
            urls.append({"url": url, "host": host, "owes": pending[url]})
        else:
            refused += 1

    by_kind: dict[str, int] = {}
    for row in urls:
        for k in row["owes"]:
            by_kind[k] = by_kind.get(k, 0) + 1

    # How much of this has been done before. Zero by construction
    # without `kitchen_sink`, so it is only worth a query with it --
    # and with it, it is the number that matters: the count alone is
    # identical either way, which makes ticking the box look free
    # when it is a repeat of every crawl in the project.
    #
    # One real sweep: 1,230 URLs offered, 1,230 of them already
    # crawled, queued four times in 45 hours. Each of those is real
    # traffic to a client re-asking a question that had an answer.
    repeats = 0
    if kitchen_sink:
        done = await tasked_subjects(session, pr.id, WEB_KINDS[want])
        repeats = sum(1 for r in urls for k in r["owes"]
                      if (k, r["url"].lower()) in done)

    return {"urls": urls, "count": len(urls), "out_of_scope": refused,
            "considered": len(pending), "mode": want,
            "tasks": sum(len(r["owes"]) for r in urls),
            "by_kind": by_kind, "kitchen_sink": bool(kitchen_sink),
            # Run, so not owed, and not covered: the site answers a name that
            # does not exist as it does a real one.
            "not_tested": await not_tested(
                session, pr.id, tuple(k for k in WEB_KINDS[want]
                                      if k in NOT_TESTED_KINDS)),
            "repeats": repeats}


@router.get("/probe-pending", response_model=dict)
async def probe_pending(tool: str = "httpx",
                        kitchen_sink: bool = False,
                        pr: Project = Depends(require_project("readonly")),
                        _: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Subjects `httpx` or `nuclei` has not been pointed at yet.

    Both tools have been runnable, importable and storable since
    long before this endpoint, and neither had ever run on any
    install: the frontend listed them in a constant nothing read, so
    there was no way to launch one short of calling the API by hand.

    httpx takes a HOST -- discovering what answers on the web ports
    is the job -- and nuclei takes a URL already known to be there.
    `webtargets.PROBE_KINDS` is where that distinction lives.

    Out-of-scope subjects are counted and not offered, as everywhere
    else: a dialog that says 40 and queues 31 with no explanation is
    worse than one that says 31.
    """
    want = (tool or "").strip().lower()
    if want not in PROBE_KINDS:
        raise HTTPException(
            422, f"tool is one of {', '.join(sorted(PROBE_KINDS))}")

    pending = await webtargets.probe_owed(session, pr.id, want,
                                          kitchen_sink=kitchen_sink)
    idx = await index_for(session, pr.id)
    subjects: list[str] = []
    refused = 0
    for s in pending:
        # Gated on the HOST either way. The scope document names
        # hosts and addresses, never URLs, so a URL subject has to be
        # reduced before it is asked about.
        host = s
        if PROBE_KINDS[want] == "url":
            try:
                host = parse_url(s).host
            except BadUrl:
                refused += 1
                continue
        if idx.check(host).allowed:
            subjects.append(s)
        else:
            refused += 1

    repeats = 0
    if kitchen_sink:
        done = await tasked_subjects(session, pr.id, (want,))
        repeats = sum(1 for s in subjects if (want, s.lower()) in done)

    return {"tool": want, "subjects": subjects, "count": len(subjects),
            "out_of_scope": refused, "considered": len(pending),
            "takes": PROBE_KINDS[want],
            "kitchen_sink": bool(kitchen_sink), "repeats": repeats}


#: What a technique-aware ask covers when the caller names no ports.
#: nmap's `-F` list is 100 ports chosen by frequency and is not a
#: contiguous range, so a default of "1-1024" would claim coverage of
#: ports -F never touches. The top 20 by frequency, written out,
#: is defensible as a default and small enough to be quick.
DEFAULT_PORTS = ("21,22,23,25,53,80,110,111,135,139,143,443,445,"
                 "993,995,1723,3306,3389,5900,8080")


#: How many targets `_unscanned_by_technique` handles between yields to
#: the event loop.
_YIELD_EVERY = 250


async def _unscanned_by_technique(session: AsyncSession, pr: Project,
                                  rows: list[Target], technique: str,
                                  ports: str) -> dict:
    """Which hosts still owe `technique` on which ports.

    Split out rather than branching inside `unscanned` because the two
    answer genuinely different questions and share only the target
    list: one reads task history, this reads what the scanners
    reported they did.
    """
    if technique not in LEVELS:
        raise HTTPException(
            400, f"unknown technique {technique!r}; "
                 f"expected one of {', '.join(sorted(LEVELS))}")
    # Kept as RANGES, never expanded to ports (#534). `1-65535` used to
    # become a 65,535-element list checked port by port against every
    # target's coverage, which froze the event loop for ~90 s on a
    # project of a few thousand hosts. Interval arithmetic gives the
    # same gap in a handful of operations per target.
    want_ranges = parse_ports(ports or DEFAULT_PORTS)
    if not want_ranges:
        raise HTTPException(400, f"no usable ports in {ports!r}")

    # One query for the whole project rather than one per host: a
    # project with four thousand targets would otherwise make four
    # thousand round trips to answer a dialog.
    by_target: dict[int, list[Range]] = {}
    cov = (await session.execute(
        select(PortScanCoverage).where(
            PortScanCoverage.target_id.in_([t.id for t in rows]),
            PortScanCoverage.protocol == "tcp"))).scalars().all()
    for c in cov:
        by_target.setdefault(c.target_id, []).append(
            Range(c.technique, c.port_lo, c.port_hi))

    idx = await index_for(session, pr.id)
    hosts: list[dict] = []
    refused = 0
    for n, t in enumerate(rows, 1):
        gap = coverage_gaps(want_ranges, by_target.get(t.id, []), technique)
        if gap:
            if idx.check(t.host, ip=[a.address for a in t.addresses]).allowed:
                hosts.append({"host": t.host, "ports": spec(gap),
                              "count": span(gap)})
            else:
                refused += 1
        # Belt and braces for very large projects: the range form is
        # cheap per target, but a whole-project loop with no `await` in
        # it is exactly the shape that starved the loop before, and the
        # scope check is not free either. Yielding every few hundred
        # targets keeps any one stretch short whatever the project size.
        if n % _YIELD_EVERY == 0:
            await asyncio.sleep(0)

    # Not "detail": that is the key FastAPI puts an error message in,
    # so a client could not tell a refusal from a result.
    return {"technique": technique, "hosts": [h["host"] for h in hosts],
            "gaps": hosts, "count": len(hosts),
            "out_of_scope": refused, "considered": len(rows),
            "ports_asked": span(want_ranges)}


@router.get("/{project}/{host}", response_model=TargetOut)
async def get_target(project: str, host: str,
                     _: Project = Depends(require_project("readonly")),
                     session: AsyncSession = Depends(get_session)):
    t = await _find(session, project, host)
    return await _one(session, t.id)


@router.get("/{project}/{host}/detail", response_model=TargetDetail)
async def target_detail(project: str, host: str,
                        user: User = Depends(get_current_user),
                        _: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    """Target plus its services, vulns and PoCs — one request for the modal."""
    t = await _find(session, project, host)
    svcs = (await session.execute(
        select(SvcM).where(SvcM.target_id == t.id)
        .order_by(SvcM.protocol, SvcM.port))).scalars().all()
    # Worst-first, so the modal opens on what matters. Severity is a string in
    # the column, so order by an explicit rank rather than alphabetically --
    # "critical" < "high" < "info" < "low" alphabetically is nonsense.
    rank = case({s: i for i, s in enumerate(
        ("critical", "high", "medium", "low", "info"))}, value=VulnM.severity, else_=9)
    vulns = (await session.execute(
        select(VulnM).where(VulnM.target_id == t.id)
        .order_by(rank, VulnM.title))).scalars().all()
    pocs = (await session.execute(
        select(PocM).where(PocM.target_id == t.id).order_by(PocM.title))).scalars().all()
    imps = (await session.execute(
        select(Implant).where(Implant.target_id == t.id)
        .order_by(Implant.last_seen.desc().nullslast(),
                  Implant.framework))).scalars().all()

    code = (await session.get(Project, t.project_id)).code
    # One query for this host's sweeps, then a verdict per finding.
    # The target page is where "is this still there" gets asked most
    # directly, so it is worth the one round trip.
    sweeps = await lifecycle.sweeps_for_targets(session, [t.id])

    # This host's proofs, by the finding each one proves. Built from
    # the rows already loaded above rather than queried again: the
    # detail page has them in hand.
    poc_by_vuln = {x.vuln_id: x for x in pocs if x.vuln_id is not None}
    # Secret-validation word per finding, the same helper the list uses.
    from .findings import _secret_states_for
    secret_states = await _secret_states_for(session, [x.id for x in vulns])

    def _vuln(x):
        vd = lifecycle.verdict_for(x, sweeps)
        poc = poc_by_vuln.get(x.id)
        return VulnOut(**{k: getattr(x, k) for k in _VULN_KEYS},
                       host=t.host, project_code=code,
                       lifecycle=vd.state, lifecycle_why=vd.why,
                       last_looked_at=vd.last_looked,
                       poc_state=pocwork.availability(poc),
                       poc_detail=pocwork.why_unconfirmed(poc),
                       poc_id=poc.id if poc is not None else None,
                       secret_validation=secret_states.get(x.id))

    # The credentials a task against this target will carry: assigned to
    # it by hand, or filed under one of its names. Same rule the queueing
    # paths use — see app.credauth — so the modal shows what will be sent.
    role = await best_role(session, user, t)
    reveal = bool(role and ROLE_ORDER[role] >= ROLE_ORDER["user"])
    linked_ids = {r.credential_id for r in (await session.execute(
        select(TargetCredential).where(
            TargetCredential.target_id == t.id))).scalars().all()}
    names = {t.host}
    for n in (t.hostnames or []):
        n = str(n).strip().lower()
        if n:
            names.add(n)
    creds = [c for c in (await session.execute(
        select(Credential).where(Credential.project_id == t.project_id)
        .order_by(Credential.id))).scalars().all()
             if c.id in linked_ids or (c.host or "").strip().lower() in names]

    return TargetDetail(
        target=await _one(session, t.id),
        intel=await intel.summary(session, await intel.access(session, user, project=_), t.id),
        services=[ServiceOut(**{k: getattr(x, k) for k in _SERVICE_KEYS},
                             host=t.host, project_code=code) for x in svcs],
        vulns=[_vuln(x) for x in vulns],
        pocs=[PocOut(**{k: getattr(x, k) for k in _POC_KEYS},
                     host=t.host, project_code=code) for x in pocs],
        implants=[ImplantOut(**{k: getattr(x, k) for k in _IMPLANT_KEYS},
                             host=t.host, project_code=code) for x in imps],
        # Empty means nothing recorded where this target came from,
        # not that it came from nowhere. The modal says which.
        origins=(await _origins_for(session, [t.id])).get(t.id, []),
        credentials=[CredentialOut(
            **{k: getattr(c, k) for k in
               ("id", "project_id", "host", "service", "port", "username",
                "kind", "source", "validated", "notes", "created_at",
                "updated_at")},
            project_code=code,
            secret=c.secret if reveal else None,
            secret_set=bool(c.secret),
        ) for c in creds],
    )


@router.get("/{project}/{host}/dossier")
async def target_record(project: str, host: str,
                        max_chars: int = Query(dossier.DEFAULT_CHARS, ge=500,
                                               le=dossier.MAX_CHARS),
                        pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    """Everything recorded about one target, as one size-bounded text with
    secrets withheld: the same record the built-in agent is given."""
    t = await _find(session, project, host)
    return {"host": t.host,
            "record": await dossier.build(session, t, [pr.id], max_chars=max_chars)}


@router.get("/{project}/{host}/waf-observations",
            response_model=Page[WafObservationOut])
async def waf_observations(project: str, host: str,
                           limit: int = Query(200, le=1000), offset: int = 0,
                           pr: Project = Depends(require_project("readonly")),
                           session: AsyncSession = Depends(get_session)):
    """This target's dated, endpoint-scoped WAF evidence, newest first.

    **Whose records.** Only the ones this project observed. A target can be
    SHARED (`TargetShare`), and the two engagements then hold the same
    host, the same exchanges and the same findings -- but a product one of
    them confirmed and the note saying how they confirmed it are that
    engagement's work product, and a shared target is not a reason to hand
    one client's notes to another. So this is keyed on the RECORD's
    project, not on the target's holder, and a shared target shows each
    side its own records only. That is also why there is no cross-project
    parameter here: a record is visible in exactly one project.

    Nothing here is rolled up into the target. `Target.observed_waf` and
    `Target.reachability` are the operator's conclusion and stay theirs to
    edit -- see `TargetWafObservation`.

    Conflicts are not resolved. Two records for the same endpoint on the
    same day, one reachable and one blocked, are both returned; picking
    one would be choosing for the operator.
    """
    t = await _find(session, project, host)
    where = and_(WafObservation.target_id == t.id,
                 WafObservation.project_id == pr.id)
    total = int((await session.execute(
        select(func.count()).select_from(WafObservation).where(where))
        ).scalar_one())
    # Pages in the index's order and comes back out in the reading order, so
    # a short page is a "few records" answer that is never mistaken for the
    # whole set: `total` is the count before limit/offset, as on every list.
    rows = (await session.execute(
        select(WafObservation).where(where)
        # Newest observation first, undated last, and `created_at` then `id`
        # beneath it. The date column alone is not enough: two records
        # written in the same transaction share one `now()` -- `TimestampMixin`
        # defaults both rows to a single timestamp -- and ordering by `id`
        # alone would then put the newest first. An undated record still
        # sorts by when it was written, which is the honest stand-in for
        # "when it happened" when nobody said.
        .order_by(WafObservation.observed_at.desc().nullslast(),
                  WafObservation.created_at.desc(),
                  WafObservation.id.desc())
        .limit(limit).offset(offset))).scalars().all()
    # One query for the captures behind the whole page, not one per row.
    seen = await wafobs.captures(session, {r.web_address_id for r in rows})
    items = [wafobs.present(r, pr.id, seen.get(r.web_address_id))
             for r in rows]
    for item in items:
        item.project_code = pr.code
    return Page[WafObservationOut](items=items, total=total,
                                   limit=limit, offset=offset)


async def _visible_record(session: AsyncSession, pr: Project, target_id: int,
                          obs_id: int) -> WafObservation:
    """The record if this project may see it, else 404.

    404 and not 403, for the same reason `require_project` gives: an answer
    that distinguishes "no such record" from "not yours" is a disclosure of
    another engagement's activity on a shared host.
    """
    row = (await session.execute(
        select(WafObservation).where(
            WafObservation.id == obs_id,
            WafObservation.target_id == target_id))).scalar_one_or_none()
    if row is None or row.project_id != pr.id:
        raise HTTPException(404, f"no WAF observation {obs_id} on this target")
    return row


async def _capture_on_target(session: AsyncSession, pr: Project,
                             target: Target,
                             web_address_id: int | None) -> WebAddress | None:
    """The exchange to cite, refusing one this project may not cite.

    Two checks, and the second is the one that matters:

      * it must be on THIS target (`WebAddress.target_id`). A record that
        says "the API is behind a filter" and cites a capture of some other
        host is not evidence for its own claim, however readable it is.
      * it must be attributable to THIS project, by the rule in
        `app/wafattrib.py`: a durable `target_origins` row naming this
        project, or a target in exactly one project. A username is not
        evidence, so on a shared target a capture with no durable origin
        is refused -- including when the person who captured it happens to
        be a member here. Anything else would store a record whose evidence
        can never honestly be shown.
    """
    if web_address_id is None:
        return None
    row = await session.get(WebAddress, web_address_id)
    if row is None or row.target_id != target.id:
        raise HTTPException(
            422, f"web_address {web_address_id} is not a saved exchange on "
                 f"{target.host!r}")
    cap = (await wafobs.captures(session, {row.id}))[row.id]
    if wafobs.attribute(cap.facts, pr.id) not in wafobs.CITABLE:
        raise HTTPException(
            422, f"web_address {web_address_id} cannot be attributed to "
                 f"{pr.code}: it is not a saved exchange this engagement is "
                 f"recorded as having captured")
    return row


async def _one_observation(session: AsyncSession, pr: Project,
                           target_id: int, obs_id: int) -> WafObservationOut:
    row = await _visible_record(session, pr, target_id, obs_id)
    seen = await wafobs.captures(
        session, {row.web_address_id} if row.web_address_id else set())
    out = wafobs.present(row, pr.id, seen.get(row.web_address_id))
    out.project_code = pr.code
    return out


def _no_timeline_entry(kind: str) -> str:
    """Why a WAF record writes nothing to the shared timeline.

    `events` is keyed on the TARGET, and `target_timeline` filters on the
    target and nothing else, so a shared target's timeline is read by
    every project in it. Everything else on a target -- services,
    findings, captures -- really is shared, which is why that filter is
    right for them. A WAF record is not: its endpoint, the product it
    names and its note are one engagement's reading of a client's estate.

    A pointer was not enough either. Even "recorded in WAF, record #12"
    tells the other engagement that something happened, in a named
    project, at a known time and on a shared host -- metadata about work
    that is none of its business, and one that could be correlated count
    by count. So the timeline gets NOTHING for a WAF %s, and the
    project-scoped audit trail is the whole record of it: `source="ui"`,
    `project_code`, the action and the ids, which only that project's
    site admins and its own audit page can read.

    This returns the sentence for the audit `detail` so the reason sits
    next to the thing it explains rather than only in a comment.
    """
    return (f"{kind}; no timeline entry, because the timeline is shared "
            f"across every project holding the target")


@router.post("/{project}/{host}/waf-observations",
             response_model=WafObservationOut, status_code=201)
async def add_waf_observation(project: str, host: str, body: WafObservationIn,
                              pr: Project = Depends(require_project("user")),
                              user: User = Depends(get_current_user),
                              session: AsyncSession = Depends(get_session)):
    """Record what one endpoint did, at one time, by one person.

    `user` on the project, not `readonly`: this is a statement somebody is
    putting their name to. The name is taken from the authenticated caller
    and cannot be sent, and `recorded_at` is the database's -- neither is a
    field an observer can fill in.

    WHO the audit row names comes from `audit.current_actor()`, not from
    the request: a person's call is `ui`, and the in-product assistant's
    in-process call is `agent` because it wraps the call in
    `audit.acting_as_agent()`. A browser cannot set that, which is the
    point -- see the module docstring and `app/audit.py`. The record's own
    `recorded_by` is the caller either way: an entry written through the
    assistant is the person's entry, recorded on their behalf.

    Nothing is probed. A record is somebody's report, and the only thing
    read while writing it is the saved exchange it may cite, to check that
    it exists on this target and is this engagement's.

    The endpoint and the note go into the record and the audit trail, both
    of which are project-scoped. The shared timeline gets a pointer with no
    content -- see `_no_timeline_entry`.
    """
    t = await _find(session, project, host)
    await _capture_on_target(session, pr, t, body.web_address_id)
    row = TargetWafObservation(
        target_id=t.id, project_id=pr.id, endpoint=body.endpoint,
        web_address_id=body.web_address_id, product=body.product,
        observed_result=body.observed_result, source=body.source,
        observed_at=body.observed_at, raised_by_id=user.id,
        recorded_by=user.username, note=body.note)
    session.add(row)
    await session.flush()
    # No `record()`: see `_no_timeline_entry`. The audit trail is the
    # record of it, and it names its project.
    await audit.record(session, audit.current_actor(), "target.waf.observe", user=user,
                       project_code=pr.code, path=f"/api/targets/{pr.code}/"
                                                 f"{t.host}/waf-observations",
                       detail=f"{t.host} record #{row.id}; "
                              f"{_no_timeline_entry('observe')}")
    await session.commit()
    await broker.publish("targets", action="update", host=t.host,
                         project=pr.code)
    return await _one_observation(session, pr, t.id, row.id)


@router.patch("/{project}/{host}/waf-observations/{obs_id}",
              response_model=WafObservationOut)
async def edit_waf_observation(project: str, host: str, obs_id: int,
                               body: WafObservationEdit,
                               pr: Project = Depends(require_project("user")),
                               user: User = Depends(get_current_user),
                               session: AsyncSession = Depends(get_session)):
    """Correct a record this project wrote.

    The whole edit is refused if it would leave a `saved_capture` record
    with nothing cited, so the invariant holds after the write and not
    only on the way in. The author does not change: a correction is the
    same observation, better stated.
    """
    t = await _find(session, project, host)
    row = await _visible_record(session, pr, t.id, obs_id)
    patch = body.model_dump(exclude_unset=True)
    if "endpoint" in patch and not patch["endpoint"]:
        # The schema cleans an empty locator to None and cannot refuse it
        # (see WafObservationEdit._clean); this says why, as a 422, rather
        # than letting a NOT NULL violation come back as a 500.
        raise HTTPException(422, "endpoint cannot be empty")
    source = patch.get("source", row.source)
    cited = patch.get("web_address_id", row.web_address_id)
    if source == "saved_capture" and cited is None:
        raise HTTPException(
            422, "a record whose source is 'saved_capture' must cite a "
                 "web_address_id")
    # Validate the EFFECTIVE citation exactly once, whenever this edit
    # touches the citation at all -- a NEW/CHANGED `web_address_id`, OR a
    # flip of `source` to `saved_capture`. The second is the one an
    # `cited != row.web_address_id` guard missed: a source flip that keeps
    # the same id makes that comparison FALSE, so an exchange that was
    # never this project's could be adopted as `saved_capture` with no
    # check. Validating the effective value on either trigger, and not
    # also on a plain `endpoint`/`note` edit, keeps the check where it
    # belongs and costs no extra query.
    touches_citation = ((patch.get("web_address_id") is not None)
                        or patch.get("source") == "saved_capture")
    if cited is not None and touches_citation:
        await _capture_on_target(session, pr, t, cited)
    touched = {k for k in patch if getattr(row, k) != patch[k]}
    for key, value in patch.items():
        setattr(row, key, value)
    # Field NAMES only -- they are the schema's, not the client's -- and in
    # the audit trail, which is scoped to this project. No `record()`: see
    # `_no_timeline_entry`.
    fields = ", ".join(sorted(touched)) or "nothing"
    # `audit.current_actor()`, NOT the record's own `source` above: that
    # one says how the evidence was obtained (saved_capture/configuration/
    # observation), which is a fact about the record, not about who is
    # acting. Conflating them was the bug the query parameter invited.
    await audit.record(session, audit.current_actor(), "target.waf.edit", user=user,
                       project_code=pr.code,
                       path=f"/api/targets/{pr.code}/{t.host}/waf-observations",
                       detail=f"{t.host} record #{row.id}; fields: {fields}; "
                              f"{_no_timeline_entry('edit')}")
    await session.commit()
    await broker.publish("targets", action="update", host=t.host,
                         project=pr.code)
    return await _one_observation(session, pr, t.id, row.id)


@router.delete("/{project}/{host}/waf-observations/{obs_id}",
               status_code=204)
async def delete_waf_observation(project: str, host: str, obs_id: int,
                                 pr: Project = Depends(require_project("user")),
                                 user: User = Depends(get_current_user),
                                 session: AsyncSession = Depends(get_session)):
    """Withdraw a record this project wrote, by mistake.

    The timeline gets nothing at all -- see `_no_timeline_entry`, and note
    that this is the case where even a pointer would be a claim about the
    other engagement's business with nothing left to read it against. The
    withdrawal is in the audit trail, scoped to this project, and that is
    the whole record of it.
    """
    t = await _find(session, project, host)
    row = await _visible_record(session, pr, t.id, obs_id)
    await audit.record(session, audit.current_actor(), "target.waf.delete", user=user,
                       project_code=pr.code,
                       path=f"/api/targets/{pr.code}/{t.host}/waf-observations",
                       detail=f"{t.host} record #{row.id}; "
                              f"{_no_timeline_entry('withdraw')}")
    await session.delete(row)
    await session.commit()
    await broker.publish("targets", action="update", host=t.host,
                         project=pr.code)


@router.post("", response_model=TargetOut, status_code=201)
async def create_target(body: TargetCreate, project: str = Query(..., description="project code"),
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    dup = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == body.host))).scalar_one_or_none()
    if dup:
        raise HTTPException(409, f"target {body.host!r} already in project {pr.code}")
    # Every address, not just the first: a host whose second address is
    # on the out-of-scope list is an out-of-scope host, and gating on
    # one of four would be a gate with three holes in it.
    await assert_allowed(session, pr.id, body.host,
                         f"adding {body.host!r} to {pr.code}",
                         ip=body.ip_addresses)
    fields = body.model_dump(exclude={"ip_address", "ip_addresses"})
    t = Target(project_id=pr.id, **fields)
    session.add(t)
    await session.flush()
    await addresses.attach(session, t, body.ip_addresses)
    await record(session, t.id, "discovered", f"added to {pr.code} by hand",
                 detail=t.notes or None, actor=user)
    await session.commit()
    await broker.publish("targets", action="create", host=t.host, project=pr.code)
    return await _one(session, t.id)


async def note_changes(session: AsyncSession, t: Target, before: dict, patch: dict,
                       user: User) -> None:
    """Put an edit of a target on its timeline. The caller commits."""
    # A note is the thing people most want to find later, so it gets its own
    # entry carrying the text rather than being flattened into a field diff.
    if "notes" in patch and patch["notes"] != before.get("notes"):
        body_text = (patch["notes"] or "").strip()
        await record(session, t.id, "note",
                     body_text.splitlines()[0] if body_text else "note cleared",
                     detail=body_text or None, actor=user)
    if "hacked" in patch and patch["hacked"] != before.get("hacked"):
        await record(session, t.id, "status",
                     "marked as compromised" if patch["hacked"]
                     else "no longer marked as compromised", actor=user)
    # The WAF three are excluded from the shared diff for the same reason
    # `notes` is, and more so. They are target-wide columns but
    # project-private conclusions: a shared target's timeline is read by
    # every project in it, so "observed_waf: none → Example Edge" would
    # publish one engagement's reading of the client's estate to another.
    # The VALUES never reach the timeline; nothing from the record's note
    # or product is copied there either.
    private = ("notes", "hacked", "observed_waf", "reachability", "waf_notes")
    if (diff := describe_changes(before, patch,
                                 tuple(k for k in patch if k not in private))):
        await record(session, t.id, "change", diff, actor=user)
    moved = [k for k in ("observed_waf", "reachability", "waf_notes")
             if k in patch and patch[k] != before.get(k)]
    if moved:
        # The target-wide summary keeps its existing behaviour: one entry
        # saying the summary moved, whether or not the target is shared,
        # because the columns themselves are target-wide and every project
        # holding the target reads the same values. It names no value and
        # no project -- an observation lifecycle entry would be a claim
        # about work, but a field of THIS row moving is a fact about the
        # row.
        code = (await session.get(Project, t.project_id)).code
        await record(session, t.id, "change", "WAF summary updated",
                     actor=user)
        await audit.record(
            session, "ui", "target.waf.summary", user=user,
            project_code=code,
            path=f"/api/targets/{code}/{t.host}",
            detail=f"{t.host} changed {', '.join(moved)}")


@router.patch("/{project}/{host}", response_model=TargetOut)
async def update_target(project: str, host: str, body: TargetUpdate,
                        _: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    t = await _find(session, project, host, follow=False)
    patch = body.model_dump(exclude_unset=True)
    # Addresses are not a column and `Target.ip_address` is read-only,
    # so they come out of the patch before the setattr loop and go
    # through `addresses.replace`. Folded into one key for the diff
    # below, because "ip_addresses: 203.0.113.9 → 203.0.113.9,
    # 203.0.113.10" is the change somebody wants to read; two near-
    # identical lines because the caller happened to send both spellings
    # is not.
    wants = patch.pop("ip_addresses", None)
    one = patch.pop("ip_address", _UNSET)
    if wants is None and one is not _UNSET:
        wants = [one] if one else []
    before = {k: getattr(t, k) for k in patch}
    for k, v in patch.items():
        setattr(t, k, v)
    if wants is not None:
        was = list(t.ip_addresses)
        added, removed, invalid = await addresses.replace(session, t, wants)
        if added or removed:
            patch["ip_addresses"] = ", ".join(t.ip_addresses) or None
            before["ip_addresses"] = ", ".join(was) or None
        if invalid:
            # Said out loud rather than silently dropped. "I pasted four
            # addresses and three arrived" is the kind of thing that is
            # only noticed weeks later, if at all.
            await record(session, t.id, "note",
                         "not recorded, not an IP address: "
                         + ", ".join(invalid), actor=user)

    await note_changes(session, t, before, patch, user)
    await session.commit()
    await broker.publish("targets", action="update", host=t.host, project=project)
    return await _one(session, t.id)


@router.delete("/{project}/{host}", response_model=DeletedOut)
async def delete_target(project: str, host: str, request: Request,
                        reason: str | None = Query(None, max_length=1000),
                        _: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Remove the target from THIS project.

    A target shared with other engagements is only taken out of this
    one -- the link goes, or if this project held it, a remaining
    member takes it over -- because deleting the row would destroy
    another engagement's services and findings from a screen that does
    not show them. Only a target in this project alone is deleted, with
    everything recorded against it: into the project's trash, or for good
    where the project keeps none (`app/trash.py`).
    """
    t = await _find(session, project, host, follow=False)
    h = t.host
    pr = await resolve_project(session, project)
    outcome = await leave(session, t, pr.id)
    if outcome != "sole":
        await session.commit()
        await broker.publish("targets", action="delete", host=h, project=project)
        return DeletedOut(kept_elsewhere=True)
    done = (await trash.delete(session, "target", {t.id: pr.id}, user=user,
                               via=trash.channel(request), reason=reason))[pr.id]
    await session.commit()
    trash.worker.wake()
    await broker.publish("targets", action="delete", host=h, project=project)
    await broker.publish("trash", action="put", project=pr.code)
    return done.out()


# ------------------------------------------------------------------ sharing
class ShareIn(BaseModel):
    #: The engagement to share it with.
    project: str
    #: Required when the two engagements' clients differ, or either has
    #: none recorded: both codes, typed, comma separated -- "ACME,FALCON".
    confirm: str = ""
    #: When the other engagement already has its OWN row for this host:
    #: fold this target into that row (services, findings, notes, web
    #: and Ghost history combined -- app/merge.py) and share the result,
    #: so both engagements end with one live row. Off, that case is a
    #: 409 and nothing changes.
    merge: bool = False


def _same_client(a: Project, b: Project) -> bool:
    """Two engagements for one client. A blank client is NOT a match:
    "we did not record who this is for" is not evidence it is the same
    customer."""
    ca = (a.client or "").strip().lower()
    cb = (b.client or "").strip().lower()
    return bool(ca) and ca == cb


async def _share_into_existing(session: AsyncSession, src: Target,
                               dst_id: int, pr: Project, other: Project,
                               user: User) -> TargetOut:
    """Share `src` with an engagement that already has its own row for
    the host, by folding `src` into that row.

    The surviving row is the OTHER engagement's -- "share ACME's
    web01 into FALCON" ends with FALCON's web01 -- and it is then a
    member of every engagement either row was in, so nobody loses sight
    of anything. `merge.plan` refuses rows whose sets of engagements
    differ (it is what keeps one client's findings out of another's
    report); here that is exactly what was confirmed above, so the sets
    are made equal first, within the same transaction, and the merge
    then runs as it would for two rows in one engagement.
    """
    dst = await session.get(Target, dst_id)
    src_in = set(await projects_of(session, src.id))
    dst_in = set(await projects_of(session, dst.id))
    for pid in src_in - dst_in:
        session.add(TargetShare(target_id=dst.id, project_id=pid,
                                shared_by_id=user.id))
    for pid in dst_in - src_in:
        session.add(TargetShare(target_id=src.id, project_id=pid,
                                shared_by_id=user.id))
    await session.flush()
    src_host, src_id = src.host, src.id
    done = await merge_mod.merge(session, src, dst, actor=user.username)
    refused = [w for w in done.warnings
               if w.startswith(("a target cannot", "these targets are"))]
    if refused:
        await session.rollback()
        raise HTTPException(409, f"could not merge: {refused[0]}")
    await record(session, dst.id, "change",
                 f"{pr.code}'s {src_host} merged in and shared with {pr.code}",
                 actor=user)
    await session.commit()
    await audit.record(session, "ui", "target.share", user=user,
                       project_code=pr.code,
                       detail=f"shared {src_host} from {pr.code} with "
                              f"{other.code} by merging target {src_id} into "
                              f"{other.code}'s target {dst.id}: "
                              f"{merge_mod.describe(done)}",
                       commit=True)
    for code in (pr.code, other.code):
        await broker.publish("targets", action="update", host=dst.host,
                             project=code)
    if done.intel_files_moved:
        await intel.publish(session, dst.id, "merge")
    return await _one(session, dst.id)
class WebOriginOut(BaseModel):
    """One web server on a target: an origin you can open."""
    url: str
    port: int | None = None
    #: The page title last seen at the root, or on any page if none.
    title: str | None = None
    status_code: int | None = None
    #: Pages recorded under this origin; 0 for a web service not crawled.
    pages: int = 0


@router.get("/{project}/{host}/web-origins", response_model=list[WebOriginOut])
async def web_origins(project: str, host: str,
                      _: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    """Every web server on this target, one per `scheme://host:port/`.

    From both sources: pages already recorded (WebAddress) and open
    services recognised as web servers that may not have been crawled
    yet. The grid's open-in-a-new-tab button uses this.
    """
    t = await _find(session, project, host)
    out: dict[str, WebOriginOut] = {}
    rows = (await session.execute(
        select(WebAddress.scheme, WebAddress.port, func.count(),
               func.max(WebAddress.status_code),
               func.max(case((WebAddress.path == "/", WebAddress.title))),
               func.max(WebAddress.title))
        .where(WebAddress.target_id == t.id)
        .group_by(WebAddress.scheme, WebAddress.port))).all()
    for scheme, port, n, status, root_title, any_title in rows:
        scheme = (scheme or "http").lower()
        default = 443 if scheme == "https" else 80
        url = (f"{scheme}://"
               f"{host_port(t.host, None if port in (None, default) else port)}/")
        out[url] = WebOriginOut(url=url, port=port or default,
                                title=root_title or any_title,
                                status_code=status, pages=int(n))
    for port, name, tunnel in (await session.execute(
            select(Service.port, Service.name, Service.tunnel)
            .where(Service.target_id == t.id, Service.state == "open",
                   web_service_clause()))).all():
        url = derive_url(t.host, port, name, tunnel)
        url = origin_of(url) if url else None
        if url and url not in out:
            out[url] = WebOriginOut(url=url, port=port)
    return sorted(out.values(), key=lambda o: (o.port or 0, o.url))


@router.post("/{project}/{host}/share", response_model=TargetOut)
async def share_target(project: str, host: str, body: ShareIn,
                       pr: Project = Depends(require_project("admin")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Make this target a member of a second engagement as well.

    **One live target, not a copy.** Services, findings, web exchanges,
    notes and Ghost results are the same row in both projects, so work
    from either side is seen by the other at once, and the host appears
    in both projects' lists and reports.

    Admin on BOTH projects: it puts this project's data in front of the
    other's members, and the other's members' work in front of this
    one's. Across clients it also needs both codes typed, because the
    rule this relaxes -- one engagement per row -- exists to keep one
    client's data out of another client's report.
    """
    t = await _find(session, project, host, follow=False)
    other = await resolve_project(session, body.project)
    if other.id == pr.id:
        raise HTTPException(422, "that is this project")
    role = await effective_role(session, user, other.id)
    if role is None:
        # Same rule as everywhere: an engagement you cannot read does
        # not exist, as far as the error is concerned.
        raise HTTPException(404, f"no project {body.project!r}")
    if ROLE_ORDER[role] < ROLE_ORDER["admin"]:
        raise HTTPException(403, f"admin required on {other.code}; you "
                                 f"have {role}")
    if await is_member(session, t, other.id):
        raise HTTPException(409, f"{t.host} is already in {other.code}")
    if not _same_client(pr, other):
        want = {pr.code.upper(), other.code.upper()}
        typed = {c.strip().upper() for c in (body.confirm or "").split(",")
                 if c.strip()}
        if typed != want:
            raise HTTPException(
                428, f"{pr.code} ({pr.client or 'no client recorded'}) and "
                     f"{other.code} ({other.client or 'no client recorded'}) "
                     f"are not recorded as the same client. Sharing puts "
                     f"{t.host} and everything recorded against it in both "
                     f"engagements' reports. Repeat with "
                     f"confirm={pr.code},{other.code} to proceed.")
    clash_id = (await session.execute(
        select(Target.id).where(in_project(other.id),
                                Target.host == t.host))).scalar()
    if clash_id is not None and not body.merge:
        # Two rows for one host in one engagement is what the unique key
        # exists to prevent. The fix is the operator's: merge or remove
        # the other row first, so nobody's findings are chosen for them.
        raise HTTPException(
            409, f"{other.code} already has its own {t.host}. Merge or "
                 f"remove that target first, or share with merge=true to "
                 f"fold this one into it; sharing would otherwise put two "
                 f"rows for one host in {other.code}.")
    if clash_id is not None:
        return await _share_into_existing(session, t, clash_id, pr, other, user)
    session.add(TargetShare(target_id=t.id, project_id=other.id,
                            shared_by_id=user.id))
    await record(session, t.id, "change",
                 f"shared with {other.code}", actor=user)
    await session.commit()
    await audit.record(session, "ui", "target.share", user=user,
                       project_code=pr.code,
                       detail=f"shared {t.host} (target {t.id}) from "
                              f"{pr.code} with {other.code}",
                       commit=True)
    for code in (pr.code, other.code):
        await broker.publish("targets", action="update", host=t.host,
                             project=code)
    return await _one(session, t.id)


@router.post("/{project}/{host}/unshare", response_model=dict)
async def unshare_target(project: str, host: str,
                         pr: Project = Depends(require_project("admin")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Take a shared target out of THIS project; the others keep it.

    Symmetric: either side may leave, and the side that held it hands
    it to a remaining member rather than taking it away. Nothing
    recorded against the host is deleted -- it stays with the projects
    that still have it. A target in this project alone is not shared,
    and removing it is a delete, which is a different button.
    """
    t = await _find(session, project, host, follow=False)
    others = [c for c in (await share_codes(session, [t.id])).get(t.id, [])
              if c != pr.code]
    outcome = await leave(session, t, pr.id)
    if outcome == "sole":
        raise HTTPException(409, f"{t.host} is not shared; it is only in "
                                 f"{pr.code}. Delete it instead if that is "
                                 f"what you mean.")
    await record(session, t.id, "change",
                 f"removed from {pr.code}; stays in {', '.join(others)}",
                 actor=user)
    await session.commit()
    await audit.record(session, "ui", "target.unshare", user=user,
                       project_code=pr.code,
                       detail=f"removed {t.host} (target {t.id}) from "
                              f"{pr.code}; it stays in {', '.join(others)}",
                       commit=True)
    for code in (pr.code, *others):
        await broker.publish("targets", action="update", host=t.host,
                             project=code)
    return {"ok": True, "host": t.host, "removed_from": pr.code,
            "remains_in": others, "outcome": outcome}


# ---------------------------------------------------------------- timeline
@router.get("/{project}/{host}/timeline", response_model=Page[EventOut])
async def target_timeline(project: str, host: str,
                          kind: str | None = Query(None, description="filter to one kind"),
                          limit: int = Query(200, le=1000), offset: int = 0,
                          _: Project = Depends(require_project("readonly")),
                          session: AsyncSession = Depends(get_session)):
    """Everything found and done to this target, newest first.

    Includes notes, field edits, scan results, NSE output, services appearing
    or changing, findings and PoCs — the engagement narrative for one asset.
    """
    t = await _find(session, project, host)
    stmt = select(Event).where(Event.target_id == t.id)
    if kind:
        stmt = stmt.where(Event.kind == kind)
    total = int((await session.execute(
        select(func.count()).select_from(stmt.subquery()))).scalar_one())
    rows = (await session.execute(
        stmt.order_by(Event.at.desc(), Event.id.desc())
            .limit(limit).offset(offset))).scalars().all()
    items = [EventOut.model_validate(r) for r in rows]
    for item in items:
        item.summary, item.detail = logbook.shown_event(item.summary, item.detail)
    return Page[EventOut](items=items,
                          total=total, limit=limit, offset=offset)


@router.post("/{project}/{host}/timeline", response_model=EventOut, status_code=201)
async def add_timeline_note(project: str, host: str, body: EventCreate,
                            _: Project = Depends(require_project("user")),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """Add an entry by hand — a note, or a record of something done offline.

    Only `note` and `scan` may be written this way. The rest are produced by
    the code that actually performed the change, and letting them be forged
    by hand would make the timeline unreliable as a record of what happened.
    """
    if body.kind not in ("note", "scan"):
        raise HTTPException(
            422, f"{body.kind!r} entries are recorded automatically; "
                 f"you can add 'note' or 'scan'")
    t = await _find(session, project, host)
    ev = await record(session, t.id, body.kind, body.summary,
                      detail=body.detail, actor=user, source=body.source)
    await session.commit()
    await session.refresh(ev)
    await broker.publish("targets", action="timeline", host=t.host, project=project)
    return EventOut.model_validate(ev)


class DnsRecordOut(BaseModel):
    rtype: str
    name: str
    value: str
    ttl: int | None = None
    first_seen: datetime
    last_seen: datetime


@router.get("/{project}/{host}/dns", response_model=list[DnsRecordOut])
async def dns_records(project: str, host: str,
                      _: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    """Every DNS record seen at this target's name: A through URI, SOA,
    CAA, HTTPS/SVCB, DNSSEC, and TXT at _dmarc. From `nslookup` tasks;
    see app/dnsrecords.py. Empty until a lookup has run."""
    from .. import dnsrecords
    t = await _find(session, project, host)
    return [DnsRecordOut(rtype=r.rtype, name=r.name, value=r.value, ttl=r.ttl,
                         first_seen=r.first_seen, last_seen=r.last_seen)
            for r in await dnsrecords.for_target(session, t.id)]
