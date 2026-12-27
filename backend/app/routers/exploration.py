"""The exploration graph: what was looked at, what was not, and why.

The lineage nodes are written at the choke points in `app/lineage.py`;
this reads them back. The first slice serves one endpoint -- the coverage
ledger -- which answers the question the asset graph and findings cannot
on their own: of the hosts this engagement is allowed to touch, which
have been looked at and which are still dark.

**Scoped exactly like `routers/explore.py`.** The `_scope` helper below
is that module's verbatim -- `visible_project_ids` + `resolve_project`,
and reads are filtered through `in_projects`. An unscoped read here would
enumerate one engagement's reasoning and coverage into another, the same
sideways-enumeration risk `explore.py` calls out. The ledger is computed,
never stored, the same discipline as the Targets grid's vuln counts.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import distinct, func, or_, select
from sqlalchemy.dialects.postgresql import INT4MULTIRANGE, insert
from sqlalchemy.ext.asyncio import AsyncSession

from .. import lineage, redact
from ..db import get_session
from ..models import (
    LOGBOOK_OUTCOMES,
    ExplorationAnchor,
    ExplorationEdge,
    ExplorationNode,
    FindingSweep,
    IntelFile,
    LogbookEntry,
    PortScanCoverage,
    Project,
    Service,
    Target,
    User,
    Vuln,
    WebAddress,
)
from ..schemas import (
    AnchorOut,
    CoverageOut,
    CoverageRow,
    EdgeOut,
    FrontierAsset,
    FrontierFact,
    FrontierIntent,
    FrontierOut,
    LineageOut,
    NodeOut,
)
from ..scopegate import index_for
from ..security import get_current_user, require_project, visible_project_ids
from ..targetshare import in_projects
from .projects import resolve_project

router = APIRouter(prefix="/api/exploration", tags=["exploration"])

#: Bound the rows returned, not the denominator or whole-project totals.
COVERAGE_CAP = 10000

#: The most nodes one lineage view pulls. The graph is read per host or
#: per run, not estate-wide, so this bounds a page, not the whole graph.
LINEAGE_CAP = 2000

#: Edge types that CONCLUDE an intent -- a fact derived from it, or a
#: finding it yielded/proved. An intent with none of these outgoing is
#: still open: started, not concluded (design 7).
_CONCLUDING_EDGES = ("derived_from", "yields", "proves")

async def _scope(session: AsyncSession, user: User, project: str | None):
    """-> list of project ids to restrict to, or None for 'everything visible'.

    Verbatim from `routers/explore.py`: the one ACL both reads share.
    """
    vis = await visible_project_ids(session, user)
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        return [pr.id]
    return vis


async def _in_scope_targets(session: AsyncSession, pids: list[int],
                            pid: int) -> list[Target]:
    """The in-scope targets of a project: those the scope document allows.

    Shared by the coverage ledger and the frontier so both compute their
    denominator exactly one way -- the scope document, never the raw
    target list.
    """
    targets = (await session.execute(
        select(Target).where(in_projects(pids)))).scalars().all()
    idx = await index_for(session, pid)
    return [t for t in targets
            if idx.check(t.host, [a.address for a in t.addresses]).allowed]


@router.get("/coverage", response_model=CoverageOut)
async def coverage(
    project: str = Query(..., description="the engagement to compute coverage for"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """The tested/untested ledger over a project's in-scope hosts.

    The scope document supplies the denominator; recorded logbook attempts,
    scanner sweeps and actual port ranges supply the evidence. A plan, a
    dispatch fact or a finding on its own does not prove a test took place.
    """
    pids = await _scope(session, user, project)
    # `project` is required, so `_scope` resolved exactly one id (and
    # enforced visibility). A belt-and-braces guard, never reached in
    # practice, keeps the type honest for the queries below.
    if not pids:
        raise HTTPException(404, f"no project {project!r}")
    pid = pids[0]

    in_scope = await _in_scope_targets(session, pids, pid)
    ids = [t.id for t in in_scope]
    host_of = {t.id: t.host for t in in_scope}

    # --- lineage rollup: per target, by node type ----------------------
    # Count DISTINCT nodes, not anchors: a node may touch a host at
    # several endpoints, and that is one fact, not several.
    facts: dict[int, int] = {}
    intents: dict[int, int] = {}
    findings: dict[int, int] = {}
    last_fact: dict[int, datetime] = {}
    if ids:
        rows = (await session.execute(
            select(ExplorationAnchor.target_id, ExplorationNode.node_type,
                   func.count(distinct(ExplorationNode.id)),
                   func.max(ExplorationNode.created_at))
            .join(ExplorationNode, ExplorationNode.id == ExplorationAnchor.node_id)
            .where(ExplorationAnchor.project_id == pid, ExplorationNode.project_id == pid,
                   ExplorationAnchor.target_id.in_(ids))
            .group_by(ExplorationAnchor.target_id, ExplorationNode.node_type))).all()
        for tid, ntype, n, last in rows:
            n = int(n or 0)
            if ntype == "fact":
                facts[tid] = facts.get(tid, 0) + n
                if last is not None and (tid not in last_fact
                                         or last > last_fact[tid]):
                    last_fact[tid] = last
            elif ntype in ("intent", "goal"):
                intents[tid] = intents.get(tid, 0) + n

    # Project-local attempts and sweeps keep their provenance. Port scans
    # and findings belong to the target, including when it is shared in.
    logs = {}
    sweeps = {}
    ports: dict[int, dict[str, int]] = {}
    scan_dates: dict[int, datetime] = {}
    intel: dict[int, int] = {}
    services: dict[int, int] = {}
    web: dict[int, tuple[int, int]] = {}
    if ids:
        logged = (await session.execute(select(
            LogbookEntry.target_id, func.count().label("attempts"),
            func.sum(LogbookEntry.hands_on_minutes).label("hands_on_minutes"),
            func.count(LogbookEntry.hands_on_minutes).label("timed_attempts"),
            func.max(LogbookEntry.created_at).label("last"),
            func.array_agg(distinct(LogbookEntry.technique)).filter(
                LogbookEntry.technique.is_not(None)).label("techniques"),
            *(func.count().filter(LogbookEntry.outcome == outcome).label(outcome)
              for outcome in LOGBOOK_OUTCOMES),
        ).where(LogbookEntry.project_id == pid, LogbookEntry.target_id.in_(ids))
         .group_by(LogbookEntry.target_id))).mappings().all()
        logs = {r["target_id"]: r for r in logged}
        sweeps = {tid: (sorted(scanners), last) for tid, scanners, last in
                  (await session.execute(select(
                      FindingSweep.target_id, func.array_agg(FindingSweep.scanner),
                      func.max(FindingSweep.at),
                  ).where(FindingSweep.project_id == pid, FindingSweep.target_id.in_(ids))
                   .group_by(FindingSweep.target_id))).all()}
        # Union ranges in Postgres before transferring them. Repeated scans
        # or stronger techniques over the same ports must not inflate breadth.
        ranges = func.range_agg(func.int4range(
            PortScanCoverage.port_lo, PortScanCoverage.port_hi, "[]"),
            type_=INT4MULTIRANGE)
        for tid, proto, covered, last in (await session.execute(select(
            PortScanCoverage.target_id, PortScanCoverage.protocol, ranges,
            func.max(PortScanCoverage.scanned_at),
        ).where(PortScanCoverage.target_id.in_(ids))
         .group_by(PortScanCoverage.target_id, PortScanCoverage.protocol))).all():
            ports.setdefault(tid, {})[proto] = sum(r.upper - r.lower for r in covered)
            if last is not None and (tid not in scan_dates or last > scan_dates[tid]):
                scan_dates[tid] = last
        findings = dict((await session.execute(select(Vuln.target_id, func.count())
                            .where(Vuln.target_id.in_(ids))
                            .group_by(Vuln.target_id))).all())
        # These are the same target-wide records visible in Intel, Services
        # and Web. A virtual README, an empty note and a URL-only row are not
        # evidence of authored intel or captured traffic, respectively.
        intel = dict((await session.execute(select(IntelFile.target_id, func.count())
            .where(IntelFile.target_id.in_(ids), IntelFile.deleted_at.is_(None),
                   IntelFile.body.op("~")(r"[^[:space:]]"))
            .group_by(IntelFile.target_id))).all())
        services = dict((await session.execute(select(Service.target_id, func.count())
            .where(Service.target_id.in_(ids), Service.state == "open")
            .group_by(Service.target_id))).all())
        has_capture = or_(WebAddress.request.is_not(None), WebAddress.response.is_not(None),
                          WebAddress.request_enc.is_not(None), WebAddress.response_enc.is_not(None))
        web = {tid: (urls, captures) for tid, urls, captures in (await session.execute(
            select(WebAddress.target_id, func.count(distinct(WebAddress.url_hash)),
                   func.count().filter(has_capture)).where(WebAddress.target_id.in_(ids))
            .group_by(WebAddress.target_id))).all()}

    def state_of(tid: int) -> str:
        if findings.get(tid, 0) > 0:
            return "findings"
        log = logs.get(tid)
        if (log and (log["success"] or log["failure"])) or tid in sweeps:
            return "clean"
        if log or tid in ports:
            return "unscanned"
        if facts.get(tid, 0) or intents.get(tid, 0):
            return "planned"
        return "untouched"

    out_rows: list[CoverageRow] = []
    tested = 0
    for tid in ids:
        st = state_of(tid)
        log = logs.get(tid)
        scanners, last_sweep = sweeps.get(tid, ([], None))
        last_attempt = log["last"] if log else None
        last_scan = scan_dates.get(tid)
        last_test = max((t for t in (last_attempt, last_sweep, last_scan) if t is not None),
                        default=None)
        if last_test is not None:
            tested += 1
        lf = last_fact.get(tid)
        out_rows.append(CoverageRow(
            host=host_of[tid], state=st,
            intents=intents.get(tid, 0), facts=facts.get(tid, 0),
            findings=findings.get(tid, 0),
            attempts=log["attempts"] if log else 0,
            hands_on_minutes=log["hands_on_minutes"] if log else None,
            timed_attempts=log["timed_attempts"] if log else 0,
            intel_files=intel.get(tid, 0), http_captures=web.get(tid, (0, 0))[1],
            open_services=services.get(tid, 0), known_urls=web.get(tid, (0, 0))[0],
            outcomes={o: log[o] if log else 0 for o in LOGBOOK_OUTCOMES},
            techniques=sorted(log["techniques"] or []) if log else [],
            sweep_scanners=scanners,
            tcp_ports=ports.get(tid, {}).get("tcp", 0),
            udp_ports=ports.get(tid, {}).get("udp", 0),
            last_attempt_at=last_attempt, last_sweep_at=last_sweep,
            last_scan_at=last_scan, last_test_at=last_test,
            last_fact_at=lf.isoformat() if lf is not None else None))

    out_rows.sort(key=lambda r: (-r.attempts, r.last_test_at is None, r.host))
    truncated = len(out_rows) > COVERAGE_CAP
    return CoverageOut(
        total_in_scope=len(ids), tested=tested, untested=len(ids) - tested,
        with_attempts=len(logs),
        open_services=sum(services.values()), known_urls=sum(n for n, _ in web.values()),
        rows=out_rows[:COVERAGE_CAP], truncated=truncated)


@router.get("/frontier", response_model=FrontierOut)
async def frontier(
    project: str = Query(..., description="the engagement to rank next moves for"),
    limit: int = Query(50, ge=1, le=500,
                       description="max rows per list"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """What is unexplored, or worth doing next -- the planner's read model.

    Three ranked lists over the same anchor/edge joins the coverage ledger
    uses, so feat-06 needs no new storage:

    * `open_intents` -- intents with no `derived_from`/`yields`/`proves`
      edge under them (started, not concluded), oldest first.
    * `untested_assets` -- in-scope hosts with no fact or finding anchor
      (never explored), the genuinely dark before the merely unprobed.
    * `stale_facts` -- hosts whose only attempts were inconclusive
      (attempted, never concluded), stalest first.

    Scoped exactly like `coverage` -- `_scope` enforces the one project a
    caller may see, so a frontier never leaks one engagement's next moves
    into another.
    """
    pids = await _scope(session, user, project)
    if not pids:
        raise HTTPException(404, f"no project {project!r}")
    pid = pids[0]

    in_scope = await _in_scope_targets(session, pids, pid)
    host_of = {t.id: t.host for t in in_scope}
    ids = list(host_of)

    # --- per-target anchor rollup (facts / findings / intents / stale) ---
    facts: dict[int, int] = {}
    facts_conclusive: dict[int, int] = {}
    inconclusive: dict[int, int] = {}
    findings: dict[int, int] = {}
    intents_at: dict[int, int] = {}
    last_fact: dict[int, object] = {}
    if ids:
        rows = (await session.execute(
            select(ExplorationAnchor.target_id, ExplorationNode.node_type,
                   ExplorationNode.outcome,
                   func.count(distinct(ExplorationNode.id)),
                   func.max(ExplorationNode.created_at))
            .join(ExplorationNode, ExplorationNode.id == ExplorationAnchor.node_id)
            .where(ExplorationAnchor.project_id == pid,
                   ExplorationAnchor.target_id.in_(ids))
            .group_by(ExplorationAnchor.target_id, ExplorationNode.node_type,
                      ExplorationNode.outcome))).all()
        for tid, ntype, outcome, n, last in rows:
            n = int(n or 0)
            if ntype == "fact":
                facts[tid] = facts.get(tid, 0) + n
                if outcome == "inconclusive":
                    inconclusive[tid] = inconclusive.get(tid, 0) + n
                else:
                    facts_conclusive[tid] = facts_conclusive.get(tid, 0) + n
                if last is not None and (tid not in last_fact
                                         or last > last_fact[tid]):
                    last_fact[tid] = last
            elif ntype == "finding":
                findings[tid] = findings.get(tid, 0) + n
            elif ntype in ("intent", "goal"):
                intents_at[tid] = intents_at.get(tid, 0) + n

    scanned: set[int] = set()
    if ids:
        swept = {tid for (tid,) in (await session.execute(
            select(distinct(FindingSweep.target_id)).where(
                FindingSweep.project_id == pid,
                FindingSweep.target_id.in_(ids)))).all()}
        ports = {tid for (tid,) in (await session.execute(
            select(distinct(PortScanCoverage.target_id)).where(
                PortScanCoverage.target_id.in_(ids)))).all()}
        scanned = swept | ports

    # untested: no fact AND no finding anchor -- never actually probed.
    untested: list[FrontierAsset] = []
    for tid in ids:
        if facts.get(tid, 0) == 0 and findings.get(tid, 0) == 0:
            sc = tid in scanned
            untested.append(FrontierAsset(
                host=host_of[tid], target_id=tid,
                intents=intents_at.get(tid, 0), scanned=sc,
                reason="scanned, not probed" if sc else "never explored"))
    # The genuinely dark (no intent, no scan) before the merely unprobed,
    # then host order -- a stable sort the planner can page.
    untested.sort(key=lambda a: (a.scanned or a.intents > 0, a.host))
    untested_total = len(untested)

    # stale: only inconclusive facts, nothing conclusive and no finding.
    stale: list[FrontierFact] = []
    for tid in ids:
        if (inconclusive.get(tid, 0) > 0
                and facts_conclusive.get(tid, 0) == 0
                and findings.get(tid, 0) == 0):
            lf = last_fact.get(tid)
            stale.append(FrontierFact(
                host=host_of[tid], target_id=tid,
                inconclusive_facts=inconclusive.get(tid, 0),
                last_fact_at=lf.isoformat() if lf is not None else None))
    # Stalest first (oldest attempt), then most inconclusive attempts.
    stale.sort(key=lambda f: (f.last_fact_at or "",
                              -f.inconclusive_facts, f.host))
    stale_total = len(stale)

    # --- open intents: intent nodes with nothing concluded under them ----
    intent_rows = (await session.execute(
        select(ExplorationNode)
        .where(ExplorationNode.project_id == pid,
               ExplorationNode.node_type == "intent")
        .order_by(ExplorationNode.created_at.asc(),
                  ExplorationNode.id.asc()))).scalars().all()
    intent_ids = [n.id for n in intent_rows]
    concluded: set[int] = set()
    goal_of: dict[int, int] = {}
    host_at: dict[int, str] = {}
    target_at: dict[int, int] = {}
    if intent_ids:
        concluded = {sid for (sid,) in (await session.execute(
            select(distinct(ExplorationEdge.src_id)).where(
                ExplorationEdge.project_id == pid,
                ExplorationEdge.src_id.in_(intent_ids),
                ExplorationEdge.edge_type.in_(_CONCLUDING_EDGES)))).all()}
        # The goal that spawned each intent (spawns points INTO the intent).
        for dst, src in (await session.execute(
                select(ExplorationEdge.dst_id, ExplorationEdge.src_id).where(
                    ExplorationEdge.project_id == pid,
                    ExplorationEdge.dst_id.in_(intent_ids),
                    ExplorationEdge.edge_type == "spawns"))).all():
            goal_of.setdefault(dst, src)
        # The host each intent is anchored to, if any (first by target).
        for nid, host, tid in (await session.execute(
                select(ExplorationAnchor.node_id, Target.host, Target.id)
                .join(Target, Target.id == ExplorationAnchor.target_id)
                .where(ExplorationAnchor.node_id.in_(intent_ids)))).all():
            host_at.setdefault(nid, host)
            target_at.setdefault(nid, tid)
    goal_titles: dict[int, str] = {}
    want = set(goal_of.values())
    if want:
        goal_titles = dict((await session.execute(
            select(ExplorationNode.id, ExplorationNode.title).where(
                ExplorationNode.id.in_(want)))).all())

    now = datetime.now(UTC)
    open_intents: list[FrontierIntent] = []
    for n in intent_rows:
        if n.id in concluded:
            continue
        created = n.created_at
        age = 0.0
        if created is not None:
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            age = max(0.0, (now - created).total_seconds() / 3600.0)
        gsrc = goal_of.get(n.id)
        open_intents.append(FrontierIntent(
            node_id=n.id, title=n.title, session_id=n.session_id,
            host=host_at.get(n.id), target_id=target_at.get(n.id),
            goal_title=goal_titles.get(gsrc) if gsrc is not None else None,
            created_at=created.isoformat() if created is not None else None,
            age_hours=round(age, 3)))
    open_total = len(open_intents)
    # Oldest unfinished intent first -- the planner pops the stalest move.
    open_intents.sort(key=lambda i: (i.created_at or "", i.node_id))

    truncated = (open_total > limit or untested_total > limit
                 or stale_total > limit)
    return FrontierOut(
        project=project, generated_at=now.isoformat(),
        open_intents=open_intents[:limit],
        untested_assets=untested[:limit],
        stale_facts=stale[:limit],
        counts={"open_intents": open_total, "untested_assets": untested_total,
                "stale_facts": stale_total},
        truncated=truncated)


async def _auto_keys(session: AsyncSession, nodes) -> dict[int, str]:
    """node id -> the key of the automatic log book entry it mirrors.

    A deleted entry no longer says what it was, so it is taken for the kind
    whose URL is withheld."""
    mirrored = {n.id: n.logbook_id for n in nodes if n.logbook_id}
    found = dict((await session.execute(
        select(LogbookEntry.id, LogbookEntry.auto_key).where(
            LogbookEntry.id.in_(set(mirrored.values()))))).all())
    return {node: (found[entry] or "") if entry in found else "poc-task:deleted"
            for node, entry in mirrored.items()}


@router.get("/lineage", response_model=LineageOut)
async def lineage_graph(
    project: str = Query(..., description="the engagement to read the graph in"),
    host: str | None = Query(None, description="restrict to one host's nodes"),
    session_id: Annotated[list[int] | None, Query(
        description="restrict to these runs, by AI thread")] = None,
    limit: int = Query(LINEAGE_CAP, ge=1, le=LINEAGE_CAP),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """The exploration graph for one host or one run: nodes, their typed
    edges, and the assets they anchor to.

    The lean graph view reads this. Scoped exactly like `coverage`; the
    optional `host` and `session_id` narrow it to a readable slice (the
    whole-project graph is what `frontier`/`coverage` summarise instead).
    """
    pids = await _scope(session, user, project)
    if not pids:
        raise HTTPException(404, f"no project {project!r}")
    pid = pids[0]

    node_q = select(ExplorationNode).where(ExplorationNode.project_id == pid)
    if session_id is not None:
        node_q = node_q.where(ExplorationNode.session_id.in_(session_id))
    if host:
        # Resolve the host within this project's in-scope targets, then
        # keep only nodes anchored to it. An unknown host yields an empty
        # graph, not an error -- it may simply have no lineage yet.
        tid = (await session.execute(
            select(Target.id).where(in_projects(pids),
                                    Target.host == host))).scalar_one_or_none()
        if tid is None:
            return LineageOut(nodes=[], edges=[], anchors=[], truncated=False)
        anchored = select(distinct(ExplorationAnchor.node_id)).where(
            ExplorationAnchor.project_id == pid,
            ExplorationAnchor.target_id == tid)
        node_q = node_q.where(ExplorationNode.id.in_(anchored))

    nodes = (await session.execute(
        node_q.order_by(ExplorationNode.created_at.asc(),
                        ExplorationNode.id.asc())
        .limit(limit + 1))).scalars().all()
    truncated = len(nodes) > limit
    nodes = nodes[:limit]
    node_ids = [n.id for n in nodes]

    anchors, shown = await _shown(session, nodes)
    edges: list[EdgeOut] = []
    if node_ids:
        edge_rows = (await session.execute(
            select(ExplorationEdge).where(
                ExplorationEdge.project_id == pid,
                ExplorationEdge.src_id.in_(node_ids),
                ExplorationEdge.dst_id.in_(node_ids)))).scalars().all()
        edges = [EdgeOut.model_validate(e) for e in edge_rows]
    return LineageOut(
        nodes=shown,
        edges=edges, anchors=anchors, truncated=truncated)


async def _shown(session: AsyncSession, nodes) -> tuple[list[AnchorOut], list[NodeOut]]:
    """Nodes and their assets as a person or a model may see them."""
    anchors: list[AnchorOut] = []
    if nodes:
        anchor_rows = (await session.execute(
            select(ExplorationAnchor, Target.host)
            .join(Target, Target.id == ExplorationAnchor.target_id)
            .where(ExplorationAnchor.node_id.in_([n.id for n in nodes])))).all()
        anchors = [AnchorOut(id=a.id, node_id=a.node_id, target_id=a.target_id,
                             host=h, service_id=a.service_id, web_id=a.web_id,
                             endpoint=a.endpoint) for a, h in anchor_rows]
        # Older proof and replay runs copied their URL onto the graph.
        keys = await _auto_keys(session, nodes)
        for anchor in anchors:
            key = keys.get(anchor.node_id, "")
            if anchor.endpoint and key.startswith("poc-task:"):
                anchor.endpoint = None
            elif anchor.endpoint and key.startswith("replay-task:"):
                anchor.endpoint = redact.cut_urls(anchor.endpoint)
    shown = [NodeOut.model_validate(n) for n in nodes]
    for node in shown:
        node.title = redact.replayed(node.title)
    return anchors, shown


#: The most links one step is shown with.
LINKS = 200


@router.get("/nodes/{node_id}")
async def node_detail(
    node_id: int,
    project: str = Query(..., description="the engagement to read the graph in"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """One step of the graph, the assets it touched, and what it is linked to
    in each direction. The log book entry or finding it stands for is named by
    id, and read with its own tool."""
    pids = await _scope(session, user, project)
    node = await session.get(ExplorationNode, node_id)
    if not pids or node is None or node.project_id != pids[0]:
        raise HTTPException(404, f"no step {node_id} in {project}")
    edges = (await session.execute(
        select(ExplorationEdge).where(
            ExplorationEdge.project_id == node.project_id,
            or_(ExplorationEdge.src_id == node_id, ExplorationEdge.dst_id == node_id))
        .order_by(ExplorationEdge.id).limit(LINKS + 1))).scalars().all()
    truncated = len(edges) > LINKS
    edges = edges[:LINKS]
    others = {e.dst_id if e.src_id == node_id else e.src_id for e in edges}
    near = (await session.execute(
        select(ExplorationNode).where(ExplorationNode.id.in_(others)))).scalars().all()
    anchors, shown = await _shown(session, [node, *near])
    by_id = {n.id: n for n in shown}

    def linked(edge, other: int) -> dict:
        n = by_id[other]
        return {"edge": edge.edge_type, "id": n.id, "node_type": n.node_type,
                "title": n.title, "outcome": n.outcome}

    return {"node": by_id[node_id],
            "assets": [a for a in anchors if a.node_id == node_id],
            "from": [linked(e, e.src_id) for e in edges if e.dst_id == node_id],
            "to": [linked(e, e.dst_id) for e in edges if e.src_id == node_id],
            "truncated": truncated}


class StepIn(BaseModel):
    kind: Literal["goal", "intent"]
    title: str = Field(min_length=1, max_length=1000)
    detail: str = Field(default="", max_length=20_000)
    host: str = Field(default="", max_length=255)
    parent_id: int | None = Field(default=None, ge=1, lt=2**31)
    edge: Literal["spawns", "derived_from", "yields", "proves", "refutes"] = "spawns"


@router.post("/steps", status_code=201)
async def add_step(body: StepIn, request: Request,
                   pr: Project = Depends(require_project("user")),
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Record a goal, or something worth trying next. Facts and findings come
    from the log book and the findings themselves."""
    anchors = []
    if body.host:
        tid = (await session.execute(select(Target.id).where(
            in_projects([pr.id]), Target.host == body.host.strip().lower()))
        ).scalars().first()
        if tid is None:
            raise HTTPException(404, f"no target {body.host!r} in {pr.code}")
        anchors.append({"target_id": tid})
    if body.parent_id is not None and not await lineage.in_project(
            session, pr.id, [body.parent_id]):
        raise HTTPException(404, f"no step {body.parent_id} in {pr.code}")
    key = getattr(request.state, "api_key_name", None)
    node = await lineage.emit(
        session, pr.id, node_type=body.kind, title=body.title, detail=body.detail or None,
        source="mcp" if key else "manual", actor=f"{user.username} ({key})" if key
        else user.username, anchors=anchors,
        edges=[(body.parent_id, body.edge)] if body.parent_id is not None else [])
    if node is None:
        raise HTTPException(409, "the step was not written")
    await session.commit()
    return {"ok": True, "id": node.id, "kind": body.kind, "title": node.title,
            "host": body.host or None, "linked_from": body.parent_id}


class LinkIn(BaseModel):
    from_id: int = Field(ge=1, lt=2**31)
    to_id: int = Field(ge=1, lt=2**31)
    edge: Literal["spawns", "derived_from", "yields", "proves", "refutes"]


@router.post("/links")
async def link_steps(body: LinkIn,
                     pr: Project = Depends(require_project("user")),
                     session: AsyncSession = Depends(get_session)):
    """Link two steps that exist: what an idea led to, and what a fact proves.
    An idea with nothing concluded under it stays on the list of what to try."""
    if body.from_id == body.to_id:
        raise HTTPException(422, "a step cannot be linked to itself")
    if not await lineage.in_project(session, pr.id, [body.from_id, body.to_id]):
        raise HTTPException(404, f"no such pair of steps in {pr.code}")
    made = (await session.execute(
        insert(ExplorationEdge).values(
            project_id=pr.id, src_id=body.from_id, dst_id=body.to_id,
            edge_type=body.edge, created_at=datetime.now(UTC))
        .on_conflict_do_nothing(constraint="uq_expl_edge")
        .returning(ExplorationEdge.id))).scalar_one_or_none()
    await session.commit()
    return {"ok": True, "from_id": body.from_id, "to_id": body.to_id, "edge": body.edge,
            "already_linked": made is None}
