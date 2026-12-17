"""The exploration graph, read side: the coverage ledger.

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

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import (
    ExplorationAnchor,
    ExplorationEdge,
    ExplorationNode,
    FindingSweep,
    PortScanCoverage,
    Target,
    User,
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
from ..security import get_current_user, visible_project_ids
from ..targetshare import in_projects
from .projects import resolve_project

router = APIRouter(prefix="/api/exploration", tags=["exploration"])

#: A sane ceiling on one ledger. A large engagement is thousands of
#: hosts, not tens of thousands, and the one query stays bounded.
COVERAGE_CAP = 10000

#: The most nodes one lineage view pulls. The graph is read per host or
#: per run, not estate-wide, so this bounds a page, not the whole graph.
LINEAGE_CAP = 2000

#: Edge types that CONCLUDE an intent -- a fact derived from it, or a
#: finding it yielded/proved. An intent with none of these outgoing is
#: still open: started, not concluded (design 7).
_CONCLUDING_EDGES = ("derived_from", "yields", "proves")

#: Default ordering: the dark and the dangerous first. Lower sorts higher.
_STATE_RANK = {"findings": 0, "unscanned": 1, "untouched": 2, "clean": 3}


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

    The denominator is the SCOPE document, not the target list: a host is
    in-scope iff `app/scope.py` says so (via `index_for`), so this does
    not invent a second definition of "in scope". Each in-scope host is
    then rolled up from its lineage anchors, folding in the two existing
    "was it looked at" tables (`FindingSweep`, `PortScanCoverage`) so a
    host scanned before this feature shipped does not read as untouched.
    """
    pids = await _scope(session, user, project)
    # `project` is required, so `_scope` resolved exactly one id (and
    # enforced visibility). A belt-and-braces guard, never reached in
    # practice, keeps the type honest for the queries below.
    if not pids:
        raise HTTPException(404, f"no project {project!r}")
    pid = pids[0]

    # Every target this project holds or has shared in, with its
    # addresses (selectin-loaded), so the scope check can read them.
    targets = (await session.execute(
        select(Target).where(in_projects(pids)))).scalars().all()

    # The scope document, as the one authority on the denominator.
    idx = await index_for(session, pid)
    in_scope: list[Target] = [
        t for t in targets
        if idx.check(t.host, [a.address for a in t.addresses]).allowed]
    ids = [t.id for t in in_scope]
    host_of = {t.id: t.host for t in in_scope}

    # --- lineage rollup: per target, by node type and outcome ----------
    # Count DISTINCT nodes, not anchors: a node may touch a host at
    # several endpoints, and that is one fact, not several.
    facts: dict[int, int] = {}
    facts_conclusive: dict[int, int] = {}
    intents: dict[int, int] = {}
    findings: dict[int, int] = {}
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
                # `inconclusive` is "ran and proved nothing" -- attempted,
                # not concluded. Anything else counts as a conclusion.
                if outcome != "inconclusive":
                    facts_conclusive[tid] = facts_conclusive.get(tid, 0) + n
                if last is not None and (tid not in last_fact
                                         or last > last_fact[tid]):
                    last_fact[tid] = last
            elif ntype == "finding":
                findings[tid] = findings.get(tid, 0) + n
            elif ntype in ("intent", "goal"):
                intents[tid] = intents.get(tid, 0) + n

    # --- the two pre-feature "was it looked at" tables -----------------
    swept: set[int] = set()
    scanned: set[int] = set()
    if ids:
        swept = {tid for (tid,) in (await session.execute(
            select(distinct(FindingSweep.target_id)).where(
                FindingSweep.project_id == pid,
                FindingSweep.target_id.in_(ids)))).all()}
        # PortScanCoverage has no project_id -- it is keyed by target --
        # so it is narrowed by the in-scope target set alone.
        scanned = {tid for (tid,) in (await session.execute(
            select(distinct(PortScanCoverage.target_id)).where(
                PortScanCoverage.target_id.in_(ids)))).all()}

    def state_of(tid: int) -> str:
        if findings.get(tid, 0) > 0:
            return "findings"
        if facts_conclusive.get(tid, 0) > 0 or tid in swept:
            return "clean"
        if (facts.get(tid, 0) > 0 or intents.get(tid, 0) > 0
                or tid in scanned):
            # Facts exist but none conclusive, or an intent with no fact
            # yet, or ports scanned but no finding sweep: attempted, not
            # concluded.
            return "unscanned"
        return "untouched"

    out_rows: list[CoverageRow] = []
    tested = 0
    for tid in ids:
        st = state_of(tid)
        if st != "untouched":
            tested += 1
        lf = last_fact.get(tid)
        out_rows.append(CoverageRow(
            host=host_of[tid], state=st,
            intents=intents.get(tid, 0), facts=facts.get(tid, 0),
            findings=findings.get(tid, 0),
            last_fact_at=lf.isoformat() if lf is not None else None))

    out_rows.sort(key=lambda r: (_STATE_RANK.get(r.state, 9),
                                 -r.findings, r.host))
    truncated = len(out_rows) > COVERAGE_CAP
    return CoverageOut(
        total_in_scope=len(ids), tested=tested, untested=len(ids) - tested,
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


@router.get("/lineage", response_model=LineageOut)
async def lineage_graph(
    project: str = Query(..., description="the engagement to read the graph in"),
    host: str | None = Query(None, description="restrict to one host's nodes"),
    session_id: int | None = Query(None, description="restrict to one run"),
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
        node_q = node_q.where(ExplorationNode.session_id == session_id)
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

    edges: list[EdgeOut] = []
    anchors: list[AnchorOut] = []
    if node_ids:
        edge_rows = (await session.execute(
            select(ExplorationEdge).where(
                ExplorationEdge.project_id == pid,
                ExplorationEdge.src_id.in_(node_ids),
                ExplorationEdge.dst_id.in_(node_ids)))).scalars().all()
        edges = [EdgeOut.model_validate(e) for e in edge_rows]
        anchor_rows = (await session.execute(
            select(ExplorationAnchor, Target.host)
            .join(Target, Target.id == ExplorationAnchor.target_id)
            .where(ExplorationAnchor.node_id.in_(node_ids)))).all()
        anchors = [AnchorOut(id=a.id, node_id=a.node_id, target_id=a.target_id,
                             host=h, service_id=a.service_id, web_id=a.web_id,
                             endpoint=a.endpoint) for a, h in anchor_rows]

    return LineageOut(
        nodes=[NodeOut.model_validate(n) for n in nodes],
        edges=edges, anchors=anchors, truncated=truncated)
