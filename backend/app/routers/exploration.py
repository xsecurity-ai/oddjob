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

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import (
    ExplorationAnchor,
    ExplorationNode,
    FindingSweep,
    PortScanCoverage,
    Target,
    User,
)
from ..schemas import CoverageOut, CoverageRow
from ..scopegate import index_for
from ..security import get_current_user, visible_project_ids
from ..targetshare import in_projects
from .projects import resolve_project

router = APIRouter(prefix="/api/exploration", tags=["exploration"])

#: A sane ceiling on one ledger. A large engagement is thousands of
#: hosts, not tens of thousands, and the one query stays bounded.
COVERAGE_CAP = 10000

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
