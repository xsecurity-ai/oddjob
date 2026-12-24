"""Vulns and PoCs.

Supporting tables: they exist because the Targets grid shows live counts of
them. Full CRUD so the API is complete and bulk import has somewhere to land.
"""
from __future__ import annotations

import contextlib
import json
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import (
    assetfetch,
    assetwork,
    audit,
    lifecycle,
    lineage,
    manifest,
    pocscript,
    pocwork,
    secretcrypto,
    secretdetector,
    secretvalidate,
    slack,
    timeline,
    trafficcrypto,
    traps,
    verification,
)
from ..db import get_session
from ..events import broker
from ..filtering import apply_filters
from ..hosts import normalise_host, url_args
from ..intel_guide import FINDING_OR_INTEL
from ..models import (
    POE_LEVELS,
    ROLE_ORDER,
    SEVERITIES,
    TRIAGE_STATES,
    VERIFICATION_STATES,
    Agent,
    AgentTask,
    FindingEvidenceQuote,
    FindingSecret,
    FindingSweep,
    Poc,
    Project,
    RunManifest,
    Target,
    User,
    Vuln,
    WebAddress,
    WebAsset,
    WebAssetFile,
)
from ..query import apply_search, apply_sort, paginate
from ..schemas import Page, PocCreate, PocOut, VulnCreate, VulnOut, norm_sev
from ..scopegate import assert_allowed
from ..security import (
    assert_role_for_target,
    effective_role,
    get_current_user,
    require_project,
    visible_project_ids,
)
from ..targetshare import in_project, in_projects, is_member, visible_to
from ..triagecounts import counts_toward_totals, filters_mention_triage
from ..vulnquery import (
    SEVERITY_OPERATOR,
    SEVERITY_SCANNER,
    TRIAGE_NOTE_MAX,
    operator_sets,
    record_triage,
)
from ..weburl import BadUrl
from ..weburl import parse as parse_url
from .projects import resolve_project

router = APIRouter(prefix="/api", tags=["findings"])


def _base(model):
    return (select(model, Target.host, Project.code)
            .join(Target, Target.id == model.target_id)
            .join(Project, Project.id == Target.project_id))


#: Severity in the order a reader means by it, as SQL.
#:
#: Sorting the column itself is alphabetical -- critical, high, info,
#: low, medium -- which puts "info" third and is actively misleading.
#: The grid has always ranked it in the browser; that only ever
#: ordered the rows it happened to have loaded, so with the listing
#: paged in the database the rank has to be here instead.
#:
#: Ascending is worst-first, which matches what the column already did
#: and is the order anybody opening a findings table wants.
_SEV_RANK = case(
    {s: i for i, s in enumerate(SEVERITIES)},
    value=Vuln.severity, else_=len(SEVERITIES))

#: The newest proof per finding. A finding can carry several -- one
#: written by `auto_poc` and one somebody wrote by hand after it was
#: rejected -- and the column is about whether a proof exists NOW.
_NEWEST_POC = (
    select(Poc.vuln_id.label("vid"), func.max(Poc.id).label("pid"))
    .where(Poc.vuln_id.is_not(None))
    .group_by(Poc.vuln_id).subquery())

#: `pocwork.availability`, as SQL, in the order `POC_RANK` uses:
#: proven first, then written, then nothing. The clauses are the same
#: three that function makes and in the same order, because the column
#: and the sort disagreeing about what a row IS would be worse than
#: not sorting it at all.
#:
#: A `Rejected` build writes a row with no template to record that a
#: proof was attempted and could not be written -- so "has a row" is
#: not the question, "has a template" is.
_POC_RANK = case(
    (Poc.id.is_(None), 2),
    (func.coalesce(func.trim(Poc.template), "") == "", 2),
    (and_(Poc.validated_at.is_not(None), Poc.exit_code == 0), 0),
    else_=1)


#: The sweep that would speak for a finding: the same host, the same
#: tool. `finding_sweeps` is unique on (target_id, scanner), so this
#: outer join cannot multiply a row the way joining `pocs` directly
#: would — see `_NEWEST_POC` for the version of that mistake that was
#: made.
_SWEEP = FindingSweep.__table__.alias("sweep_for_sort")

#: Lifecycle, ranked in SQL so the listing can be ORDERED by it.
#:
#: **This mirrors `lifecycle.verdict` and does not replace it.** The
#: word shown in the column is still that function's answer, computed
#: per page from the sweep table; this decides only where a row sits
#: in the order. So a drift between the two mis-sorts a listing and
#: can never mislabel a finding — which is why expressing it twice is
#: acceptable here and would not be for the verdict itself.
#:
#: `vulnlifecycletest` asserts the two agree over every branch, so the
#: drift is caught rather than assumed not to happen.
#:
#: The order is the one an operator reads in: what is new, what is
#: still there, what nothing has looked at, and last what a scan says
#: has gone — the only group nobody has to act on.
_LIFECYCLE_ORDER = ("new", "present", "unconfirmed", "resolved")
_LIFECYCLE_STATE = case(
    # No scanner, never seen, or never swept: nothing has looked, so
    # the absence is unmeasured rather than fixed.
    (Vuln.scanner.is_(None), "unconfirmed"),
    (Vuln.last_seen_at.is_(None), "unconfirmed"),
    (_SWEEP.c.at.is_(None), "unconfirmed"),
    # A sweep ran after it was last seen. That only clears the
    # finding if the sweep was looking for the same things.
    (and_(_SWEEP.c.at > Vuln.last_seen_at,
          Vuln.found_by_manifest.is_not(None),
          _SWEEP.c.manifest.is_not(None),
          Vuln.found_by_manifest != _SWEEP.c.manifest), "unconfirmed"),
    (_SWEEP.c.at > Vuln.last_seen_at, "resolved"),
    # Seen by the most recent sweep. New if that sweep is also the
    # first time it was ever seen.
    (and_(Vuln.first_seen_at.is_not(None),
          Vuln.first_seen_at >= _SWEEP.c.at), "new"),
    else_="present")
_LIFECYCLE_RANK = case(
    {s: i for i, s in enumerate(_LIFECYCLE_ORDER)},
    value=_LIFECYCLE_STATE, else_=99)


def _vulns_base():
    """`_base(Vuln)` with the newest proof and the sweep joined.

    OUTER joins throughout, and the proof goes through `_NEWEST_POC`
    rather than straight to `Poc`: a finding with three proofs joined
    directly would come back three times, and a listing that silently
    triples some of its rows is a worse bug than the one this exists
    to fix. `finding_sweeps` is unique on (target_id, scanner) and so
    needs no such guard.
    """
    return (_base(Vuln)
            .outerjoin(_NEWEST_POC, _NEWEST_POC.c.vid == Vuln.id)
            .outerjoin(Poc, Poc.id == _NEWEST_POC.c.pid)
            .outerjoin(_SWEEP, and_(_SWEEP.c.target_id == Vuln.target_id,
                                    _SWEEP.c.scanner == Vuln.scanner)))


#: What a caller may sort by. `severity` and `poc_state` are the two
#: the grid used to rank in the browser; everything else is a column.
SORTABLE = {
    "host": Target.host, "project_code": Project.code,
    "title": Vuln.title, "severity": _SEV_RANK, "status": Vuln.status,
    "port": Vuln.port, "updated_at": Vuln.updated_at,
    "created_at": Vuln.created_at, "triage": Vuln.triage,
    "external_id": Vuln.external_id, "poc_state": _POC_RANK,
    "lifecycle": _LIFECYCLE_RANK,
    # A short enum column, so a plain ORDER BY on the string is what the
    # operator means by "sort by verification".
    "verification_status": Vuln.verification_status,
}

#: What a chained column filter may reference. Deliberately a list and
#: not "whatever the model has", for the reason `web.py` gives: a
#: filter is a query the caller composes, so the columns it can reach
#: are part of this endpoint's contract.
#: The same three words the column shows, as a SQL expression.
#:
#: `_POC_RANK` next to it answers "which comes first"; this answers
#: "which one is it". They cannot be the same expression — one is an
#: integer and the other is the label — and conflating them is the
#: bug this exists to fix.
_POC_LABEL = case(
    (Poc.id.is_(None), pocwork.NOT_AVAILABLE),
    (func.coalesce(func.trim(Poc.template), "") == "",
     pocwork.NOT_AVAILABLE),
    (and_(Poc.validated_at.is_not(None), Poc.exit_code == 0),
     pocwork.CONFIRMED),
    else_=pocwork.UNCONFIRMED)

#: One finding's secret-validation word, as a correlated subquery so a
#: chained filter can compare it like a column.
_SECRET_STATE = (
    select(func.coalesce(FindingSecret.validation_status,
                         secretvalidate.NOT_RUN))
    .where(FindingSecret.vuln_id == Vuln.id)
    .correlate(Vuln).limit(1).scalar_subquery())

#: What a chained column filter may reference.
#:
#: **Starts from `SORTABLE` and then overrides two of them**, which is
#: the whole point rather than an oddity. Sorting and filtering want
#: different expressions for the same column: `severity` and
#: `poc_state` are ORDERED by a rank, because alphabetical would put
#: `critical` before `high` by luck and `info` before `low` by
#: accident — and are FILTERED by the value the column displays,
#: because that is what the operator picked from the list.
#:
#: Inheriting the ranks silently gave `filter on 'poc_state' needs a
#: number, got 'Available, Confirmed'`: the filter compared a label
#: the UI sent against a CASE returning 0, 1 or 2.
FILTERABLE = {
    **SORTABLE,
    # A secret finding's validation state (issue #444), the word the
    # column shows. NULL for a finding that is not a secret; "not_run"
    # for one nobody has validated.
    "secret_validation": _SECRET_STATE,
    "severity": Vuln.severity,
    "poc_state": _POC_LABEL,
    "description": Vuln.description,
    "severity_name": Vuln.severity,
}


def _vuln_out(row, sweeps: dict | None = None,
              pocs: dict | None = None,
              secret_states: dict | None = None) -> VulnOut:
    """One finding, with its lifecycle and its proof worked out.

    `sweeps` is the (target, scanner) -> last-looked table for the
    rows being returned, loaded once for the page. Without it every
    finding answers `unconfirmed`, which is the correct answer to
    "has anybody looked since" when nobody has consulted the table —
    not a silent default.

    `pocs` is vuln_id -> Poc, loaded the same way and for the same
    reason. Absent, every finding reads "Not Available", which is
    also the correct answer to "is there a proof" when nobody has
    looked — and is why this takes a table rather than lazy-loading
    a relationship per row.
    """
    v = row[0]
    sweeps = sweeps if sweeps is not None else {}
    vd = lifecycle.verdict_for(v, sweeps)
    poc = (pocs or {}).get(v.id)
    return VulnOut(
        **{k: getattr(v, k) for k in
           ("id", "target_id", "title", "severity", "status", "triage",
            "port", "protocol", "description", "remediation",
            "external_id", "created_at", "updated_at",
            "scanner", "first_seen_at", "last_seen_at",
            "severity_source", "scanner_severity", "severity_reason",
            "triage_note", "triage_by", "triage_at")},
        host=row[1], project_code=row[2],
        lifecycle=vd.state, lifecycle_why=vd.why,
        last_looked_at=vd.last_looked,
        poc_state=pocwork.availability(poc),
        poc_detail=pocwork.why_unconfirmed(poc),
        poc_id=poc.id if poc is not None else None,
        poe_level=v.poe_level,
        verification_status=v.verification_status,
        proof_strength=verification.strength_label(v.poe_level),
        secret_validation=(secret_states or {}).get(v.id))


async def _secret_states_for(session, vuln_ids: list[int]) -> dict[int, str]:
    """vuln_id -> its secret-validation word, for a page of findings.

    Only secret findings appear; everything else reads None ("not a
    secret"), which is a different answer from `not_run`.
    """
    if not vuln_ids:
        return {}
    rows = (await session.execute(
        select(FindingSecret.vuln_id, FindingSecret.validation_status)
        .where(FindingSecret.vuln_id.in_(vuln_ids)))).all()
    return {vid: (st or secretvalidate.NOT_RUN) for vid, st in rows}


async def _pocs_for(session, vuln_ids: list[int]) -> dict[int, Poc]:
    """vuln_id -> its proof, for a page of findings.

    The newest proof per finding wins. A finding can have several --
    one written by `auto_poc` and one somebody wrote by hand after it
    was rejected -- and the column is about whether a proof exists
    now, not about how many attempts there were.
    """
    if not vuln_ids:
        return {}
    rows = (await session.execute(
        select(Poc).where(Poc.vuln_id.in_(vuln_ids))
        .order_by(Poc.vuln_id, Poc.id))).scalars().all()
    return {p.vuln_id: p for p in rows if p.vuln_id is not None}


async def _with_lifecycle(session, rows) -> list[VulnOut]:
    """A page of finding rows, each with its lifecycle.

    One query for the whole page rather than one per finding: a
    listing of 20,000 findings would otherwise be 20,000 round trips
    to answer a question the sweep table holds in one row per host
    per tool.
    """
    sweeps = await lifecycle.sweeps_for_targets(
        session, [r[0].target_id for r in rows])
    ids = [r[0].id for r in rows]
    pocs = await _pocs_for(session, ids)
    states = await _secret_states_for(session, ids)
    return [_vuln_out(r, sweeps, pocs, states) for r in rows]


def _poc_out(row) -> PocOut:
    p = row[0]
    return PocOut(
        **{k: getattr(p, k) for k in
           ("id", "vuln_id", "target_id", "title", "status", "path",
            "exit_code", "notes", "language", "created_at", "updated_at")},
        host=row[1], project_code=row[2])


async def _target_for(session, project: str, host: str) -> Target:
    pr = await resolve_project(session, project)
    t = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == normalise_host(host)))).scalar_one_or_none()
    if not t:
        raise HTTPException(404, f"no target {host!r} in {pr.code} — create it, or use /api/bulk")
    return t


async def _vuln_on_target(session, vuln_id: int, target_id: int) -> None:
    """A proof links to a finding ON THE SAME TARGET, or not at all.

    Same target means same project — a target carries `project_id` — so
    this is `app/merge.py`'s guard in miniature: a proof for one
    engagement's finding can never be attached to another engagement's
    asset, which is exactly what filing it against a different target
    would do. Raises rather than returning a flag so every caller fails
    the same way.
    """
    v = await session.get(Vuln, vuln_id)
    if v is None:
        raise HTTPException(404, f"no finding {vuln_id}")
    if v.target_id != target_id:
        raise HTTPException(
            422, f"finding {vuln_id} is on a different target than this proof")


@router.get("/vulns", response_model=Page[VulnOut])
async def list_vulns(
    project: str | None = Query(None),
    q: str | None = Query(None),
    host: str | None = Query(None),
    title: str | None = Query(
        None, description="Exact title match. Distinct from `q`, which is a "
                          "substring search and would also return findings "
                          "whose title merely contains this one."),
    severity: str | None = Query(None),
    state: str | None = Query(
        None, pattern="^(new|present|resolved|unconfirmed)$",
        description="Lifecycle: what the most recent scan said about "
                    "this finding. Applied to the page after it is "
                    "built, because the value is derived rather than "
                    "stored — `total` still counts the unfiltered query."),
    # Without this an unknown `?triage=` was ignored and everything came back.
    triage: str | None = Query(
        None, pattern="^(needs_investigating|true_positive|false_positive|verified_benign)$"),
    secret_validation: str | None = Query(
        None,
        pattern="^(valid|invalid|undetermined|skipped|pending|not_run|any)$",
        description="Only secret findings in this validation state; `any` "
                    "is every secret finding. `not_run` means nobody has "
                    "asked a validator, which is not the same as "
                    "`skipped` (asked; no permitted validator for the "
                    "kind) or `undetermined` (asked; no answer)."),
    filters: str | None = Query(
        None,
        description='chained column filters, as JSON: '
                    '[{"field":"severity","op":"=","value":"critical"}]'),
    logic: str = Query("and", pattern="^(and|or)$"),
    sort: str | None = Query("host"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    limit: int = Query(20000, ge=0),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    stmt = _vulns_base()
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    if host:
        stmt = stmt.where(Target.host == normalise_host(host))
    if title:
        stmt = stmt.where(Vuln.title == title)
    if severity:
        stmt = stmt.where(Vuln.severity == severity.lower())
    if secret_validation:
        sub = select(FindingSecret.vuln_id)
        if secret_validation == secretvalidate.NOT_RUN:
            sub = sub.where(FindingSecret.validation_status.is_(None))
        elif secret_validation != "any":
            sub = sub.where(FindingSecret.validation_status == secret_validation)
        stmt = stmt.where(Vuln.id.in_(sub))
    stmt = apply_search(stmt, q, [Target.host, Project.code, Vuln.title, Vuln.severity,
                                  Vuln.status, Vuln.description, Vuln.external_id])
    if triage:
        stmt = stmt.where(Vuln.triage == triage)
    stmt = apply_filters(stmt, filters, FILTERABLE, logic)
    # `SORTABLE`, not a dict written out here. The two were the same
    # literal in two places and `severity` in this one sorted the
    # column alphabetically -- critical, high, info, low, medium --
    # while the grid ranked it properly in the browser. With the
    # listing paged in the database, a browser-side rank only orders
    # the page it was handed, so the rank had to come here and there
    # must be exactly one of it.
    stmt = apply_sort(stmt, sort, order, SORTABLE).order_by(Vuln.id)
    rows, total = await paginate(session, stmt, limit, offset)
    items = await _with_lifecycle(session, rows)
    if state:
        # Filtered AFTER the page is built, because the lifecycle is
        # derived and not a column — there is nothing in SQL to put a
        # WHERE on. `total` therefore still describes the unfiltered
        # query, and saying so here is better than reporting a count
        # that does not match what a second page would return.
        items = [i for i in items if i.lifecycle == state]
    return Page[VulnOut](items=items, total=total,
                         limit=limit, offset=offset)


class LifecycleOut(BaseModel):
    """What changed between the last scan and the one before it.

    The answer to the question recurring scanning is bought for.
    """
    project_code: str
    #: state -> how many findings are in it. Every state is present
    #: even at zero: a summary that omitted `resolved` because
    #: nothing was resolved would read as a tool that cannot answer
    #: the question.
    counts: dict[str, int]
    #: What each word means, so a report can carry the definition
    #: next to the number. `resolved` in particular is a claim, and
    #: a reader is entitled to know exactly what is being claimed.
    meaning: dict[str, str]
    #: Per scanner: when it last looked at anything on this project,
    #: and at how many hosts. The thing that makes the rest
    #: interpretable -- "0 resolved" from a tool that has not run in
    #: six weeks is not good news.
    scanners: list[dict]
    #: Hosts carrying findings that no tool has revisited. Named
    #: rather than counted, because the action is to go and scan
    #: them.
    unconfirmed_hosts: list[str]


#: The severities, worst first. Named once so the two rollups below
#: and the UI agree on both the set and the order -- a summary that
#: omitted a severity because nothing was in it would read as a tool
#: that cannot count it.
ROLLUP_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _sev_counts() -> list:
    """One COUNT per severity, as columns.

    Counted in SQL rather than by loading the findings and tallying
    them in Python: FALCON alone has 23,000, and the answer here is
    eight numbers a row.
    """
    # `count(CASE WHEN ... THEN 1 END)` rather than `sum(CASE ... ELSE 0)`:
    # count ignores the NULL the CASE falls through to, so there is no
    # empty-group NULL to coalesce away.
    return [
        func.count(case((Vuln.severity == sev, 1))).label(sev)
        for sev in ROLLUP_SEVERITIES
    ]


class Rollup(BaseModel):
    """A rollup, and whether it is all of it.

    A bare list cannot say "there was more". On FALCON the by-title
    rollup is 5,013 rows against a limit that was 5,000, so the first
    version of this would have cut thirteen of them off and looked
    complete -- which is the one thing a summary must not do.

    `truncated` is worked out by asking for one row more than the
    limit and seeing whether it arrives, so it costs nothing.
    """
    items: list
    truncated: bool = False
    #: How many rows the rollup has in total, so a paged client can
    #: say "100 of 10,860" rather than "100". None when the caller did
    #: not ask for a page and the list IS the total.
    total: int | None = None


#: What the rollups may be ordered by, and the only names they accept.
#: Same contract as SORTABLE above and for the same reason: an ORDER
#: BY the caller composes is part of this endpoint's surface.
#: One alias, built once, so the sort maps below and the SELECT that uses them
#: name the same thing. Two aliases of the same subquery are two
#: joins, and the ORDER BY would reference one the SELECT never made.
_PROVED_ALIAS = (select(Poc.vuln_id).where(Poc.vuln_id.is_not(None))
                 .distinct().subquery())


BY_TITLE_SORT = {
    "severity": _SEV_RANK, "title": Vuln.title,
    "hosts": func.count(func.distinct(Target.host)),
    "total": func.count(Vuln.id),
    # The COVERAGE, not the count: "40 of 40" and "40 of 4,000" are
    # the same number and opposite answers. Matches what the column
    # renders and what the grid used to sort in the browser.
    "proofs": (func.count(_PROVED_ALIAS.c.vuln_id)
               * 1.0 / func.nullif(func.count(Vuln.id), 0)),
    "triage_fp": func.count(case((Vuln.triage == "false_positive", 1))),
    "triage_tp": func.count(case((Vuln.triage == "true_positive", 1))),
}

BY_TARGET_SORT = {
    "host": Target.host, "project_code": Project.code,
    "total": func.count(Vuln.id),
    "critical": func.count(case((Vuln.severity == "critical", 1))),
    "high": func.count(case((Vuln.severity == "high", 1))),
    "medium": func.count(case((Vuln.severity == "medium", 1))),
    "low": func.count(case((Vuln.severity == "low", 1))),
    "info": func.count(case((Vuln.severity == "info", 1))),
    "proofs": (func.count(_PROVED_ALIAS.c.vuln_id)
               * 1.0 / func.nullif(func.count(Vuln.id), 0)),
    "triage_fp": func.count(case((Vuln.triage == "false_positive", 1))),
    "triage_tp": func.count(case((Vuln.triage == "true_positive", 1))),
}


async def _rollup_total(session: AsyncSession, grouped) -> int:
    """How many GROUPS the rollup has, before a page is cut from it.

    `count(*) over the grouped statement`, not `count(distinct ...)`:
    the grouping is already described by the statement, and spelling
    it a second time is the version that goes stale when a GROUP BY
    changes.
    """
    sub = grouped.order_by(None).subquery()
    return int((await session.execute(
        select(func.count()).select_from(sub))).scalar() or 0)


def _proved_subquery():
    """Vuln ids that have a proof, exactly once each.

    DISTINCT is load-bearing. A finding can carry more than one `Poc`
    row -- a proof that was refused and a later one that was written
    -- and joining the pocs table directly would return that finding
    twice, inflating `total` and every severity count beside it. The
    rollup would then disagree with the findings list about how many
    findings there are, which is the one thing a summary must not do.
    """
    return _PROVED_ALIAS


def _proof_counts(proved):
    """How much of this group is proved, and how much is waiting.

    Two numbers rather than one. "12 of 400 proved" and "12 proved,
    30 more asked for" are different states and an operator deciding
    whether to click needs to tell them apart -- a column showing
    only coverage makes a request that is already queued look like a
    button that did nothing.
    """
    return [
        func.count(proved.c.vuln_id).label("proofs"),
        func.count(case((and_(Vuln.poc_requested_at.is_not(None),
                              proved.c.vuln_id.is_(None)), 1)))
        .label("requested"),
    ]


def _triage_counts() -> list:
    """How much of this group is triaged false positive, true positive,
    or still untriaged (needs_investigating).

    Three numbers rather than one: an operator scanning a rollup needs
    to see at a glance whether a row is mostly noise (FP), mostly real
    (TP), or mostly untouched (untriaged) without expanding it.
    """
    return [
        func.count(case((Vuln.triage == "false_positive", 1)))
        .label("triage_fp"),
        func.count(case((Vuln.triage == "true_positive", 1)))
        .label("triage_tp"),
        # "Needs investigating" is every finding nobody has ruled on:
        # the explicit state and, defensively, a row with no verdict at all.
        func.count(case((or_(Vuln.triage == "needs_investigating",
                             Vuln.triage.is_(None)), 1)))
        .label("triage_untriaged"),
    ]


class VulnsByTargetRow(BaseModel):
    host: str
    project_code: str
    total: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    #: Findings on this host that have a proof, and findings somebody
    #: has asked for a proof of that the worker has not reached.
    proofs: int = 0
    requested: int = 0
    #: Triage breakdown so the operator can see at a glance how much
    #: of this host's findings are false positives vs true positives
    #: vs still untriaged, without expanding the row.
    triage_fp: int = 0
    triage_tp: int = 0
    triage_untriaged: int = 0


class VulnsByTitleRow(BaseModel):
    """One finding AT one severity.

    Grouped on (title, severity) rather than title alone. The same
    title does arrive at two severities -- different scanners
    disagree about how bad the same thing is -- and rolling those
    together forces a choice between reporting the worst (which
    overstates the other) and listing both in one row (which cannot
    be sorted or counted). Two rows states it plainly and each one
    carries a number that means something.
    """
    title: str
    severity: str
    hosts: int
    total: int
    proofs: int = 0
    requested: int = 0
    #: Triage breakdown for this (title, severity) group.
    triage_fp: int = 0
    triage_tp: int = 0
    triage_untriaged: int = 0


#: What a chained column filter may reach on the by-target rollup.
#:
#: The row is one per HOST, so the columns it shows are `host` and the
#: aggregate counts beside it. Filtering here means "only hosts whose
#: findings match" -- applied to the findings BEFORE the GROUP BY, so
#: the counts that come back describe the filtered set rather than the
#: whole estate. That is what "hide the false positives" needs: a host
#: that has only false-positive findings drops out of the rollup
#: entirely, and one that has some keeps a count of what is left.
_BY_TARGET_FILTERABLE = {
    "host": Target.host,
    "title": Vuln.title,
    "severity": Vuln.severity,
    "status": Vuln.status,
    "triage": Vuln.triage,
    "port": Vuln.port,
}


@router.get("/vulns/by-target", response_model=Rollup)
async def vulns_by_target(
    project: str | None = Query(None),
    q: str | None = Query(None),
    filters: str | None = Query(
        None,
        description='chained column filters, as JSON: '
                    '[{"field":"triage","op":"=","value":"false_positive"}]'),
    logic: str = Query("and", pattern="^(and|or)$"),
    sort: str | None = Query(None),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    limit: int = Query(20000, ge=1, le=100000),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Findings per host, counted by severity.

    The rollup the Vulns page needs to answer "which host is worst",
    which a flat list of 23,000 rows cannot. Aggregated in SQL; the
    findings themselves are fetched per host when a row is expanded,
    so opening one costs one query and opening none costs nothing.

    `filters` narrows WHICH findings feed each host's counts -- see
    `_BY_TARGET_FILTERABLE`. It is applied before the GROUP BY, so a
    host with no matching findings disappears from the rollup rather
    than arriving with a zero beside it.
    """
    proved = _proved_subquery()
    stmt = (select(Target.host, Project.code,
                   func.count(Vuln.id).label("total"), *_sev_counts(),
                   *_proof_counts(proved), *_triage_counts())
            .join(Target, Target.id == Vuln.target_id)
            .join(Project, Project.id == Target.project_id)
            .outerjoin(proved, proved.c.vuln_id == Vuln.id))
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    stmt = apply_search(stmt, q, [Target.host, Vuln.title, Vuln.severity])
    # Dismissed findings (false positive, verified benign) are left out
    # unless the caller filters on triage itself (#12): a host whose
    # findings were all dismissed drops out of the rollup.
    if not filters_mention_triage(filters):
        stmt = stmt.where(counts_toward_totals())
    # Before the GROUP BY: a filter on triage or severity changes which
    # findings count toward each host, and therefore which hosts appear.
    stmt = apply_filters(stmt, filters, _BY_TARGET_FILTERABLE, logic)
    stmt = stmt.group_by(Target.host, Project.code)
    # The whole rollup's size, before the page is cut out of it. A
    # client showing "100 of 1,603" cannot work that out from a page,
    # and counting the groups is one cheap query against an aggregate
    # that has already been described.
    total = await _rollup_total(session, stmt)
    col = BY_TARGET_SORT.get(sort or "", func.count(Vuln.id))
    stmt = (stmt.order_by(col.asc() if order == "asc" else col.desc(),
                          Target.host)
            .limit(limit + 1).offset(offset))
    rows = (await session.execute(stmt)).all()
    return Rollup(
        total=total,
        items=[VulnsByTargetRow(
            host=r.host, project_code=r.code, total=r.total,
            proofs=r.proofs, requested=r.requested,
            triage_fp=r.triage_fp, triage_tp=r.triage_tp,
            triage_untriaged=r.triage_untriaged,
            **{sev: getattr(r, sev) for sev in ROLLUP_SEVERITIES})
            for r in rows[:limit]],
        truncated=len(rows) > limit)


#: What a chained column filter may reach on the by-title rollup.
#:
#: The row is one per (title, severity), so `host` and `port` are part
#: of the set being grouped -- filtering on them answers "which hosts
#: carry this", which narrows the host count rather than dropping the
#: finding. Applied before the GROUP BY for the same reason as the
#: by-target rollup: the counts describe the filtered set.
_BY_TITLE_FILTERABLE = {
    "title": Vuln.title,
    "severity": Vuln.severity,
    "host": Target.host,
    "status": Vuln.status,
    "triage": Vuln.triage,
    "port": Vuln.port,
}


@router.get("/vulns/by-title", response_model=Rollup)
async def vulns_by_title(
    project: str | None = Query(None),
    q: str | None = Query(None),
    filters: str | None = Query(
        None,
        description='chained column filters, as JSON: '
                    '[{"field":"triage","op":"=","value":"false_positive"}]'),
    logic: str = Query("and", pattern="^(and|or)$"),
    sort: str | None = Query(None),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    limit: int = Query(20000, ge=1, le=100000),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """The same findings the other way up: one row per finding AT a
    severity, with how many hosts carry it.

    "This one thing is wrong on 400 hosts" and "this host has 400
    things wrong" are different questions and neither answers the
    other.

    `filters` narrows WHICH findings feed each row's counts -- see
    `_BY_TITLE_FILTERABLE`. Applied before the GROUP BY, so a finding
    whose matching findings all fall out of the filter disappears from
    the rollup rather than arriving with a zero beside it.
    """
    proved = _proved_subquery()
    stmt = (select(Vuln.title, Vuln.severity,
                   func.count(func.distinct(Target.host)).label("hosts"),
                   func.count(Vuln.id).label("total"),
                   *_proof_counts(proved), *_triage_counts())
            .join(Target, Target.id == Vuln.target_id)
            .join(Project, Project.id == Target.project_id)
            .outerjoin(proved, proved.c.vuln_id == Vuln.id))
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    stmt = apply_search(stmt, q, [Vuln.title, Target.host, Vuln.severity])
    # Same default as the by-target rollup (#12).
    if not filters_mention_triage(filters):
        stmt = stmt.where(counts_toward_totals())
    # Before the GROUP BY: a filter on triage changes which findings
    # count toward each (title, severity) row, and therefore which
    # rows appear at all.
    stmt = apply_filters(stmt, filters, _BY_TITLE_FILTERABLE, logic)
    stmt = stmt.group_by(Vuln.title, Vuln.severity)
    total = await _rollup_total(session, stmt)
    col = BY_TITLE_SORT.get(sort or "", func.count(func.distinct(Target.host)))
    stmt = (stmt.order_by(col.asc() if order == "asc" else col.desc(),
                          Vuln.title)
            .limit(limit + 1).offset(offset))
    rows = (await session.execute(stmt)).all()
    return Rollup(
        total=total,
        items=[VulnsByTitleRow(title=r.title, severity=r.severity,
                               hosts=r.hosts, total=r.total,
                               proofs=r.proofs, requested=r.requested,
                               triage_fp=r.triage_fp, triage_tp=r.triage_tp,
                               triage_untriaged=r.triage_untriaged)
               for r in rows[:limit]],
        truncated=len(rows) > limit)


@router.get("/vulns/lifecycle", response_model=LifecycleOut)
async def vuln_lifecycle(
    project: str = Query(..., description="Engagement code."),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """New since the last scan, still present, resolved — and unknown.

    Four numbers rather than three. The fourth is the one that keeps
    the other three honest: a finding nothing has looked for since it
    was last seen is not resolved and not confirmed present, and
    rolling it into either would be the tool making up an answer.

    Nothing here is stored. The states are derived from the sweep
    table on every request, so a scan that finds something again
    revives it with no column to clear first.
    """
    pr = await resolve_project(session, project)
    vis = await visible_project_ids(session, user)
    if vis is not None and pr.id not in vis:
        raise HTTPException(404, f"no project {project!r}")

    rows = (await session.execute(
        select(Vuln, Target.host)
        .join(Target, Target.id == Vuln.target_id)
        .where(in_project(pr.id)))).all()
    sweeps = await lifecycle.sweeps_for(session, pr.id)

    counts = dict.fromkeys(lifecycle.STATES, 0)
    unconfirmed: set[str] = set()
    for v, host in rows:
        vd = lifecycle.verdict_for(v, sweeps)
        counts[vd.state] = counts.get(vd.state, 0) + 1
        if vd.state == lifecycle.UNCONFIRMED:
            unconfirmed.add(host)

    # Per scanner, so "0 resolved" can be read correctly. A tool that
    # has not run since March has not resolved anything and has not
    # failed to -- it has not looked.
    by_scanner: dict[str, dict] = {}
    for (_tid, name), at in sweeps.items():
        cur = by_scanner.setdefault(name, {"scanner": name, "hosts": 0,
                                           "last_looked_at": None})
        cur["hosts"] += 1
        if cur["last_looked_at"] is None or at > cur["last_looked_at"]:
            cur["last_looked_at"] = at

    return LifecycleOut(
        project_code=pr.code,
        counts=counts,
        meaning=dict(lifecycle.MEANING),
        scanners=sorted(by_scanner.values(),
                        key=lambda r: r["scanner"]),
        # Capped: this is a prompt to go and scan, and a list of
        # four thousand hostnames is not one.
        unconfirmed_hosts=sorted(unconfirmed)[:200],
    )


class VulnOccurrence(BaseModel):
    """One host this finding was recorded on."""
    id: int
    target_id: int
    host: str
    project_code: str
    port: int | None = None
    protocol: str | None = None
    status: str = "open"
    severity: str = "info"


class EvidenceQuoteOut(BaseModel):
    """One evidence quote and whether it was found verbatim."""
    id: int
    quote: str
    #: True found, False absent, None never checked. Three answers,
    #: because "nobody has looked" is not "looked and it is gone".
    present: bool | None = None
    checked_at: datetime | None = None


class VerificationOut(BaseModel):
    """What a verification of a finding found, computed now."""
    status: str
    poe_level: str
    #: The POE level as its titled label -- the proof strength.
    strength: str
    #: Whether the evidence actually supports `verified`, independent
    #: of the stored status. The two disagreeing is the stale case.
    supported: bool
    #: Whether any bound proof or captured response exists at all.
    has_binding: bool
    #: Which kinds of bound evidence contributed: "proof", "response".
    sources: list[str] = []
    #: The sentence behind `supported`.
    why: str = ""


def _verification_out(report) -> VerificationOut:
    return VerificationOut(
        status=report.status, poe_level=report.poe_level,
        strength=report.strength, supported=report.supported,
        has_binding=report.has_binding, sources=report.sources,
        why=report.why)


class VulnDetail(VulnOut):
    """One finding, with every host carrying the same issue.

    The table has a row per (finding, host), because that is what the
    scanners report and what gets fixed. But the question a reader
    actually has in front of a finding is "where else is this?", and
    answering it by eye across 7,076 rows is not reasonable.

    Matched on `external_id` when there is one -- a CVE is the same
    issue wherever it appears -- and on the exact title otherwise.
    Scoped to the finding's own project: two engagements sharing a
    scanner's wording are not one finding.
    """
    occurrences: list[VulnOccurrence] = []
    #: Whether the match was by identifier or by title, so a reader can
    #: judge how much to trust the grouping.
    grouped_by: str = "title"
    #: When a sweep could not clear this finding because it was
    #: configured differently, WHICH part of the configuration
    #: changed -- `-severity: 'critical,high' -> 'critical'`.
    #:
    #: Empty whenever there is nothing to say, which is most of the
    #: time. "The configuration changed" on its own is a dead end for
    #: whoever reads it; the whole reason the manifest detail is
    #: stored is so this list can exist.
    configuration_changed: list[str] = []
    #: Whether there is a credential stored against this finding.
    #:
    #: Asked of the database rather than guessed from the detector's
    #: name. The UI used to offer Reveal whenever the id started
    #: `detect-secrets:`, which is true of 3,457 findings and wrong
    #: for the 92 that predate secrets being kept -- so the button
    #: appeared, was pressed, and returned an error. A control that
    #: cannot do the thing it offers is worse than no control.
    has_secret: bool = False
    #: What validating the credential found, when it is a secret
    #: finding: status, validator, the hosts contacted, when, who asked.
    #: Never the value. See app/secretvalidate.py.
    secret_validation_detail: dict | None = None

    #: The evidence quotes and whether each is present verbatim in the
    #: bound proof/response, freshly recomputed for this view.
    evidence_quotes: list[EvidenceQuoteOut] = []
    #: What a verification of this finding found NOW -- whether the
    #: evidence supports `verified`, and the sentence behind it. Lets
    #: the UI flag a `verified` that its own proof no longer supports.
    verification: VerificationOut | None = None


@router.get("/vulns/{vuln_id}", response_model=VulnDetail)
async def get_vuln(vuln_id: int,
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """One finding in full, plus every other host it was found on."""
    row = (await session.execute(_base(Vuln).where(Vuln.id == vuln_id))).first()
    if row is None:
        raise HTTPException(404, "no such vulnerability")
    vuln = row[0]
    target = await session.get(Target, vuln.target_id)
    vis = await visible_project_ids(session, user)
    if target is None or (vis is not None and not await visible_to(session, target, vis)):
        raise HTTPException(404, "no such vulnerability")

    same = _base(Vuln).where(in_project(target.project_id))
    if vuln.external_id:
        same = same.where(Vuln.external_id == vuln.external_id)
        grouped = f"external_id {vuln.external_id}"
    else:
        same = same.where(Vuln.title == vuln.title)
        grouped = "title"
    rows = (await session.execute(same.order_by(Target.host, Vuln.port))).all()
    # Existence only. The value itself goes nowhere near this
    # response -- it is readable from exactly one endpoint, which
    # checks a role and writes an audit entry first.
    sec_row = (await session.execute(
        select(FindingSecret).where(
            FindingSecret.vuln_id == vuln.id))).scalar_one_or_none()
    has_secret = sec_row is not None

    # The pocs map is loaded for this one finding the same way the list
    # does for a page. Without it the detail read poc_id=None / "Not
    # Available" even for a finding that carries a proof -- the list got
    # this right and the single-finding detail did not.
    out = _vuln_out(row, await lifecycle.sweeps_for_targets(
        session, [vuln.target_id]),
        await _pocs_for(session, [vuln.id]),
        {vuln.id: secretvalidate.state_of(sec_row)} if sec_row else None)
    # Only looked up when the verdict actually turned on it. Two
    # extra rows per finding detail for a case that does not arise on
    # most of them.
    changed: list[str] = []
    vd = lifecycle.verdict_for(vuln, await lifecycle.sweeps_for_targets(
        session, [vuln.target_id]))
    if vd.found_by and vd.looked_with and vd.found_by != vd.looked_with:
        a = await session.get(RunManifest, vd.found_by)
        b = await session.get(RunManifest, vd.looked_with)
        if a is not None and b is not None:
            with contextlib.suppress(ValueError):
                changed = manifest.differences(json.loads(a.detail),
                                               json.loads(b.detail))

    # Recompute the verification against what the finding binds to now,
    # without persisting: opening a finding is a read, and writing
    # `verified_at` on every view would make the column move for a reason
    # that has nothing to do with a verification being run.
    report = await verification.evaluate(session, vuln)
    quotes = [EvidenceQuoteOut(id=c.id, quote=c.quote, present=c.present)
              for c in report.quotes]

    return VulnDetail(
        **out.model_dump(),
        configuration_changed=changed,
        grouped_by=grouped,
        has_secret=has_secret,
        secret_validation_detail=secretvalidate.summary(sec_row),
        evidence_quotes=quotes,
        verification=_verification_out(report),
        # `_base` selects (Vuln, Target.host, Project.code) — the second
        # and third are strings, not ORM objects.
        occurrences=[
            VulnOccurrence(id=v.id, target_id=v.target_id, host=host,
                           project_code=code, port=v.port, protocol=v.protocol,
                           status=v.status, severity=v.severity)
            for (v, host, code) in rows],
    )


class TriageIn(BaseModel):
    """A verdict, for one finding or for many."""
    triage: str
    #: Bulk form. Empty means "just the one in the path".
    ids: list[int] = []
    #: Why. "Catch-all 200s from a load balancer" is the difference
    #: between a false positive somebody can check and one they have
    #: to take on trust. Stored on each finding as `triage_note` (with
    #: `triage_by` / `triage_at`) and kept on each host's timeline beside
    #: the change. Before #533 it reached only the timeline and the audit
    #: log, and nothing that read a finding could see it. Over the cap is
    #: a 422 rather than a silent cut: a truncated rationale reads as a
    #: complete one.
    note: str | None = Field(default=None, max_length=TRIAGE_NOTE_MAX)


class TriageOut(BaseModel):
    #: Findings whose VERDICT moved. Unchanged in meaning by #533, so a
    #: caller that reads `changed == 0` as "already in that state" is
    #: still right.
    changed: int
    #: Findings whose verdict was already the one sent, but which took a
    #: new note (#533). Counted apart from `changed` rather than folded
    #: into it, for the reason above; `changed + noted` is "findings this
    #: call wrote to". The severity routes reuse this shape and leave it 0.
    noted: int = 0
    #: Named back, because a bulk action that silently skipped rows
    #: the caller cannot write to would look like it worked.
    refused: list[int] = []
    #: The severity routes only: where the finding now stands, and who
    #: owns that value (#528). The UI moves its severity control the
    #: moment it is used and then shows THIS, not what was picked -- a
    #: DELETE hands it back to the scanner's last reading, which the
    #: client cannot know, and an operator-set value is one the next
    #: import will not move, which the control says. None on the triage
    #: routes, which have no single finding to describe.
    severity: str | None = None
    severity_source: str | None = None


async def _record_judgement(session: AsyncSession, user: User, action: str,
                            what: str, per_project: dict[str, list[int]],
                            why: str | None) -> None:
    """Write the audit entry for a triage or severity change.

    One entry per project rather than per finding: a bulk verdict over
    two thousand findings is one decision, and two thousand audit rows
    saying the same thing would bury it. The ids are named (capped) so
    the entry still says which findings it was.
    """
    for code, vids in per_project.items():
        shown = ", ".join(str(i) for i in vids[:50])
        more = f" and {len(vids) - 50} more" if len(vids) > 50 else ""
        detail = f"{what} on {len(vids)} finding(s): {shown}{more}"
        if why:
            detail += f" -- {why}"
        await audit.record(session, "ui", action, user=user, commit=True,
                           project_code=code, detail=detail[:4000])


async def _set_triage(session: AsyncSession, user: User, ids: list[int],
                      triage: str, note: str | None = None) -> TriageOut:
    """Apply one verdict to many findings, checking each.

    Permission is checked PER FINDING, not once for the batch. A
    selection in the UI can span projects -- the vulns table is
    cross-project when no project is chosen -- so one check against
    the first row would let a caller write to an engagement they
    cannot see by selecting it alongside one they can.

    Each change goes on the host's timeline, with the note as its
    detail, and is audited. It used to do neither: a finding could be
    marked false positive and nothing anywhere said who, when, or why.

    The note, who and when are also stored ON the finding (#533) through
    `record_triage`, which owns the rules: a new verdict replaces the
    note, and the same verdict with a new note records the note alone
    (`noted`, not `changed`). A bulk call applies the one note to every
    finding it touches -- it was one decision with one reason.
    """
    if triage not in TRIAGE_STATES:
        raise HTTPException(
            422, f"triage is one of {', '.join(TRIAGE_STATES)}")
    note = (note or "").strip() or None
    if note is not None and len(note) > TRIAGE_NOTE_MAX:
        # TriageIn already caps it; this is for an in-process caller that
        # built the arguments some other way.
        raise HTTPException(
            422, f"note is at most {TRIAGE_NOTE_MAX} characters")
    vis = await visible_project_ids(session, user)
    changed, noted, refused = 0, 0, []
    per_project: dict[str, list[int]] = {}
    noted_per_project: dict[str, list[int]] = {}
    #: (project_id, vuln_id) a person just moved INTO true_positive and no
    #: validated_only channel has been told about yet (#11).
    confirmed_now: list[tuple[int, int]] = []
    now = datetime.now(UTC)
    for vid in ids[:2000]:
        v = (await session.execute(
            select(Vuln).where(Vuln.id == vid))).scalar_one_or_none()
        if v is None:
            refused.append(vid)
            continue
        t = await session.get(Target, v.target_id)
        if t is None or (vis is not None and not await visible_to(session, t, vis)):
            refused.append(vid)
            continue
        try:
            code = await assert_role_for_target(session, user, t.id, "user")
        except HTTPException:
            refused.append(vid)
            continue
        before = v.triage
        moved, was_noted = record_triage(v, triage, note, user.username, now)
        if moved and triage == "true_positive" and v.slack_tp_announced_at is None:
            confirmed_now.append((t.project_id, v.id))
        if moved:
            await timeline.record(
                session, t.id, "vuln",
                f"{v.title}: triage {before} → {triage}"[:400],
                detail=note, actor=user, source=f"vuln:{v.id}")
            changed += 1
            per_project.setdefault(code, []).append(v.id)
        elif was_noted:
            # Its own entry, so the timeline still holds every rationale
            # in order once the column has been overwritten by a later one.
            await timeline.record(
                session, t.id, "vuln",
                f"{v.title}: triage note ({triage})"[:400],
                detail=note, actor=user, source=f"vuln:{v.id}")
            noted += 1
            noted_per_project.setdefault(code, []).append(v.id)
    await session.commit()
    await _record_judgement(session, user, "vuln.triage", f"triaged {triage}",
                            per_project, note)
    await _record_judgement(session, user, "vuln.triage",
                            f"triage note added ({triage})",
                            noted_per_project, note)
    if confirmed_now:
        await _announce_confirmed(session, confirmed_now)
    return TriageOut(changed=changed, noted=noted, refused=refused)


async def _announce_confirmed(session: AsyncSession,
                              confirmed: list[tuple[int, int]]) -> None:
    """Tell `validated_only` channels about findings a person confirmed.

    After the triage commit, so the channel never hears of a verdict that
    is not durable. The verbosity gate passes this line ONLY at
    validated_only. The marker is claimed (one atomic UPDATE) before
    posting, so concurrent confirmations post once, and released if
    nothing was posted. A true_positive -> false_positive ->
    true_positive is not announced again. Never raises: the verdict is
    already saved.
    """
    projects: dict[int, Project | None] = {}

    async def mark(vid: int, value: datetime | None, *where) -> bool:
        done = (await session.execute(
            update(Vuln).where(Vuln.id == vid, *where)
            .values(slack_tp_announced_at=value).returning(Vuln.id))).first()
        await session.commit()
        return done is not None

    for pid, vid in confirmed:
        claimed = sent = False
        try:
            if pid not in projects:
                pr = await session.get(Project, pid)
                projects[pid] = pr if pr and await slack.hears_triage(session, pr) else None
            pr = projects[pid]
            if pr is None:
                continue
            claimed = await mark(vid, datetime.now(UTC),
                                 Vuln.slack_tp_announced_at.is_(None),
                                 Vuln.triage == "true_positive")
            if not claimed:
                continue
            v = await session.get(Vuln, vid)
            t = await session.get(Target, v.target_id)
            posted = await slack.announce_finding(
                session, pr, severity=v.severity, host=t.host if t else "?",
                title=v.title, port=v.port, protocol=v.protocol,
                detail=v.description, vuln_id=v.id, verified=True,
                triage_transition=True)
            sent = any(p.ok for p in posted)
        except Exception as e:                    # noqa: BLE001
            import logging
            logging.getLogger(__name__).warning(
                "could not announce confirmed finding %s: %s", vid, e)
            await session.rollback()
            projects.clear()                      # rollback expired them
        finally:
            if claimed and not sent:
                try:
                    await mark(vid, None)
                except Exception:                 # noqa: BLE001
                    # The verdicts are committed; never fail them over this.
                    import logging
                    logging.getLogger(__name__).warning(
                        "could not release the announcement claim on %s", vid,
                        exc_info=True)
                    await session.rollback()
                    projects.clear()


@router.patch("/vulns/{vuln_id}/triage", response_model=TriageOut)
async def set_one_triage(vuln_id: int, body: TriageIn,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Record what somebody concluded about one finding."""
    return await _set_triage(session, user, [vuln_id], body.triage, body.note)


@router.post("/vulns/triage", response_model=TriageOut)
async def set_bulk_triage(body: TriageIn,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """The same verdict across a selection.

    Triage is the bulk job: a scanner produces four thousand
    findings and most of a review is marking families of them at
    once. Doing that one request at a time is what makes people
    not do it.
    """
    if not body.ids:
        raise HTTPException(422, "no findings given")
    return await _set_triage(session, user, body.ids, body.triage, body.note)


class SeverityIn(BaseModel):
    severity: str = Field(..., min_length=1, max_length=16)
    #: Why it was moved off what the scanner said. Kept on the host's
    #: timeline beside the change, for the same reason as a triage note.
    reason: str | None = Field(default=None, max_length=4000)


@router.patch("/vulns/{vuln_id}/severity", response_model=TriageOut)
async def set_severity(vuln_id: int, body: SeverityIn,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Change the severity of one finding.

    A person's judgement about how bad it is, independent of what
    the scanner reported. The same permission model as triage: the
    caller must be able to write to the target's project.
    """
    sev = body.severity.lower()
    if sev not in SEVERITIES:
        raise HTTPException(
            422, f"severity is one of {', '.join(SEVERITIES)}")
    v = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if v is None:
        raise HTTPException(404, "finding not found")
    t = await session.get(Target, v.target_id)
    if t is None:
        raise HTTPException(404, "target not found")
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, t, vis):
        raise HTTPException(403, "no access to this project")
    try:
        code = await assert_role_for_target(session, user, t.id, "user")
    except HTTPException:
        raise HTTPException(403, "no write access to this finding") from None
    reason = (body.reason or "").strip() or None
    # Marked operator-set even when the value does not move: "I looked,
    # and medium is right" is a judgement the next import must not undo
    # either. Before #526 only the value was written, and the next scan
    # of the same finding put the tool's severity straight back.
    changed = 1 if v.severity != sev else 0
    newly_locked = v.severity_source != SEVERITY_OPERATOR
    if changed:
        await timeline.record(
            session, t.id, "vuln",
            f"{v.title}: severity {v.severity} → {sev}"[:400],
            detail=reason, actor=user, source=f"vuln:{v.id}")
    operator_sets(v, sev, reason)
    await session.commit()
    if changed or newly_locked:
        what = (f"severity set to {sev}" if changed
                else f"severity confirmed at {sev}")
        await _record_judgement(session, user, "vuln.severity",
                                what, {code: [v.id]}, reason)
    return TriageOut(changed=changed, refused=[], severity=v.severity,
                     severity_source=v.severity_source)


@router.delete("/vulns/{vuln_id}/severity", response_model=TriageOut)
async def reset_severity(vuln_id: int,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Hand a finding's severity back to the tools.

    The undo for `PATCH .../severity`: the finding becomes scanner-set
    again, takes the scanner's last reading (`scanner_severity`) if one
    is recorded, and the next import may move it. With no reading on
    record (a hand-filed finding, or one not re-imported since the
    override) the value stays as it is until a tool reports one.
    Same permission model as setting it.
    """
    v, t, code = await _vuln_for_write(session, user, vuln_id)
    if v.severity_source != SEVERITY_OPERATOR:
        return TriageOut(changed=0, refused=[], severity=v.severity,
                         severity_source=v.severity_source)
    before = v.severity
    v.severity_source = SEVERITY_SCANNER
    v.severity_reason = None
    if v.scanner_severity:
        v.severity = v.scanner_severity
    await timeline.record(
        session, t.id, "vuln",
        f"{v.title}: severity returned to the scanner"
        f" ({before} → {v.severity})"[:400],
        actor=user, source=f"vuln:{v.id}")
    await session.commit()
    await _record_judgement(session, user, "vuln.severity",
                            f"severity returned to the scanner ({v.severity})",
                            {code: [v.id]}, None)
    return TriageOut(changed=1 if before != v.severity else 0, refused=[],
                     severity=v.severity, severity_source=v.severity_source)


# ===================================================== formal verification
#
# Three endpoints and two helpers. The whole point is the rule in
# `app/verification.evaluate`: `verified` is not a free-text status a
# caller may assert, it is a claim the server CHECKS against a bound
# proof/response and the verbatim evidence quotes. The other two states,
# and the POE level, are judgements and set freely.
async def _vuln_for_write(session: AsyncSession, user: User,
                          vuln_id: int) -> tuple[Vuln, Target, str]:
    """A finding the caller may write to, or the right refusal.

    The same four-step guard every write route here uses: load the
    finding, load its target, check project visibility, then require the
    `user` role on that target. Scoped through `visible_to` and
    `assert_role_for_target`, never a bare per-project equality (which
    `sharetest.py` rejects for missing every shared host).
    """
    v = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if v is None:
        raise HTTPException(404, "finding not found")
    t = await session.get(Target, v.target_id)
    if t is None:
        raise HTTPException(404, "target not found")
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, t, vis):
        raise HTTPException(403, "no access to this project")
    try:
        code = await assert_role_for_target(session, user, t.id, "user")
    except HTTPException:
        raise HTTPException(403, "no write access to this finding") from None
    return v, t, code


class EvidenceIn(BaseModel):
    """One evidence quote to require on a finding.

    `quote` is the EXACT string that must appear in the finding's bound
    proof/response for it to count. Generous length: a quote can be a
    whole response line or a JSON fragment.
    """
    quote: str = Field(min_length=1, max_length=20000)


@router.post("/vulns/{vuln_id}/evidence", response_model=VulnDetail,
             status_code=201)
async def add_evidence(vuln_id: int, body: EvidenceIn,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Add a verbatim evidence quote to a finding.

    The quote is checked against the bound proof/response the next time
    the finding is verified (and recomputed on every view), so adding
    one does not itself change the verification status -- it changes
    what `verified` would require.
    """
    v, t, code = await _vuln_for_write(session, user, vuln_id)
    session.add(FindingEvidenceQuote(vuln_id=v.id, quote=body.quote))
    await session.commit()
    await audit.record(session, "ui", "vuln.evidence.add", user=user,
                       commit=True, project_code=code,
                       detail=f"added an evidence quote to finding {vuln_id} "
                              f"({t.host})")
    await broker.publish("vulns", action="update", project=code, host=t.host)
    return await get_vuln(vuln_id, user=user, session=session)


@router.delete("/vulns/{vuln_id}/evidence/{quote_id}", status_code=204)
async def delete_evidence(vuln_id: int, quote_id: int,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Remove an evidence quote from a finding."""
    _, t, code = await _vuln_for_write(session, user, vuln_id)
    q = (await session.execute(
        select(FindingEvidenceQuote).where(
            FindingEvidenceQuote.id == quote_id,
            FindingEvidenceQuote.vuln_id == vuln_id))).scalar_one_or_none()
    if q is None:
        raise HTTPException(404, f"no evidence quote {quote_id} on this finding")
    await session.delete(q)
    await session.commit()
    await broker.publish("vulns", action="update", project=code, host=t.host)


class VerificationIn(BaseModel):
    """Set a finding's verification status and/or its POE level.

    `status`, `poe_level`, or both. Setting `status` to `verified` is
    the one the server does not take on the caller's word: it recomputes
    the evidence and refuses if a bound proof/response and every verbatim
    quote do not support it.
    """
    status: str | None = Field(default=None)
    poe_level: str | None = Field(default=None)
    #: Bulk form. Empty means "just the one in the path".
    ids: list[int] = []
    note: str | None = Field(default=None, max_length=4000)


class VerifyOut(BaseModel):
    changed: int
    #: Could not be written: not found, or no access.
    refused: list[int] = []
    #: `verified` was asked for but the evidence does not support it --
    #: distinct from `refused`, which is about permission. The reason is
    #: in `note` for the single case; for a bulk one these are the ids
    #: whose evidence came up short.
    unsupported: list[int] = []
    note: str = ""


async def _set_verification(
        session: AsyncSession, user: User, ids: list[int],
        status: str | None, poe_level: str | None, note: str | None
) -> tuple[int, list[int], list[int], dict[int, str]]:
    """Apply a verification status and/or POE level to many findings.

    Permission is checked PER FINDING, like triage: a UI selection can
    span projects. `verified` is enforced per finding -- the evidence is
    recomputed and the status set only when it supports the claim.
    """
    if status is not None and status not in VERIFICATION_STATES:
        raise HTTPException(
            422, f"status is one of {', '.join(VERIFICATION_STATES)}")
    if poe_level is not None and poe_level not in POE_LEVELS:
        raise HTTPException(
            422, f"poe_level is one of {', '.join(POE_LEVELS)}")
    if status is None and poe_level is None:
        raise HTTPException(422, "nothing to set: give status, poe_level, or both")
    note = (note or "").strip() or None
    vis = await visible_project_ids(session, user)
    changed, refused, unsupported = 0, [], []
    reasons: dict[int, str] = {}
    per_project: dict[str, list[int]] = {}
    # Findings that just FLIPPED to verified, captured as plain values
    # (the ORM rows expire on the commit below) so the channel can be told
    # once a finding is confirmed. This is the one line a `quality` channel
    # hears about a finding, in place of the unverified line it skipped.
    verified_now: list[tuple] = []
    for vid in ids[:2000]:
        v = (await session.execute(
            select(Vuln).where(Vuln.id == vid))).scalar_one_or_none()
        if v is None:
            refused.append(vid)
            continue
        t = await session.get(Target, v.target_id)
        if t is None or (vis is not None and not await visible_to(session, t, vis)):
            refused.append(vid)
            continue
        try:
            code = await assert_role_for_target(session, user, t.id, "user")
        except HTTPException:
            refused.append(vid)
            continue
        did = False
        if poe_level is not None and v.poe_level != poe_level:
            v.poe_level = poe_level
            did = True
        if status == "verified":
            # The claim the server checks rather than takes. persist=True
            # writes which quotes landed and when, so a refusal is itself
            # recorded evidence of what was missing.
            report = await verification.evaluate(session, v, persist=True)
            if report.supported and await traps.is_likely(session, t.id):
                # Trap-aware gate (4.2): the evidence is verbatim, but the host
                # is flagged a suspected honeypot, where a "success" is exactly
                # what it wants you to believe. Downgrade to could-not-determine
                # rather than promote — never auto-validate a trap's answer.
                if v.verification_status != "cannot_confirm":
                    v.verification_status = "cannot_confirm"
                    did = True
                unsupported.append(vid)
                reasons[vid] = ("target is flagged trap-likely (suspected "
                                "honeypot): a success here is "
                                "could-not-determine, not verified")
            elif report.supported:
                if v.verification_status != "verified":
                    v.verification_status = "verified"
                    did = True
                    verified_now.append(
                        (t.project_id, v.severity, t.host, v.title,
                         v.port, v.protocol, v.description, v.id))
            else:
                unsupported.append(vid)
                reasons[vid] = report.why
        elif status is not None and v.verification_status != status:
            v.verification_status = status
            did = True
        if did:
            await timeline.record(
                session, t.id, "vuln",
                f"{v.title}: verification "
                f"{status or v.verification_status}"[:400],
                detail=note, actor=user, source=f"vuln:{v.id}")
            changed += 1
            per_project.setdefault(code, []).append(v.id)
    await session.commit()
    await _record_judgement(
        session, user, "vuln.verification",
        f"verification {status or ''} {poe_level or ''}".strip(),
        per_project, note)
    # Announced AFTER the commit, so the channel is never told a finding is
    # verified before the row that says so is durable. `transition=True`:
    # the verbosity filter sends this only to `quality` channels (a debug
    # or default channel already heard about the finding when it was
    # recorded, and getting a second line now would be noise).
    if verified_now:
        proj_cache: dict[int, Project] = {}
        for pid, sev, host, title, port, proto, detail, vid in verified_now:
            if pid not in proj_cache:
                proj_cache[pid] = await session.get(Project, pid)
            pr = proj_cache[pid]
            if pr is not None:
                await slack.announce_finding(
                    session, pr, severity=sev, host=host, title=title,
                    port=port, protocol=proto, detail=detail, vuln_id=vid,
                    verified=True, transition=True)
    return changed, refused, unsupported, reasons


@router.patch("/vulns/{vuln_id}/verification", response_model=VulnDetail)
async def set_one_verification(vuln_id: int, body: VerificationIn,
                               user: User = Depends(get_current_user),
                               session: AsyncSession = Depends(get_session)):
    """Set one finding's verification status and/or POE level.

    `verified` is refused with a 422 naming what is missing when the
    bound proof/response and the verbatim quotes do not support it --
    which is the whole point of the status, so saying why is better than
    silently not changing it.
    """
    changed, refused, unsupported, reasons = await _set_verification(
        session, user, [vuln_id], body.status, body.poe_level, body.note)
    if vuln_id in unsupported:
        raise HTTPException(
            422, f"this finding cannot be verified: {reasons[vuln_id]}")
    await broker.publish("vulns", action="update", project=None)
    return await get_vuln(vuln_id, user=user, session=session)


@router.post("/vulns/verification", response_model=VerifyOut)
async def set_bulk_verification(body: VerificationIn,
                                user: User = Depends(get_current_user),
                                session: AsyncSession = Depends(get_session)):
    """The same verification across a selection.

    Cheap because it is the same per-finding write triage already does,
    with the `verified` enforcement run per finding: a selection marked
    `verified` sets the ones whose evidence supports it and reports the
    rest in `unsupported` rather than refusing the whole batch.
    """
    if not body.ids:
        raise HTTPException(422, "no findings given")
    changed, refused, unsupported, reasons = await _set_verification(
        session, user, body.ids, body.status, body.poe_level, body.note)
    await broker.publish("vulns", action="update", project=None)
    note = (f"{changed} updated"
            + (f", {len(unsupported)} not verified (evidence did not support "
               f"it)" if unsupported else "")
            + (f", {len(refused)} refused (no access)" if refused else ""))
    return VerifyOut(changed=changed, refused=refused,
                     unsupported=unsupported, note=note)


class VulnEdit(BaseModel):
    """What a person may change about a finding. Omitted fields stay.

    Triage keeps its own route (it records a judgement and has a bulk
    form); everything else a report reads is here.
    """
    title: str | None = Field(default=None, min_length=1, max_length=1000)
    description: str | None = Field(default=None, max_length=200_000)
    remediation: str | None = Field(default=None, max_length=200_000)
    severity: str | None = Field(default=None, max_length=16)
    status: str | None = Field(default=None, min_length=1, max_length=32)
    port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=8)
    external_id: str | None = Field(default=None, max_length=128)


@router.patch("/vulns/{vuln_id}", response_model=VulnDetail)
async def edit_vuln(vuln_id: int, body: VulnEdit,
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Edit a finding's text and fields: title, description, remediation,
    severity, status, port, protocol, external_id.

    Same permission model as triage and severity: write access to the
    target's project. Sending `null` for description, remediation, port,
    protocol or external_id clears it; omitting a field leaves it alone.
    A remediation written here is marked `manual`, so the automatic
    remediation writer never overwrites it.
    """
    v = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if v is None:
        raise HTTPException(404, "finding not found")
    t = await session.get(Target, v.target_id)
    if t is None:
        raise HTTPException(404, "target not found")
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, t, vis):
        raise HTTPException(403, "no access to this project")
    try:
        code = await assert_role_for_target(session, user, t.id, "user")
    except HTTPException:
        raise HTTPException(403, "no write access to this finding") from None

    changes = body.model_dump(exclude_unset=True)
    if "severity" in changes:
        sev = (changes["severity"] or "").lower()
        if sev not in SEVERITIES:
            raise HTTPException(422, f"severity is one of {', '.join(SEVERITIES)}")
        changes["severity"] = sev
    for k in ("title", "status", "severity"):
        if k in changes and changes[k] is None:
            raise HTTPException(422, f"{k} cannot be cleared")
    if "title" in changes:
        changes["title"] = changes["title"].strip()
    if "protocol" in changes and changes["protocol"]:
        changes["protocol"] = changes["protocol"].lower()
    changed = [k for k, val in changes.items() if getattr(v, k) != val]
    # Severity sent here is a person's choice like the dedicated route's,
    # so it is marked operator-set (#526) -- even unchanged, since sending
    # it is the judgement. This route carries no reason; one already
    # recorded is kept when the value does not move.
    if "severity" in changes:
        if v.severity_source != SEVERITY_OPERATOR and "severity" not in changed:
            changed.append("severity")
        operator_sets(v, changes.pop("severity"), None)
    for k in changed:
        if k in changes:
            setattr(v, k, changes[k])
    if "remediation" in changed:
        v.remediation_source = "manual" if v.remediation else None
        v.remediation_error = None
    if changed:
        await session.commit()
        await audit.record(session, "ui", "vuln.edit", user=user, commit=True,
                           project_code=code,
                           detail=f"edited {', '.join(changed)} on finding "
                                  f"{vuln_id} ({t.host})")
        await broker.publish("vulns", action="update", project=code, host=t.host)
    return await get_vuln(vuln_id, user=user, session=session)


class SecretOut(BaseModel):
    #: `detector` is the display name (app/secretdetector.py); the stored
    #: rule id, where there is one, is `detector_rule` on the list.
    """The credential behind a finding, when someone asks for it."""
    secret: str
    detector: str | None = None


def _reveal_or_409(sec) -> str:
    """The plaintext of a stored credential, preferring the sealed column.

    A row sealed under a key this instance no longer holds -- rotated, or a
    database moved to a host with a different key -- is an operational fact to
    surface, not a crash in the request that read it. `secretcrypto.reveal`
    raises for exactly that case and this turns it into a clear 409; a plain
    or openable row returns its value unchanged, so when encryption is off
    this is `sec.secret` and nothing more.
    """
    try:
        return secretcrypto.reveal(sec)
    except secretcrypto.SecretDecryptError as exc:
        raise HTTPException(409, str(exc)) from exc


#: Shown in a list in place of a sealed value that will not open, so one
#: unreadable row does not fail the whole page. Not a credential shape, and
#: the single-reveal endpoint still gives the real reason with a 409.
_UNOPENABLE = "⚠ encrypted — key missing or mismatched"


def _reveal_display(sec) -> str:
    """Plaintext for a bulk list, or a placeholder when it will not open."""
    try:
        return secretcrypto.reveal(sec)
    except secretcrypto.SecretDecryptError:
        return _UNOPENABLE


@router.get("/vulns/{vuln_id}/secret", response_model=SecretOut)
async def reveal_secret(vuln_id: int,
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """The actual credential behind a secret finding.

    Separate from the finding itself, and from `GET /vulns/{id}`,
    for one reason: a value returned by the detail endpoint is a
    value in every list, export and Slack message that endpoint
    feeds. Here it is returned only when somebody asks for this
    specific credential.

    **Three guards, and each is doing a different job.**

    `user` role, not `readonly` — reading a finding is reporting
    work and belongs to everyone on the engagement; reading the
    credential inside it is not, and a readonly account exists
    precisely so it can be handed out more freely.

    An audit entry BEFORE the value is returned, naming who and
    which finding. Rotating a leaked key, or explaining to a client
    who could have seen it, both need that record, and an audit
    written afterwards is one a failure can skip.

    The entry records the finding and the detector and **never the
    value** — an audit log every site admin can read is the last
    place a credential should end up, which is the whole reason it
    is not in the description either.
    """
    row = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "no such vulnerability")
    target = await session.get(Target, row.target_id)
    if target is None:
        raise HTTPException(404, "no such vulnerability")
    # Same visibility rule as the finding, then a stricter role on
    # top of it.
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, target, vis):
        raise HTTPException(404, "no such vulnerability")
    await assert_role_for_target(session, user, target.id, "user")

    sec = (await session.execute(select(FindingSecret).where(
        FindingSecret.vuln_id == vuln_id))).scalar_one_or_none()
    if sec is None:
        raise HTTPException(
            404, "this finding has no stored credential: it either predates "
                 "them being kept, or the detector reported a location "
                 "rather than a value")

    # Decrypt before the audit entry, so a row that cannot be opened fails
    # with a 409 and leaves no "revealed" record for a value nobody saw.
    plain = _reveal_or_409(sec)
    await audit.record(
        session, "ui", "finding.secret.reveal", user=user, commit=True,
        project_code=None,
        detail=(f"revealed the credential on finding {vuln_id} "
                f"({sec.detector or 'unknown detector'}) on "
                f"{target.host or target.id}"))
    return SecretOut(secret=plain, detector=secretdetector.canonical_detector(sec.detector))


class SecretIn(BaseModel):
    """A credential stored by hand against a finding."""
    secret: str = Field(min_length=1, max_length=8000)
    detector: str | None = Field(default=None, max_length=128)
    asset_url: str | None = Field(default=None, max_length=2000)
    path: str | None = Field(default=None, max_length=2000)
    line: int | None = None


@router.post("/vulns/{vuln_id}/secret", response_model=SecretOut, status_code=201)
async def store_secret(vuln_id: int, body: SecretIn,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Store or replace the credential on a finding by hand.

    The scanner path writes this row when its detector reports a value;
    this is the same row written by a person who found the key in a
    config file, an environment dump, or a client-side bundle and wants
    it kept beside the finding so the proof worker can use it.

    Upsert: one credential per finding. Re-storing replaces the value
    and origin rather than accumulating copies, which is what a re-scan
    does and what a person correcting a typo needs.
    """
    row = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "no such vulnerability")
    target = await session.get(Target, row.target_id)
    if target is None:
        raise HTTPException(404, "no such vulnerability")
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, target, vis):
        raise HTTPException(404, "no such vulnerability")
    await assert_role_for_target(session, user, target.id, "user")

    sec = (await session.execute(select(FindingSecret).where(
        FindingSecret.vuln_id == vuln_id))).scalar_one_or_none()
    if sec is None:
        sec = FindingSecret(vuln_id=vuln_id)
        session.add(sec)
    # Sealed when a key is configured, plaintext as before when it is not.
    secretcrypto.apply(sec, body.secret[:8000])
    sec.detector = secretdetector.stored_detector(body.detector) or "manual"
    sec.asset_url = body.asset_url[:2000] if body.asset_url else None
    sec.path = body.path[:2000] if body.path else None
    sec.line = body.line
    # A new value has not been validated, whatever the old one was. A
    # "valid" left over from the previous key would be a claim about a
    # credential nobody checked.
    sec.validation_status = sec.validator = sec.validation_contacted = None
    sec.validation_message = sec.validated_at = None

    await session.commit()
    await audit.record(
        session, "ui", "finding.secret.store", user=user, commit=True,
        project_code=None,
        detail=(f"stored a credential on finding {vuln_id} "
                f"({sec.detector}) on {target.host or target.id}"))
    # Echo the value just stored; when sealed, `sec.secret` is the empty
    # placeholder, so return what the caller gave rather than re-reading.
    return SecretOut(secret=body.secret[:8000],
                     detector=secretdetector.canonical_detector(sec.detector))


class SecretValidateIn(BaseModel):
    """Ask for one finding's credential to be checked against its issuer."""
    #: The operator's explicit confirmation that the client has permitted
    #: validating THIS credential, for an engagement whose rules of
    #: engagement do not permit secret validation in general. Recorded in
    #: the audit log against the caller's name, with the time. Ignored
    #: (and not needed) when `validate_secrets` is on.
    confirm: bool = False


class SecretValidateOut(BaseModel):
    """What was queued. Deliberately has no field that could carry the
    credential: the value never comes back from this route."""
    vuln_id: int
    task_id: int
    #: `pending` -- the verdict arrives when a Ghost runs the task, and is
    #: then on the finding (`secret_validation`, and the detail's
    #: `secret_validation_detail`).
    status: str
    #: `roe` -- the engagement permits it; `operator` -- this request's
    #: confirmation did.
    basis: str
    already_queued: bool = False


@router.post("/vulns/{vuln_id}/secret/validate", response_model=SecretValidateOut,
             status_code=202)
async def validate_secret(vuln_id: int, body: SecretValidateIn | None = None,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Check whether one secret finding's credential is live (issue #444).

    Queues a `secret_validate` task for a project Ghost, which fetches
    the credential over its own identity and runs the allow-listed,
    GET-only validator for its detector against that validator's one
    hard-coded provider host. The verdict is recorded on the finding --
    status, validator, hosts contacted -- and the finding is re-scored:
    valid -> high (critical for a cloud/admin kind), invalid -> low,
    anything else unchanged.

    Guards, in the order they bite:

    * the finding is visible to the caller and the caller holds `user`
      on it -- the same two checks the reveal route makes, because this
      sends the value somewhere even though it never shows it;
    * the engagement permits secret validation (`validate_secrets`), OR
      `confirm` is true -- and then the confirmation is written to the
      audit log with who and when before anything is queued;
    * the engagement's dates and technique ceiling, like every task.

    **Returns no credential, ever.** See `SecretValidateOut`.
    """
    body = body or SecretValidateIn()
    row = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "no such vulnerability")
    target = await session.get(Target, row.target_id)
    if target is None:
        raise HTTPException(404, "no such vulnerability")
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, target, vis):
        raise HTTPException(404, "no such vulnerability")
    await assert_role_for_target(session, user, target.id, "user")
    pr = await session.get(Project, target.project_id)
    try:
        out = await secretvalidate.request(
            session, vuln=row, target=target, project=pr, user=user,
            confirm=body.confirm)
    except secretvalidate.Refused as e:
        raise HTTPException(e.status, e.message) from e
    await session.commit()
    await broker.publish("vulns", action="update", project=pr.code,
                         host=target.host)
    await broker.publish("agents", action="task", project=pr.code)
    return SecretValidateOut(**out)


#: How much of a file the modal is given at once.
#:
#: A recovered original is a few hundred lines; a `raw` bundle is
#: routinely megabytes on ONE line. Sending the whole of the second
#: to a browser to highlight forty characters in the middle of it is
#: the case this cap exists for, and a window around the match is
#: strictly more useful than the first 120 kB of a minified file.
SOURCE_WINDOW = 120_000

#: Views of one asset, most readable first.
#:
#: `source` is what the developer wrote, `beautified` is our
#: reformatting of a bundle, `raw` is what the server sent. That is
#: also the order anybody wants to read them in, so it doubles as
#: the default choice.
VIEW_ORDER = ("source", "beautified", "raw")


class SourceView(BaseModel):
    """One readable rendering of the asset this credential is in."""
    origin: str
    path: str
    bytes: int
    #: Produced for this request rather than read from storage, which
    #: is a different claim about the line numbers: nothing else has
    #: ever seen them, so they cannot be quoted anywhere.
    generated: bool = False
    #: The file the finding was actually recorded against. Only this
    #: one has a meaningful `line`.
    recorded: bool = False


class SecretSourceOut(BaseModel):
    """The file a credential was found in, and where in it.

    `body` may be a WINDOW rather than the whole file -- see
    `SOURCE_WINDOW`. `offset` is where that window starts in the
    file, so the caller can number lines and resolve the match
    without having been sent the rest.
    """
    path: str
    #: raw | beautified | source. Not decoration: a line number from
    #: `beautified` names a line in a file WE produced, and saying so
    #: is the difference between sending somebody to their own source
    #: and sending them to our reformatting of it.
    origin: str
    #: True when this rendering was produced for this request.
    generated: bool = False
    #: The origin of the file the finding was RECORDED against, which
    #: is not always the one being shown. `line` belongs to that file
    #: and to no other.
    recorded_origin: str
    #: Every rendering that can be asked for, so the caller can offer
    #: the choice without guessing which exist.
    views: list[SourceView] = []
    asset_url: str | None = None
    line: int | None = None
    body: str
    #: Characters of the whole file, before any windowing.
    total: int
    #: Where `body` starts within the file, in characters, and which
    #: line that is. Both zero/one for an unwindowed file.
    offset: int = 0
    first_line: int = 1
    truncated: bool = False
    #: Where the credential sits INSIDE `body`, in characters, so the
    #: UI can highlight the value itself rather than a whole line.
    #: A minified bundle is one line of two megabytes; "line 1" names
    #: the entire file and is no help at all.
    match_start: int | None = None
    match_end: int | None = None
    #: Four answers, not two.
    #:
    #:   confirmed  the recorded file, value at the recorded line
    #:   moved      the recorded file, value at a DIFFERENT line --
    #:              re-fetched and shifted since the scan
    #:   found      a different rendering of the same asset. The
    #:              recorded line belongs to another file and is not
    #:              claimed here; the value was located by searching
    #:   absent     not in this body at all
    #:
    #: Collapsing `moved` into `confirmed` would scroll somebody
    #: confidently to the wrong place, and collapsing `found` into
    #: `confirmed` would quote a line number from a file the scanner
    #: never read.
    located: str


def _locate(body: str, sec, is_recorded: bool, value: str):
    """Where the credential sits in this text, and a window round it.

    `value` is the plaintext credential (decrypted by the caller), kept a
    parameter rather than read from `sec` so this stays a pure function and
    the one decryption happens once, at the endpoint boundary, where an
    unopenable row can be turned into a clear error.

    Shared by the asset path and the page path. They differ in how
    the text was obtained and in nothing else, and two copies of
    this would be two chances for `located` to come to mean
    different things in the two places a reader compares.

    -> (body, total, start, end, located, offset, truncated, first_line)
    """
    total = len(body)
    lines = body.split("\n")
    start = end_ = None
    located = "absent"
    if is_recorded and sec.line and 1 <= sec.line <= len(lines):
        at = lines[sec.line - 1].find(value)
        if at >= 0:
            start = sum(len(x) + 1 for x in lines[:sec.line - 1]) + at
            end_ = start + len(value)
            located = "confirmed"
    if start is None:
        at = body.find(value)
        if at >= 0:
            start, end_ = at, at + len(value)
            located = "moved" if is_recorded else "found"

    # Window around the match when the file is too big to send. An
    # unlocated secret in a huge file windows from the top: there is
    # nothing better to centre on, and `located` already says so.
    offset, truncated, first_line = 0, False, 1
    if total > SOURCE_WINDOW:
        truncated = True
        centre = start if start is not None else 0
        offset = max(0, centre - SOURCE_WINDOW // 2)
        whole = body
        body = whole[offset:offset + SOURCE_WINDOW]
        if start is not None:
            start, end_ = start - offset, (end_ or 0) - offset
        # Which line the window opens on, so the gutter counts from
        # the file's numbering and not from the window's.
        first_line = whole[:offset].count("\n") + 1
    return body, total, start, end_, located, offset, truncated, first_line


async def _page_source(session, user, vuln_id: int, target, sec,
                       body: str, value: str) -> SecretSourceOut:
    """The captured page a credential was found in.

    One view and no choice of renderings: a page body is the bytes
    the client's server sent, there is no source map behind it and
    no minified sibling to offer. Saying so with a single `page`
    view is better than presenting an empty switcher.

    The line number IS meaningful here -- `scan_pages` hands the
    scanner the stripped response body, which is exactly this -- so
    the recorded line is trusted the same way a recorded file's is.
    """
    body, total, start, end_, located, offset, truncated, first_line = \
        _locate(body, sec, True, value)
    await audit.record(
        session, "ui", "finding.secret.source", user=user, commit=True,
        project_code=None,
        detail=(f"read the source around the credential on finding {vuln_id} "
                f"(captured page) on {target.host or target.id}"))
    view = SourceView(origin="page", path=sec.path or sec.asset_url,
                      bytes=total, generated=False, recorded=True)
    return SecretSourceOut(
        path=view.path, origin="page", generated=False,
        recorded_origin="page", views=[view], asset_url=sec.asset_url,
        line=sec.line, body=body, total=total, offset=offset,
        first_line=first_line, truncated=truncated,
        match_start=start, match_end=end_, located=located)


def _origin_url_key(u: str) -> tuple[str, str, str]:
    """A URL reduced to what identifies the captured page behind a
    finding: scheme and authority case-folded (both are case-insensitive
    per RFC 3986), the path kept exactly (it is not), and query and
    fragment dropped.

    The query is dropped because the url recorded on a finding can carry
    a volatile token -- a Cloudflare challenge parameter, say -- that no
    stored capture of the same page repeats. Matching on the whole url
    then misses a page that is captured and present, and the endpoint
    blamed a deletion for it."""
    s = urlsplit(u)
    return (s.scheme.lower(), s.netloc.lower(), s.path)


@router.get("/vulns/{vuln_id}/secret/source", response_model=SecretSourceOut)
async def secret_source(vuln_id: int,
                        view: str | None = Query(
                            None, description="raw | beautified | source"),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """The source this credential was found in, positioned on it.

    Same guards as `reveal_secret`, and for the same reason rather
    than for symmetry: this returns a file that CONTAINS the
    credential, so it discloses everything that endpoint does and
    some of the surrounding code besides. A weaker check here would
    make the stricter one next door decorative.

    The file is located the way it was scanned. `assetwork` hands
    the scanners `(file.id, file.path, file.body)` one
    `WebAssetFile` at a time, so the `path` and `line` stored on the
    finding name that row exactly -- the asset by URL, then the file
    by path within it.

    **Views.** A secret found in a minified bundle is a secret on one
    line two megabytes long, which is not something anybody can read.
    The same bytes usually exist in a second form already -- the
    source map's originals, or the `.pretty` copy `assetfetch` writes
    when a bundle is minified and has no map -- so the readable one
    is offered by default and the others are offered beside it.

    Nothing is reformatted that does not need to be. `assetfetch`
    stores a `beautified` copy only when a file is minified AND no
    map gave us the originals, which means a readable rendering
    already exists for every case it recognised. The on-the-fly
    beautify below is for the files it did not -- rows written before
    that logic, or a bundle whose map has since gone -- and it is
    flagged as `generated` because its line numbers have never been
    stored and must not be quoted as though they had.
    """
    row = (await session.execute(
        select(Vuln).where(Vuln.id == vuln_id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "no such vulnerability")
    target = await session.get(Target, row.target_id)
    if target is None:
        raise HTTPException(404, "no such vulnerability")
    vis = await visible_project_ids(session, user)
    if vis is not None and not await visible_to(session, target, vis):
        raise HTTPException(404, "no such vulnerability")
    await assert_role_for_target(session, user, target.id, "user")

    sec = (await session.execute(select(FindingSecret).where(
        FindingSecret.vuln_id == vuln_id))).scalar_one_or_none()
    if sec is None:
        raise HTTPException(404, "this finding has no stored credential")
    if not sec.asset_url or not sec.path:
        raise HTTPException(
            404, "this finding predates the origin being stored as columns, "
                 "so the file it came from cannot be identified")
    # The plaintext, decrypted once: both the page path and the asset path
    # need it to locate the value in the source, and an unopenable row stops
    # here with a clear 409 rather than mislocating or crashing downstream.
    value = _reveal_or_409(sec)

    asset = (await session.execute(select(WebAsset).where(
        WebAsset.project_id == target.project_id,
        WebAsset.url == sec.asset_url))).scalar_one_or_none()

    # A finding from a PAGE, not from an asset file.
    #
    # `scan_pages` runs the same scanners over the body of every
    # captured 2xx exchange and files what they find through the same
    # `_file_vuln`, which stores the PAGE's url in `asset_url`. That
    # url is a `web_addresses` row and will never be in `web_assets`,
    # so the asset lookup above could not possibly succeed for one of
    # them -- and the 404 below told the operator the asset "was
    # removed, or the project was re-imported", which is a confident
    # explanation of something that never happened.
    #
    # On the live estate that was 87 of 1,588 stored credentials:
    # every one of them findable, none of them viewable, and all of
    # them blamed on a deletion. The evidence was in the captured
    # response the whole time.
    if asset is None:
        # Captured pages are scoped to a target, but a finding can be
        # filed under a different target row than the page was captured
        # on (a re-import makes fresh targets), so scope by PROJECT, as
        # the asset lookup above does, not by this finding's target.
        # `targetshare.in_project` is that project scope done right: a
        # host HELD by the project or SHARED into it, never a bare
        # per-project equality, which misses every shared host (and
        # which sharetest.py rejects for exactly that reason).
        # A stored response body in EITHER form: plaintext in `response`, or
        # sealed in `response_enc` (`app/trafficcrypto.py`). When no key is
        # set every `*_enc` is NULL, so this is the same set of rows as before.
        _has_response = or_(WebAddress.response.is_not(None),
                            WebAddress.response_enc.is_not(None))
        base_q = (select(WebAddress)
                  .join(Target, Target.id == WebAddress.target_id)
                  .where(in_project(target.project_id), _has_response))
        # The scanner read `assetwork.response_body` of whichever capture
        # it was handed; newest wins here and below because that is the
        # one a re-scan would read now. Exact url first.
        page = (await session.execute(
            base_q.where(WebAddress.url == sec.asset_url)
            .order_by(WebAddress.id.desc()).limit(1))).scalar_one_or_none()
        # Then the same PAGE under a different url string. The recorded
        # asset_url can carry a volatile query token and its scheme/host
        # case can differ from the capture's, so match on `_origin_url_key`
        # -- scheme+host folded, path exact, query and fragment dropped.
        # Narrow to the host in SQL so this never loads more than one
        # host's captures, pull id+url only (never the response bodies),
        # and take the newest row whose key matches.
        want = _origin_url_key(sec.asset_url)
        if page is None and want[1]:
            prefix = f"{want[0]}://{want[1]}"
            rows = (await session.execute(
                select(WebAddress.id, WebAddress.url)
                .join(Target, Target.id == WebAddress.target_id)
                .where(in_project(target.project_id),
                       _has_response,
                       func.lower(WebAddress.url).like(prefix + "%"))
                .order_by(WebAddress.id.desc()))).all()
            hit = next((wid for wid, wurl in rows
                        if _origin_url_key(wurl) == want), None)
            if hit is not None:
                page = await session.get(WebAddress, hit)
        if page is None:
            # Say only what is known. A capture of this page may be
            # present but hold no response body (filed by reference, or
            # the fetch failed), which is not the same as the page being
            # gone -- and the old wording blamed a deletion for both.
            captured = False
            if want[1]:
                prefix = f"{want[0]}://{want[1]}"
                for wurl in (await session.execute(
                        select(WebAddress.url)
                        .join(Target, Target.id == WebAddress.target_id)
                        .where(in_project(target.project_id),
                               func.lower(WebAddress.url).like(
                                   prefix + "%")))).scalars():
                    if _origin_url_key(wurl) == want:
                        captured = True
                        break
            if captured:
                raise HTTPException(
                    404, "a capture of the page this credential came from is "
                         "in the project, but it holds no stored response body "
                         "(the page was known by reference, or the fetch "
                         "failed), so there is no source to show")
            raise HTTPException(
                404, "this credential's origin could not be matched to an "
                     "asset or a captured page in the project: the capture it "
                     "was found in may have been superseded or removed, or the "
                     "project re-imported since the scan")
        # Prefer the sealed body and decrypt, else the plaintext column
        # (`app/trafficcrypto.py`); an unopenable body is a clean 422.
        try:
            page_response = trafficcrypto.reveal(page, "response")
        except trafficcrypto.WebBodyDecryptError as exc:
            raise HTTPException(422, str(exc)) from exc
        return await _page_source(
            session, user, vuln_id, target, sec,
            assetwork.response_body(page_response or ""), value)

    # Every stored file of this asset that has contents. Ordered so a
    # scanned row comes first, which is the one a line number came
    # from if two ever shared a path.
    files = (await session.execute(
        select(WebAssetFile)
        .where(WebAssetFile.asset_id == asset.id,
               WebAssetFile.body.is_not(None))
        .order_by(WebAssetFile.scanned_at.is_(None),
                  WebAssetFile.id))).scalars().all()

    recorded = next((f for f in files if f.path == sec.path), None)
    if recorded is None:
        raise HTTPException(
            404, "the file is recorded but its contents are not: the asset "
                 "was known by reference and never pulled back, or the "
                 "fetch failed")

    # The choice offered. The recorded file always, plus this asset's
    # raw and beautified renderings -- at most three. NOT every source
    # a map produced: those are a hundred different files and only one
    # of them holds this value, so offering them all would be offering
    # ninety-nine wrong answers.
    chosen: dict[str, WebAssetFile] = {}
    for f in files:
        if f is recorded or f.origin in ("raw", "beautified"):
            chosen.setdefault(f.origin, f)
    # The recorded file wins its own slot even if another row of the
    # same origin sorted first.
    chosen[recorded.origin] = recorded

    generated_body: str | None = None
    if "beautified" not in chosen:
        raw = chosen.get("raw")
        if raw and raw.body and assetfetch.looks_minified(raw.body):
            pretty = assetfetch.beautify(raw.body)
            if pretty and pretty != raw.body:
                generated_body = pretty

    def _describe(origin: str) -> SourceView:
        if origin == "beautified" and generated_body is not None:
            return SourceView(origin=origin, path=f"{chosen['raw'].path}.pretty",
                              bytes=len(generated_body), generated=True,
                              recorded=False)
        f = chosen[origin]
        return SourceView(origin=origin, path=f.path, bytes=len(f.body or ""),
                          generated=False, recorded=f is recorded)

    available = [o for o in VIEW_ORDER
                 if o in chosen or (o == "beautified" and generated_body)]
    views = [_describe(o) for o in available]

    # What to show. An explicit `view` wins; otherwise the most
    # readable available, which is what VIEW_ORDER is sorted by. The
    # recorded file is NOT the default when a more readable rendering
    # of the same bytes exists -- reading the credential in context is
    # the whole point, and one line of two megabytes is not context.
    want = view if view in available else available[0]

    if want == "beautified" and generated_body is not None:
        body, shown_path, shown_generated = (
            generated_body, f"{chosen['raw'].path}.pretty", True)
    else:
        f = chosen[want]
        body, shown_path, shown_generated = (f.body or ""), f.path, False
    is_recorded = (not shown_generated) and chosen.get(want) is recorded

    # Where the value actually is, rather than where it was recorded.
    # The recorded line is checked FIRST, and only on the recorded
    # file: on any other rendering it names a line in a different
    # file, so the only honest way to find the value there is to look
    # for it. Checking the line first also means an unchanged file
    # reports `confirmed` when the same value appears more than once,
    # instead of resolving to whichever copy came first.
    body, total, start, end_, located, offset, truncated, first_line = \
        _locate(body, sec, is_recorded, value)

    await audit.record(
        session, "ui", "finding.secret.source", user=user, commit=True,
        project_code=None,
        detail=(f"read the source around the credential on finding {vuln_id} "
                f"({shown_path}) on {target.host or target.id}"))

    return SecretSourceOut(
        path=shown_path, origin=want, generated=shown_generated,
        recorded_origin=recorded.origin, views=views,
        asset_url=sec.asset_url,
        line=sec.line if is_recorded else None,
        body=body, total=total, offset=offset, first_line=first_line,
        truncated=truncated, match_start=start, match_end=end_,
        located=located)


class SecretRow(BaseModel):
    """One stored credential, with where it came from."""
    vuln_id: int
    secret: str
    #: The display name -- one per kind of credential, whichever scanner
    #: found it (app/secretdetector.py). Grouping "by type" keys on this.
    detector: str | None = None
    #: What the scanner actually said, when it differs from `detector`
    #: (`np.jwt.1` behind "JSON Web Token"): the rule id is the precise
    #: provenance and what the validator keys on, so it is shown, not lost.
    detector_rule: str | None = None
    #: NULL means the origin was never recorded in columns -- a row
    #: written before they existed whose description did not parse.
    #: Distinct from "no URL", and rendered as such.
    asset_url: str | None = None
    path: str | None = None
    line: int | None = None
    host: str | None = None
    project_code: str
    severity: str
    triage: str
    title: str
    #: The same three states the findings table shows, from the same
    #: helper -- a credential is a finding, and two places reporting
    #: its proof differently is two places one of which is wrong.
    poc_state: str = "Not Available"
    poc_detail: str | None = None
    poc_id: int | None = None
    #: A proof has been asked for and the worker has not reached it.
    #: Distinct from "no proof": one is nobody asked, the other is a
    #: queue.
    poc_requested: bool = False
    #: valid | invalid | undetermined | skipped | pending | not_run.
    #: See app/secretvalidate.py.
    validation: str | None = None
    #: yes | no | unknown | pending | not_run -- `validation` said as the
    #: answer to "is this key live" (#541). See secretvalidate.live_of.
    live: str | None = None
    validator: str | None = None
    validation_contacted: list[str] = []
    #: When the verdict was reached, and by whom the triage was set: a
    #: validator's name (`validator:<name>`) when it was automatic.
    validated_at: datetime | None = None
    triage_by: str | None = None


#: What a chained column filter may reach on the secrets list.
#:
#: The credential itself is deliberately NOT here: `secret` is what the
#: endpoint exists to hand over, and filtering on it would be a way to
#: search for a fragment of a key by typing that fragment -- exactly
#: the discovery-by-accident the value was kept out of the findings
#: list to avoid. The origin, the detector, the severity and the
#: triage verdict are all fair game; those are how an operator tells a
#: real credential from a false positive.
_SECRETS_FILTERABLE = {
    "detector": FindingSecret.detector,
    "asset_url": FindingSecret.asset_url,
    "path": FindingSecret.path,
    "host": Target.host,
    "project_code": Project.code,
    "severity": Vuln.severity,
    "triage": Vuln.triage,
    "title": Vuln.title,
    # NULL is "not run", and the filter says so in the same word the
    # column shows rather than making the caller ask for a NULL.
    "validation": func.coalesce(FindingSecret.validation_status,
                                secretvalidate.NOT_RUN),
}


async def _secrets_filterable(session: AsyncSession) -> dict:
    """`_SECRETS_FILTERABLE` with `detector` filtering on the DISPLAY name.

    The list shows "JSON Web Token" for rows stored as `JWT` and
    `np.jwt.1`; a filter on what is shown has to match all three, or
    filtering on a group returns a third of it. The stored values are
    few (finding_secrets is hundreds of rows), so the mapping is read
    once per request and pushed into SQL as a CASE over literals --
    every filter operator then works on the display name unchanged.
    """
    raws = (await session.execute(
        select(FindingSecret.detector).distinct())).scalars().all()
    mapping = secretdetector.canonical_map(raws)
    if not mapping:
        return _SECRETS_FILTERABLE
    expr = case(mapping, value=FindingSecret.detector,
                else_=FindingSecret.detector)
    return {**_SECRETS_FILTERABLE, "detector": expr}


@router.get("/secrets", response_model=list[SecretRow])
async def list_secrets(project: str | None = Query(None),
                       filters: str | None = Query(
                           None,
                           description='chained column filters, as JSON: '
                                       '[{"field":"triage","op":"=",'
                                       '"value":"false_positive"}]'),
                       logic: str = Query("and", pattern="^(and|or)$"),
                       limit: int = Query(5000, ge=1, le=50000),
                       offset: int = Query(0, ge=0),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Every stored credential the caller may see, with its origin.

    **This returns credentials in bulk and in clear, and that is a
    real widening of what `GET /vulns/{id}/secret` deliberately kept
    narrow.** It is here because the opposite is worse in practice:
    the job this serves is "we have several hundred of these, which
    are real and which belong to the same system", and doing it one
    audited click at a time means it does not get done, which is how
    a live key stays in a report for a week. The same argument
    already decided bulk triage.

    What is kept from the narrow version, because it still works at
    this size:

    `user` on the project, never `readonly` -- and enforced per
    project rather than once, so a caller with mixed roles gets the
    credentials from the engagements they work on and nothing from
    the ones they were only shown. A readonly account exists to be
    handed out freely and must not become a way to read every key on
    the estate.

    An audit entry BEFORE the values are returned, recording the
    count and the projects. One line per bulk read rather than one
    per credential: the question it has to answer later is "who
    could have seen this key", and a row naming the project and the
    time answers that.

    It is NOT in the vulns list, and the value is still absent from
    `description`. A credential here is a credential in one response
    to one deliberate request; a credential there is one in every
    export, report and Slack message.
    """
    vis = await visible_project_ids(session, user)
    stmt = (select(FindingSecret, Vuln, Target.host, Project.code)
            .join(Vuln, Vuln.id == FindingSecret.vuln_id)
            .join(Target, Target.id == Vuln.target_id)
            .join(Project, Project.id == Target.project_id))
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    # The triage verdict lives on the finding, not the secret -- a
    # credential is a finding, and "is this a false positive" is a
    # question about the finding. Applied here, before the role filter
    # below, so a readonly account that cannot see the value still gets
    # the same row set as one that can.
    stmt = apply_filters(stmt, filters, await _secrets_filterable(session),
                         logic)
    # Newest first: the reason to open this list is almost always a
    # sweep that just finished.
    stmt = stmt.order_by(FindingSecret.id.desc()).limit(limit).offset(offset)
    rows = (await session.execute(stmt)).all()

    # The role check is per project and the result is cached, because
    # the alternative is one ACL lookup per credential and these
    # arrive in the hundreds.
    allowed: dict[int, bool] = {}
    out: list[SecretRow] = []
    # One query for the whole list, not one per credential: these
    # arrive in the hundreds and a lookup each would be hundreds of
    # round trips for a column.
    pocs = await _pocs_for(session, [v.id for _, v, _, _ in rows])
    for sec, vuln, host, code in rows:
        pid = (await session.get(Target, vuln.target_id)).project_id
        if pid not in allowed:
            role = await effective_role(session, user, pid)
            allowed[pid] = ROLE_ORDER.get(role or "", -1) >= ROLE_ORDER["user"]
        if not allowed[pid]:
            continue
        out.append(SecretRow(
            vuln_id=vuln.id, secret=_reveal_display(sec),
            detector=secretdetector.canonical_detector(sec.detector),
            detector_rule=(sec.detector if sec.detector
                           != secretdetector.canonical_detector(sec.detector)
                           else None),
            asset_url=sec.asset_url, path=sec.path, line=sec.line,
            host=host, project_code=code, severity=vuln.severity,
            triage=vuln.triage, title=vuln.title,
            poc_state=pocwork.availability(pocs.get(vuln.id)),
            poc_detail=pocwork.why_unconfirmed(pocs.get(vuln.id)),
            poc_id=(pocs.get(vuln.id).id if pocs.get(vuln.id) else None),
            poc_requested=(vuln.poc_requested_at is not None
                           and vuln.id not in pocs),
            validation=secretvalidate.state_of(sec),
            live=secretvalidate.live_of(sec),
            validator=sec.validator,
            validation_contacted=secretvalidate.contacted(sec),
            validated_at=sec.validated_at, triage_by=vuln.triage_by))

    if out:
        codes = sorted({r.project_code for r in out})
        await audit.record(
            session, "ui", "finding.secret.list", user=user, commit=True,
            project_code=codes[0] if len(codes) == 1 else None,
            detail=(f"listed {len(out)} credential(s) in clear across "
                    f"{', '.join(codes)}"))
    return out


@router.post("/vulns", response_model=VulnOut, status_code=201,
             description=FINDING_OR_INTEL)
async def create_vuln(body: VulnCreate, project: str = Query(...),
                      pr: Project = Depends(require_project("user")),
                      session: AsyncSession = Depends(get_session)):
    t = await _target_for(session, project, body.host)
    v = Vuln(target_id=t.id, **body.model_dump(exclude={"host"}))
    try:
        # Inside a savepoint so the unique (target_id, external_id) index
        # (#441) turns a duplicate into a clean 409 rather than a 500 at
        # commit. Only hit when a caller supplies an external_id that is
        # already on this host; a null external_id is exempt.
        async with session.begin_nested():
            session.add(v)
            await session.flush()
    except IntegrityError:
        raise HTTPException(
            409, "a finding with this external_id already exists on this "
                 "host; update it instead") from None
    # The exploration graph: a hand-filed finding becomes a `finding` node
    # anchored to its host, so coverage reads it as a finding and the
    # lineage/frontier views can walk it. Additive and best-effort -- it
    # rolls back only itself on conflict, never this write.
    await lineage.emit_finding(session, pr.id, vuln_id=v.id, title=v.title,
                               target_id=t.id, service_id=None,
                               endpoint=None, source="manual")
    await session.commit()
    await broker.publish("vulns", action="create", host=t.host, project=project)

    # Announced here as well as on import. Wiring only the import path
    # meant a finding an operator recorded by hand — which is how you
    # log something you found yourself, and usually the most important
    # kind — went to Slack silently. Caught by posting a real critical
    # into a real channel and watching nothing arrive.
    #
    # No severity floor, unlike an import: a person filing one finding
    # has already decided it is worth recording, where a scanner
    # filing six thousand has not.
    await slack.announce_finding(
        session, pr, severity=v.severity, host=t.host, title=v.title,
        port=v.port, protocol=v.protocol, detail=v.description, vuln_id=v.id,
        verified=(v.verification_status == "verified"))

    # A finding somebody typed in. No scanner is responsible for
    # looking for it again, so its lifecycle reads `unconfirmed` and
    # no sweep will ever close it -- which is the point: a person's
    # finding is not something a tool gets to resolve.
    return _vuln_out(
        (await session.execute(_base(Vuln).where(Vuln.id == v.id))).first())


class SecretFindingCreate(BaseModel):
    """A credential and its finding, in one call.

    The two halves are the same question an operator asks: "I found a
    key on this host, keep it." Splitting that into `POST /vulns` plus
    `POST /vulns/{id}/secret` means the second call needs the id the
    first one just handed back, and a credential is not useful without
    its finding. So the endpoint takes both at once.

    The finding's fields are exactly `VulnCreate`'s minus the host,
    which is here as its own field because it also picks -- or makes --
    the target. `secret` is the value itself, kept out of
    `description` for the same reason every other credential is: a
    description is listed, searched, exported and pasted into Slack,
    and a key in one of those is a live key.
    """
    host: str = Field(min_length=1, max_length=255)
    title: str
    severity: str = "info"
    status: str = "open"
    triage: str = "needs_investigating"
    port: int | None = None
    protocol: str | None = None
    description: str | None = None
    remediation: str | None = None
    external_id: str | None = None
    file_path: str | None = None
    line_number: int | None = None
    secret: str = Field(min_length=1, max_length=8000)
    detector: str | None = Field(default=None, max_length=128)
    asset_url: str | None = Field(default=None, max_length=2000)
    path: str | None = Field(default=None, max_length=2000)
    line: int | None = None

    @field_validator("severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        return norm_sev(v)


class SecretFindingOut(BaseModel):
    """The finding that was made, with the credential it carries.

    `VulnOut` on purpose rather than a hand-built dict: the listing and
    the detail pane read this shape, and an endpoint that invents its
    own is the one that drifts from them. The value comes back because
    the caller just sent it and needs to know it landed; the guards on
    `GET /vulns/{id}/secret` still apply to reading it later.
    """
    finding: VulnOut
    secret: SecretOut


@router.post("/secrets/finding", response_model=SecretFindingOut, status_code=201)
async def create_secret_finding(body: SecretFindingCreate,
                                project: str = Query(...),
                                pr: Project = Depends(require_project("user")),
                                user: User = Depends(get_current_user),
                                session: AsyncSession = Depends(get_session)):
    """Record a credential and its finding in one call.

    `POST /vulns` files the finding; `POST /vulns/{id}/secret` stores
    the value on it. This is both, so an API caller -- or an agent --
    can keep what it found without round-tripping for an id.

    The target must already exist, which is deliberate: making a host
    and filing a credential against it in the same breath would hide
    scope mistakes, and `POST /vulns` already answers "no such target"
    for exactly this reason.

    Everything else follows the two endpoints it replaces: the finding
    is announced to Slack with no severity floor (a person found this),
    an audit entry names who stored what on which host, and the value
    goes to `finding_secrets` rather than the description.
    """
    t = await _target_for(session, project, body.host)
    v = Vuln(target_id=t.id, title=body.title[:1000], severity=body.severity,
             status=body.status, triage=body.triage, port=body.port,
             protocol=body.protocol, description=body.description,
             remediation=body.remediation, external_id=body.external_id,
             file_path=body.file_path, line_number=body.line_number)
    sec = FindingSecret(vuln_id=None,
                        detector=(secretdetector.stored_detector(body.detector)
                                  or "manual"),
                        asset_url=body.asset_url[:2000] if body.asset_url else None,
                        path=body.path[:2000] if body.path else None, line=body.line)
    # Sealed when a key is configured, plaintext as before when it is not.
    secretcrypto.apply(sec, body.secret[:8000])
    try:
        # Savepoint so a duplicate external_id (#441) is a 409, not a 500.
        async with session.begin_nested():
            session.add(v)
            await session.flush()            # the id, so the secret can name it
    except IntegrityError:
        raise HTTPException(
            409, "a finding with this external_id already exists on this "
                 "host; update it instead") from None
    sec.vuln_id = v.id
    session.add(sec)
    await session.flush()                    # before the lineage savepoint,
    # so a best-effort lineage rollback can never undo the credential.
    # A credential finding is a finding too: give the exploration graph its
    # `finding` node, anchored to the host, same as `create_vuln`.
    await lineage.emit_finding(session, pr.id, vuln_id=v.id, title=v.title,
                               target_id=t.id, source="manual")
    await audit.record(
        session, "api", "finding.secret.store", user=user,
        detail=(f"stored a credential on finding {v.id} "
                f"({sec.detector}) on {t.host}"))
    await session.commit()
    await broker.publish("vulns", action="create", host=t.host, project=project)

    # Same reasoning as `create_vuln`: a person filing one finding has
    # already decided it is worth recording. The credential itself is
    # not in the message; only the title and where it is.
    await slack.announce_finding(
        session, pr, severity=v.severity, host=t.host, title=v.title,
        port=v.port, protocol=v.protocol, detail=v.description, vuln_id=v.id,
        verified=(v.verification_status == "verified"))

    row = (await session.execute(_base(Vuln).where(Vuln.id == v.id))).first()
    return SecretFindingOut(
        finding=_vuln_out(row),
        secret=SecretOut(
            secret=body.secret[:8000],
            detector=secretdetector.canonical_detector(sec.detector)))


@router.delete("/vulns/{vuln_id}", status_code=204)
async def delete_vuln(vuln_id: int, user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    v = await session.get(Vuln, vuln_id)
    if not v:
        raise HTTPException(404, f"no vuln {vuln_id}")
    code = await assert_role_for_target(session, user, v.target_id, "user")
    await session.delete(v)
    await session.commit()
    await broker.publish("vulns", action="delete", project=code)


@router.get("/pocs", response_model=Page[PocOut])
async def list_pocs(
    project: str | None = Query(None),
    q: str | None = Query(None),
    host: str | None = Query(None),
    status: str | None = Query(None),
    sort: str | None = Query("host"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    limit: int = Query(20000, ge=0),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    stmt = _base(Poc)
    vis = await visible_project_ids(session, user)
    if vis is not None:
        stmt = stmt.where(in_projects(vis))
    if project:
        pr = await resolve_project(session, project)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        stmt = stmt.where(in_project(pr.id))
    if host:
        stmt = stmt.where(Target.host == normalise_host(host))
    if status:
        stmt = stmt.where(Poc.status == status.lower())
    stmt = apply_search(stmt, q, [Target.host, Project.code, Poc.title, Poc.status,
                                  Poc.path, Poc.notes])
    stmt = apply_sort(stmt, sort, order, {
        "host": Target.host, "project_code": Project.code, "title": Poc.title,
        "status": Poc.status, "exit_code": Poc.exit_code, "updated_at": Poc.updated_at,
    }).order_by(Poc.id)
    rows, total = await paginate(session, stmt, limit, offset)
    return Page[PocOut](items=[_poc_out(r) for r in rows], total=total,
                        limit=limit, offset=offset)


@router.post("/pocs", response_model=PocOut, status_code=201)
async def create_poc(body: PocCreate, project: str = Query(...),
                     _: Project = Depends(require_project("user")),
                     session: AsyncSession = Depends(get_session)):
    t = await _target_for(session, project, body.host)
    if body.vuln_id is not None:
        await _vuln_on_target(session, body.vuln_id, t.id)
    if body.template:
        # The same checks an edit gets. A script created here is NOT
        # approved: whoever (or whatever) wrote it, a person approves
        # its text before it runs. app/pocscript.py.
        try:
            if pocscript.is_script(body.language):
                body.template = pocscript.check(body.language, body.template)
            else:
                from ..agent.pocbuild import check
                body.template = check(body.template)
        except Exception as e:                   # noqa: BLE001
            raise HTTPException(422, f"this will not run: {e}") from e
    p = Poc(target_id=t.id, **body.model_dump(exclude={"host"}))
    session.add(p)
    await session.commit()
    await broker.publish("pocs", action="create", host=t.host, project=project)
    if p.vuln_id is not None:
        # The findings "proven" rollup reads pocs.vuln_id, so it has to
        # hear that a finding just gained a proof.
        await broker.publish("vulns", action="update", host=t.host,
                             project=project)
    return _poc_out((await session.execute(_base(Poc).where(Poc.id == p.id))).first())


class PocRequest(BaseModel):
    """Prove one finding, now."""
    #: Where to point it. Omitted, the host and port on the finding
    #: decide — which is right for a web finding and guessable for
    #: anything else, so an operator who knows better may say.
    url: str | None = None


@router.post("/vulns/{vuln_id}/poc", response_model=dict, status_code=201)
async def build_poc(vuln_id: int, body: PocRequest | None = None,
                    project: str = Query(...),
                    pr: Project = Depends(require_project("user")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Write a proof for this finding and queue it for validation.

    The per-finding half of `auto_poc`. Same code, same checks, same
    high-priority task; what differs is that somebody asked for this
    one rather than a floor covering it.

    **Both halves of the agent are required and the refusal says
    which is missing.** Without a model there is nothing to write the
    template; without a Ghost online there is nothing to run it, and
    the proof would sit reading "not validated" with no way to tell
    that from a failure. A 409 naming the missing half is actionable;
    a proof that silently never validates is not.

    `user`, not `readonly`. This writes a template and queues traffic
    at the client — see `roe.IMPACT["poc"]`, which classes it
    `state_changing` for the same reason.
    """
    from ..agent.pocbuild import Rejected
    from ..agent.pocworker import _configured, build_one

    vuln = (await session.execute(
        select(Vuln).join(Target, Target.id == Vuln.target_id)
        .where(Vuln.id == vuln_id, in_project(pr.id)))
    ).scalar_one_or_none()
    if vuln is None:
        raise HTTPException(404, f"no finding {vuln_id} in {pr.code}")

    if not await _configured():
        raise HTTPException(
            409, "no model is configured, so there is nothing to write the "
                 "proof. Set one in Site Config → Agent.")
    live = (await session.execute(
        select(Agent.id).where(Agent.project_id == pr.id,
                               Agent.status == "online").limit(1))).first()
    if live is None:
        raise HTTPException(
            409, f"no Ghost is online for {pr.code}, so a proof could be "
                 f"written but never run. It would read 'not validated' "
                 f"for ever, which is indistinguishable from one that "
                 f"failed. Bring an agent up and ask again.")

    target = await session.get(Target, vuln.target_id)
    host = (body.url if body and body.url else None) or target.host
    try:
        poc = await build_one(session, vuln, pr, host)
    except Rejected as e:
        # Not a server error: the model answered and the answer may
        # not be run. Said plainly so the operator knows whether to
        # write one by hand.
        raise HTTPException(
            422, f"no proof was written: {e}") from e
    await session.commit()
    await broker.publish("pocs", action="create", project=pr.code, id=poc.id)
    await broker.publish("agents", action="task", project=pr.code)
    await audit.record(session, "ui", "poc.build", user=user, commit=True,
                       project_code=pr.code,
                       detail=f"queued a proof for finding {vuln_id} "
                              f"against {poc.target_url}")
    return {"id": poc.id, "target_url": poc.target_url,
            "status": "queued for validation"}


#: One click, one ceiling. A group request is a person pointing at a
#: row, and the rows here are an estate: a single host on a large
#: engagement carries thousands of findings, and proving all of them
#: means thousands of model calls and thousands of checks fired at a
#: client from one click. Above this the answer is a floor (`auto_poc`), which is the
#: control that was built to say "everything this bad, for ever" --
#: so the refusal names the number and points at it rather than
#: quietly doing part of the job.
MAX_GROUP_REQUEST = 2000


class PocGroupRequest(BaseModel):
    """Which findings to prove. Exactly one selector.

    The three selectors are the three ways the Vulns page is read --
    by target, by vulnerability, and the credentials list -- so a
    request is phrased the same way as the row it was clicked on
    rather than as a list of ids the browser had to assemble.

    `vuln_ids` is the explicit form, and is what Secrets uses: a
    credential is one finding, and "validate this cred" names it.
    """
    #: Every finding on this host, in this project.
    host: str | None = None
    #: Every finding with this title AT this severity. Both, because
    #: the by-vuln rollup groups on the pair -- the same title at two
    #: severities is two rows with two different host lists.
    title: str | None = None
    severity: str | None = None
    #: Named findings.
    vuln_ids: list[int] | None = Field(default=None, max_length=MAX_GROUP_REQUEST)
    #: What the proof should claim about a credential.
    #:
    #: `exposure` — the key is still served at that URL. Sends nothing
    #: of the client's anywhere and is the default.
    #: `auth` — the key still works, which can only be shown by
    #: presenting it. Ignored for findings that are not credentials.
    mode: str = Field(default="exposure", pattern="^(exposure|auth)$")
    #: The clicked rollup's search and filters, so a host or title group
    #: is the findings that row counted. Ignored with `vuln_ids`.
    q: str | None = None
    filters: str | None = None
    logic: str = Field(default="and", pattern="^(and|or)$")


class PocGroupOut(BaseModel):
    """What the request did, counted three ways.

    "Queued 12" alone is misleading on a row reading 400: the other
    388 are not lost, they already have proofs or were already asked
    for. Saying so is the difference between a button that looks
    broken and one that reports a no-op.
    """
    #: Findings newly flagged by this call.
    requested: int
    #: Already had a proof, so nothing to ask for.
    already_proved: int
    #: Already asked for and still waiting on the worker.
    already_requested: int
    note: str


@router.post("/vulns/poc/request", response_model=PocGroupOut)
async def request_group_pocs(body: PocGroupRequest, project: str = Query(...),
                             pr: Project = Depends(require_project("user")),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Ask for proofs of a whole group of findings.

    The group half of `POST /vulns/{id}/poc`. That one writes a proof
    inside the request, which is right for one finding and impossible
    for four hundred -- each proof is a model call, and a request
    that made them inline would hold a connection open for an hour
    and lose the lot if it dropped.

    So this records the ASK and returns. `pocworker` drains the
    requests ahead of its floor sweep. What the operator gets back is
    a count, not a proof, and the note says so -- a button that
    claimed to have proved four hundred findings in 200 ms would be
    lying about the one thing that matters here.

    **Both halves of the agent are required, same as the single-finding
    route.** Without a model there is nothing to write the templates;
    without a Ghost online they would be written and never run, and a
    proof reading "not validated" for ever is indistinguishable from
    one that was run and settled nothing.

    `user`, never `readonly`: this queues traffic at the client.
    """
    from ..agent.pocworker import _configured

    picked = [k for k, v in (("host", body.host), ("title", body.title),
                             ("vuln_ids", body.vuln_ids)) if v]
    if len(picked) != 1:
        raise HTTPException(
            422, "name exactly one group: a host, a title with its severity, "
                 f"or a list of finding ids — got {picked or 'none'}")
    if body.title and not body.severity:
        raise HTTPException(
            422, "a title needs its severity: the same title at two "
                 "severities is two different groups of findings")

    if not await _configured():
        raise HTTPException(
            409, "no model is configured, so there is nothing to write the "
                 "proofs. Set one in Site Config → Agent.")
    live = (await session.execute(
        select(Agent.id).where(Agent.project_id == pr.id,
                               Agent.status == "online").limit(1))).first()
    if live is None:
        raise HTTPException(
            409, f"no Ghost is online for {pr.code}, so the proofs would be "
                 f"written and never run. Bring an agent up and ask again.")

    stmt = (select(Vuln.id, Vuln.poc_requested_at,
                   select(Poc.id).where(Poc.vuln_id == Vuln.id)
                   .exists().label("proved"))
            .join(Target, Target.id == Vuln.target_id)
            .where(in_project(pr.id)))
    if body.vuln_ids:
        stmt = stmt.where(Vuln.id.in_(body.vuln_ids))
    else:
        if body.host:
            stmt = stmt.where(Target.host == normalise_host(body.host))
            filterable = _BY_TARGET_FILTERABLE
        else:
            stmt = stmt.where(Vuln.title == body.title,
                              Vuln.severity == body.severity)
            filterable = _BY_TITLE_FILTERABLE
        # The same scope the rollup counted (#12).
        stmt = apply_search(stmt, body.q, [Target.host, Vuln.title, Vuln.severity])
        if not filters_mention_triage(body.filters):
            stmt = stmt.where(counts_toward_totals())
        stmt = apply_filters(stmt, body.filters, filterable, body.logic)
    rows = (await session.execute(stmt)).all()
    if not rows:
        raise HTTPException(404, f"no findings in {pr.code} match that group")

    proved = [r for r in rows if r.proved]
    asked = [r for r in rows if not r.proved and r.poc_requested_at is not None]
    todo = [r.id for r in rows
            if not r.proved and r.poc_requested_at is None]
    if len(todo) > MAX_GROUP_REQUEST:
        raise HTTPException(
            422,
            f"that group is {len(todo)} findings without a proof, over the "
            f"{MAX_GROUP_REQUEST} this route will queue in one click. Each "
            f"one is a model call and a check fired at the client. Narrow "
            f"it, or set an Auto PoC floor — that is the control for "
            f"'everything this severity, for ever'.")

    if todo:
        await session.execute(
            update(Vuln).where(Vuln.id.in_(todo))
            .values(poc_requested_at=func.now(),
                    poc_request_mode=body.mode))
        await session.commit()
        await broker.publish("pocs", action="request", project=pr.code)
        await audit.record(
            session, "ui", "poc.request", user=user, commit=True,
            project_code=pr.code,
            detail=f"asked for {body.mode} proofs of {len(todo)} "
                   f"finding(s) — "
                   f"{picked[0]}={body.host or body.title or len(todo)}")

    note = (f"{len(todo)} queued. A proof is written by a model and run by "
            f"a Ghost, one at a time — these will appear over the next few "
            f"minutes, not now."
            + (" Each one presents the stored credential to the host it was "
               "found on; any that can only be checked against a "
               "third-party service will say so rather than send it there."
               if body.mode == "auth" else "")
            if todo else
            "Nothing to queue: every finding in this group already has a "
            "proof or has already been asked for.")
    return PocGroupOut(requested=len(todo), already_proved=len(proved),
                       already_requested=len(asked), note=note)


class PocDetail(BaseModel):
    """One proof, with the script in it."""
    id: int
    vuln_id: int | None
    target_id: int
    host: str
    project_code: str
    title: str
    #: Not Available | Available, Confirmed | Available, Not Confirmed.
    state: str
    detail: str | None
    #: The nuclei template, as YAML. None when the build was refused
    #: -- the row exists to record that a proof was attempted and
    #: could not be written, which is a different thing from a proof
    #: nobody has asked for.
    template: str | None
    #: nuclei | python | bash
    language: str = "nuclei"
    #: SHA-256 of `template`. Approving a script means sending this
    #: back, so what is approved is exactly what was looked at.
    script_sha256: str | None = None
    #: Scripts only: is the CURRENT text the approved text? Always true
    #: for a nuclei template, which needs no approval.
    approved: bool = True
    approved_by: str | None = None
    approved_at: str | None = None
    target_url: str | None
    #: The operator's script path and notes (PocEdit can change both).
    path: str | None = None
    notes: str | None = None
    exit_code: int | None
    verdict: str | None
    validated_at: str | None
    updated_at: str | None
    #: The newest Ghost task that ran (or is waiting to run) this proof:
    #: its state, and once it reports, the matches it came back with.
    #: Only `GET /pocs/{id}` fills it in; null when it was never run.
    last_run: dict | None = None


#: How many matches `last_run` carries. A template that matched every
#: page of a crawl is still answered by the first few and the count.
_RUN_HITS = 20


async def _last_poc_run(session: AsyncSession, project_id: int,
                        poc_id: int) -> dict | None:
    """The newest `poc` task for this proof, as something to read.

    Found by its `poc_id` argument. Both writers (`run_poc` below and
    `pocworker`) serialise the args with `poc_id` first, so a prefix
    match narrows it in SQL and the JSON is still checked here before a
    row is believed -- a LIKE is a filter, not an identification.

    What comes back is the ghost's own report, which already keeps only
    the fields that identify a match (`pocHits` in ghost/internal/tasks/
    poc.go) and has had any stored credential redacted on the agent.
    """
    rows = (await session.execute(
        select(AgentTask).where(
            AgentTask.project_id == project_id, AgentTask.kind == "poc",
            AgentTask.args.like(f'{{"poc_id": {int(poc_id)},%'))
        .order_by(AgentTask.id.desc()).limit(5))).scalars().all()
    for t in rows:
        try:
            if int(json.loads(t.args or "{}").get("poc_id") or 0) != poc_id:
                continue
        except (ValueError, TypeError, AttributeError):
            continue
        out: dict = {
            "task_id": t.id, "state": t.status, "error": t.error,
            "summary": t.summary,
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "finished_at": t.finished_at.isoformat() if t.finished_at else None,
        }
        try:
            body = (json.loads(t.output) or {}).get("poc") if t.output else None
        except (ValueError, TypeError, AttributeError):
            body = None
        if isinstance(body, dict):
            hits = [h for h in (body.get("hits") or []) if isinstance(h, dict)]
            out.update({
                "target": body.get("target"),
                "exit_code": body.get("exit_code"),
                "verdict": body.get("verdict"),
                "why": body.get("why") or None,
                "matches": len(hits),
                "hits": hits[:_RUN_HITS],
                "hits_truncated": len(hits) > _RUN_HITS,
            })
        return out
    return None


class PocEdit(BaseModel):
    """What an operator may change about a proof by hand.

    The template, the title, the target, the finding it proves, and
    the descriptive `path`/`notes` -- nothing that would make the row
    claim a RESULT. `exit_code`,
    `validated_at` and `verdict` are what a RUN produced and are not
    editable: a proof whose verdict can be typed in is not evidence of
    anything.

    `template` is optional so a proof can be LINKED to its finding (or
    re-titled) WITHOUT resubmitting its script. That matters because
    rewriting the script clears the verdict (below), and a confirmed
    proof has to be able to gain a `vuln_id` without losing its
    confirmation.
    """
    template: str | None = Field(default=None, min_length=1, max_length=200_000)
    title: str | None = Field(default=None, max_length=500)
    target_url: str | None = Field(default=None, max_length=2000)
    #: Switch what the proof is written in. Ignored without a template.
    language: Literal["nuclei", "python", "bash"] | None = None
    #: The finding this proof proves, on the SAME target. Send null to
    #: unlink; omit to leave the link unchanged. Validated server-side.
    vuln_id: int | None = None
    #: Where the proof's script lives on the operator's side, and the
    #: free-text notes. Both are descriptive columns -- neither claims a
    #: result -- and until #493 no write path reached them, so renaming a
    #: script meant editing the database by hand. Omit to leave as is;
    #: send null or an empty string to clear.
    path: str | None = Field(default=None, max_length=1000)
    notes: str | None = Field(default=None, max_length=200_000)


async def _poc_for(session: AsyncSession, poc_id: int,
                   pr: Project) -> tuple[Poc, Target]:
    poc = await session.get(Poc, poc_id)
    if poc is None:
        raise HTTPException(404, f"no proof {poc_id}")
    target = await session.get(Target, poc.target_id)
    if target is None or not await is_member(session, target, pr.id):
        # Scoped to the project like every other id here: a proof id
        # must not be a way to read another engagement's work.
        raise HTTPException(404, f"no proof {poc_id} in {pr.code}")
    return poc, target


async def _poc_detail(session: AsyncSession, poc: Poc, target: Target,
                      code: str) -> PocDetail:
    approver = None
    if poc.approved_by_id:
        u = await session.get(User, poc.approved_by_id)
        approver = u.username if u else None
    script = pocscript.is_script(poc.language)
    return PocDetail(
        id=poc.id, vuln_id=poc.vuln_id, target_id=poc.target_id,
        host=target.host, project_code=code, title=poc.title,
        state=pocwork.availability(poc),
        detail=pocwork.why_unconfirmed(poc),
        template=poc.template, language=poc.language or "nuclei",
        script_sha256=pocscript.sha256(poc.template) if poc.template else None,
        approved=pocscript.approved(poc),
        approved_by=approver if script else None,
        approved_at=(poc.approved_at.isoformat()
                     if script and poc.approved_at else None),
        target_url=poc.target_url, path=poc.path, notes=poc.notes,
        exit_code=poc.exit_code, verdict=poc.verdict,
        validated_at=poc.validated_at.isoformat() if poc.validated_at else None,
        updated_at=poc.updated_at.isoformat() if poc.updated_at else None)


@router.get("/pocs/{poc_id}", response_model=PocDetail)
async def get_poc(poc_id: int, project: str = Query(...),
                  pr: Project = Depends(require_project("readonly")),
                  _: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """One proof, with its script.

    `readonly` to READ it. Running it needs `user`, and so does
    editing -- see below.
    """
    poc, target = await _poc_for(session, poc_id, pr)
    out = await _poc_detail(session, poc, target, pr.code)
    out.last_run = await _last_poc_run(session, pr.id, poc.id)
    return out


@router.patch("/pocs/{poc_id}", response_model=PocDetail)
async def edit_poc(poc_id: int, body: PocEdit, project: str = Query(...),
                   pr: Project = Depends(require_project("user")),
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Save an edited proof, and/or link it to its finding.

    The script is checked by the same `pocbuild.check` a model's answer
    goes through, and refused the same way: the agent image has no
    interpreter, nuclei's `code` protocol is never enabled, and a
    template with no matcher matches nothing and would read as FIXED.

    **Editing the SCRIPT clears the verdict.** What the last run said
    was about the script that ran, and keeping it against a changed one
    would show a confirmation for code that was never confirmed. But
    `template` is optional: linking a proof to its finding, or
    re-titling it, is not editing the script and does NOT clear the
    verdict -- so a confirmed proof can gain a `vuln_id` and keep its
    confirmation.
    """
    from ..agent.pocbuild import Rejected, check

    poc, target = await _poc_for(session, poc_id, pr)
    changed = False
    if body.template is not None:
        language = body.language or poc.language or "nuclei"
        try:
            if pocscript.is_script(language):
                template = pocscript.check(language, body.template)
            else:
                template = check(body.template)
        except (Rejected, pocscript.ScriptRejected) as e:
            raise HTTPException(422, f"this will not run: {e}") from e
        changed = ((poc.template or "") != template
                   or (poc.language or "nuclei") != language)
        poc.template = template
        poc.language = language
        if changed:
            # A changed script is not the script anybody approved.
            poc.approved_by_id = None
            poc.approved_at = None
            poc.approved_sha256 = None
    if body.title is not None:
        poc.title = body.title.strip()[:500] or poc.title
    if body.target_url is not None:
        poc.target_url = body.target_url.strip()[:2000] or None
    # `model_fields_set`, not `is not None`, so an explicit null clears
    # the column while an omitted field leaves it alone. Neither of these
    # is a script edit, so neither touches the verdict.
    if "path" in body.model_fields_set:
        poc.path = (body.path or "").strip()[:1000] or None
    if "notes" in body.model_fields_set:
        poc.notes = (body.notes or "").strip() or None
    # Linking is not a script edit. `model_fields_set` tells an explicit
    # null (unlink) from an omitted field (leave as is), and a link to a
    # finding on another target is refused the same way create is. This
    # path never clears the verdict, which is the whole point of letting
    # a confirmed proof gain a `vuln_id`.
    linked = ("vuln_id" in body.model_fields_set
              and body.vuln_id != poc.vuln_id)
    if linked:
        if body.vuln_id is not None:
            await _vuln_on_target(session, body.vuln_id, poc.target_id)
        poc.vuln_id = body.vuln_id
    if changed:
        poc.exit_code = None
        poc.validated_at = None
        poc.verdict = None
        poc.status = "unconfirmed"
    await session.commit()
    await audit.record(session, "ui", "poc.edit", user=user, commit=True,
                       project_code=pr.code,
                       detail=f"edited the proof for {target.host} "
                              f"(proof {poc_id})")
    await broker.publish("pocs", action="update", project=pr.code, id=poc.id)
    if poc.vuln_id or changed or linked:
        # The findings table carries proven-state (pocs.vuln_id) and the
        # confirmation state, so it has to hear when either moves -- a
        # script edit that un-confirms, or a link added or cleared.
        await broker.publish("vulns", action="update", project=pr.code,
                             host=target.host)
    return await _poc_detail(session, poc, target, pr.code)


@router.post("/pocs/{poc_id}/run", response_model=dict, status_code=202)
async def run_poc(poc_id: int, body: PocRequest | None = None,
                  project: str = Query(...),
                  pr: Project = Depends(require_project("user")),
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Run this script against its target, now.

    Distinct from `POST /vulns/{id}/poc`, which ASKS A MODEL to write
    a new one. This runs the script that is there -- which is what an
    operator who has just edited it wants, and the only way an edited
    proof ever gets a verdict.

    No model is needed, so the only requirement is a Ghost: the image
    has nuclei and this host does not, and a proof that runs from
    Oddjob would be traffic at the client from the wrong address.

    `user`, not `readonly`. This sends traffic at the client -- see
    `roe.IMPACT["poc"]`.
    """
    # The same priority `auto_poc` queues at. A proof an operator is
    # sitting in front of waiting for should not queue behind a scan.
    from ..agent.pocworker import PRIORITY

    poc, target = await _poc_for(session, poc_id, pr)
    if not (poc.template or "").strip():
        raise HTTPException(
            409, "this proof has no script to run. It records that one was "
                 "attempted and could not be written; write one in the "
                 "editor, or ask for a new proof from the finding.")

    if not pocscript.approved(poc):
        raise HTTPException(
            409, f"this {poc.language} script has not been approved. A "
                 f"person reads and approves the exact text of a script "
                 f"before it runs at the client; any edit needs approving "
                 f"again. Approve it in the proof's editor.")

    live = (await session.execute(
        select(Agent.id).where(Agent.project_id == pr.id,
                               Agent.status == "online").limit(1))).first()
    if live is None:
        raise HTTPException(
            409, f"no Ghost is online for {pr.code}, so there is nothing to "
                 f"run it on. Oddjob does not run proofs itself: the agent "
                 f"image has nuclei and this host does not, and traffic "
                 f"from here comes from the wrong address.")

    url = ((body.url if body and body.url else None)
           or poc.target_url or target.host)
    queued = url_args(str(url))
    # The scope list, at queue time. The heartbeat checks `url` again
    # before handing the task over (it is one of `scopegate.TARGET_KEYS`),
    # but a URL naming a host the engagement may not touch is better
    # refused here, to the person who typed it, than left in the queue
    # to be refused later where nobody is looking. A URL that does not
    # parse is left to that later check rather than refused on a
    # technicality: the runner also accepts a bare host.
    try:
        dest = parse_url(queued["url"])
    except BadUrl:
        dest = None
    if dest is not None:
        await assert_allowed(session, pr.id, dest.host,
                             "running a proof against")
    poc.target_url = str(url)[:2000]
    # Queued, not run. Everything a Ghost does is a task, and a
    # synchronous run would hold the request open for however long
    # nuclei takes against a host that may not answer.
    task = AgentTask(
        agent_id=None, project_id=pr.id, requested_by=user.id,
        kind="poc", priority=PRIORITY, status="queued",
        args=json.dumps({"poc_id": poc.id, **queued,
                         "template": poc.template,
                         "language": poc.language or "nuclei"}))
    session.add(task)
    await session.flush()
    task_id = task.id
    await session.commit()
    await audit.record(session, "ui", "poc.run", user=user, commit=True,
                       project_code=pr.code,
                       detail=f"ran the proof for {target.host} against "
                              f"{poc.target_url} (proof {poc_id})")
    await broker.publish("agents", action="task", project=pr.code)
    await broker.publish("pocs", action="run", project=pr.code, id=poc.id)
    return {"ok": True, "id": poc.id, "task_id": task_id,
            "target_url": poc.target_url,
            "note": "queued at high priority. The verdict lands here when "
                    "a Ghost has run it."}


class PocApproveIn(BaseModel):
    #: The `script_sha256` of the text being approved, as shown. If the
    #: script has changed since it was read, the hashes differ and
    #: nothing is approved.
    sha256: str = Field(min_length=64, max_length=64)


@router.post("/pocs/{poc_id}/approve", response_model=PocDetail)
async def approve_poc(poc_id: int, body: PocApproveIn,
                      project: str = Query(...),
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Approve a script proof's exact text, so it may run.

    Only scripts need this; a nuclei template is declarative and runs
    without it. Approval is of the TEXT: the hash sent must be the
    hash of the script as it is now, and any later edit un-approves
    it. No agent or MCP tool calls this -- a model may write a script,
    and a person decides whether it runs. See app/pocscript.py.
    """
    poc, target = await _poc_for(session, poc_id, pr)
    if not pocscript.is_script(poc.language):
        raise HTTPException(422, "only script proofs (python, bash) need "
                                 "approving; a nuclei template runs as is")
    if not (poc.template or "").strip():
        raise HTTPException(409, "there is no script to approve")
    now = pocscript.sha256(poc.template)
    if body.sha256.lower() != now:
        raise HTTPException(409, "the script has changed since you read it. "
                                 "Reload it, read it again, and approve "
                                 "what is there now.")
    poc.approved_sha256 = now
    poc.approved_by_id = user.id
    poc.approved_at = datetime.now(UTC)
    await session.commit()
    await audit.record(session, "ui", "poc.approve", user=user, commit=True,
                       project_code=pr.code,
                       detail=f"approved the {poc.language} script for "
                              f"{target.host} (proof {poc_id}, sha256 "
                              f"{now[:16]}…)")
    await broker.publish("pocs", action="update", project=pr.code, id=poc.id)
    return await _poc_detail(session, poc, target, pr.code)


class PocConfirmIn(BaseModel):
    """What an operator records when they have confirmed a proof by hand.

    The script was run outside the platform — against a staging host,
    in a browser, with a tool the agent image does not carry — and the
    operator is telling the record so. `verdict` is what they saw; it
    becomes the row's verdict because that is where a reader looks for
    "what did this proof show". `exit_code` defaults to 0 (reproduced)
    because the only reason to confirm by hand is that it worked.
    """
    verdict: str = Field(min_length=1, max_length=4000)


@router.post("/pocs/{poc_id}/confirm", response_model=PocDetail)
async def confirm_poc(poc_id: int, body: PocConfirmIn,
                      project: str = Query(...),
                      pr: Project = Depends(require_project("user")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Record that an operator confirmed this proof by hand.

    Distinct from `POST /pocs/{id}/run`, which asks a Ghost to run the
    script and report back. This is for the case where the operator has
    already run it — in a browser, against staging, with curl — and is
    telling the record so. The row gets `exit_code=0` and
    `validated_at=now`, which is what makes `availability()` read
    "Available, Confirmed", and the operator's own words become the
    verdict.

    The same permission model as editing: the caller must be able to
    write to the target's project.
    """
    from datetime import UTC, datetime

    poc, target = await _poc_for(session, poc_id, pr)
    if not (poc.template or "").strip():
        raise HTTPException(422, "this proof has no script to confirm")
    poc.exit_code = 0
    poc.validated_at = datetime.now(UTC)
    poc.status = "confirmed"
    poc.verdict = body.verdict.strip()[:4000]
    await session.commit()
    await audit.record(session, "ui", "poc.confirm", user=user, commit=True,
                       project_code=pr.code,
                       detail=f"manually confirmed the proof for {target.host} "
                              f"(proof {poc_id}): {body.verdict.strip()[:200]}")
    await broker.publish("pocs", action="update", project=pr.code, id=poc.id)
    if poc.vuln_id:
        await broker.publish("vulns", action="update", project=pr.code,
                             host=target.host)
    return await _poc_detail(session, poc, target, pr.code)


@router.delete("/pocs/{poc_id}", status_code=204)
async def delete_poc(poc_id: int, user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    p = await session.get(Poc, poc_id)
    if not p:
        raise HTTPException(404, f"no poc {poc_id}")
    code = await assert_role_for_target(session, user, p.target_id, "user")
    await session.delete(p)
    await session.commit()
    await broker.publish("pocs", action="delete", project=code)
