"""Many reports from one selection: every finding that matches, not one form each.

Every selector is optional and an empty one means "no restriction": no
findings picked is every finding, no severity is any severity, no target is
all targets. Findings triaged false positive or verified benign never match
(`triagecounts.counts_toward_totals`, the rule every other total uses).

What one report covers is `group_by`:

    finding  one report per matching finding (the default for a finding type)
    target   one report per target that has a matching finding
    all      one report covering every match (the default for other types)

`preview` and creation run the same `_plan`, so the number the operator is
shown is the number that gets made. Above `CONFIRM_ABOVE` creation is refused
unless `confirm_count` states that number, and a stated number that is no
longer true is refused too. The check is here rather than in the browser so
that an API or MCP caller cannot make hundreds of reports by accident.

A large or AI-drafted batch runs as a task on the event loop, one report and
one transaction at a time. Its progress is held in memory (one worker
process): a restart loses the progress record and whatever had not been
created yet, never a report already committed.
"""
from __future__ import annotations

import asyncio
import logging
import re
import uuid
from dataclasses import dataclass, field
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import db, findingtraffic
from ..db import get_session
from ..models import Project, ReportPack, Target, User, Vuln
from ..reports import drafting
from ..security import effective_role, get_current_user, require_project
from ..targetshare import in_project
from ..triagecounts import counts_toward_totals
from . import reports as store
from . import reports_draft as draftapi

log = logging.getLogger("oddjob.reports_bulk")

router = APIRouter(prefix="/api/reports/bulk", tags=["reports"])

#: More reports than this needs the count stated back.
CONFIRM_ABOVE = 10
#: One batch. Past this the selection is narrowed, not confirmed.
MAX_REPORTS = 500
#: Progress records kept in memory.
MAX_JOBS = 50
#: One finding's description or remediation in a pre-filled report.
MAX_FIELD = 6000

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(_SEVERITIES)}

_Id = Annotated[int, Field(strict=True, ge=1, le=2_147_483_647)]
GroupBy = Literal["finding", "target", "all"]


class BulkReport(BaseModel):
    #: Optional only when the project has exactly one report type of its own.
    pack_revision_id: _Id | None = None
    finding_ids: list[_Id] = Field(default_factory=list, max_length=5000)
    severities: list[store.Severity] = Field(default_factory=list, max_length=5)
    target_ids: list[_Id] = Field(default_factory=list, max_length=100)
    group_by: GroupBy | None = None
    #: Alone when one report results, otherwise a prefix on each title.
    title: str | None = Field(None, max_length=store.MAX_TITLE)
    #: Authored text for every report. Empty: filled in from the findings.
    markdown: str = Field("", max_length=store.MAX_MARKDOWN)
    #: Have the configured model write each report (subject to the budget).
    draft: bool = False
    text: str | None = Field(None, max_length=drafting.MAX_NOTES)
    #: The number of reports the caller agreed to.
    confirm_count: int | None = Field(None, ge=0)


class Preview(BaseModel):
    count: int
    findings: int
    targets: int
    excluded_dismissed: int
    group_by: GroupBy
    pack_revision_id: int
    by_severity: dict[str, int]
    sample_titles: list[str]
    confirm_required: bool
    confirm_above: int = CONFIRM_ABOVE
    max_reports: int = MAX_REPORTS


class Failure(BaseModel):
    title: str
    error: str


class Job(BaseModel):
    job_id: str
    project_code: str
    status: Literal["running", "done", "stopped"]
    total: int
    report_ids: list[int] = []
    failures: list[Failure] = []
    #: Why the rest was not attempted, when `status` is "stopped".
    stopped_reason: str | None = None


@dataclass
class _Item:
    title: str
    severity: str | None
    finding_ids: list[int] = field(default_factory=list)
    target_ids: list[int] = field(default_factory=list)


@dataclass
class _Plan:
    pack_revision_id: int
    group_by: GroupBy
    items: list[_Item]
    findings: int
    targets: int
    excluded: int


_jobs: dict[str, Job] = {}
#: Projects with a batch in progress: a double click must not make two sets.
_busy: set[int] = set()
#: Held so a running task is not garbage collected.
_tasks: set[asyncio.Task] = set()


def _title(prefix: str, name: str, many: bool) -> str:
    if not prefix:
        return name[:store.MAX_TITLE]
    return (f"{prefix}: {name}" if many else prefix)[:store.MAX_TITLE]


def _highest(severities) -> str | None:
    known = [s for s in severities if s in _RANK]
    return min(known, key=_RANK.__getitem__) if known else None


async def _plan(session: AsyncSession, project_id: int, body: BulkReport) -> _Plan:
    """What the selection matches. Reads only; preview and creation share it."""
    pack_id = body.pack_revision_id
    if pack_id is None:
        pack_id = await store._default_pack_revision(session, project_id)
        if pack_id is None:
            raise HTTPException(422, "choose a report type")
    pack = await store._project_pack_revision(session, project_id, pack_id)
    kinds = pack.manifest.get("kinds") or []
    group_by: GroupBy = body.group_by or ("finding" if "finding" in kinds else "all")
    if body.draft and body.markdown:
        raise HTTPException(422, "give authored markdown or ask for drafts, not both")

    where = [in_project(project_id)]
    target_ids = list(dict.fromkeys(body.target_ids))
    if target_ids:
        await store._target_labels(session, project_id, target_ids)  # 404 outside the project
        where.append(Vuln.target_id.in_(target_ids))
    finding_ids = list(dict.fromkeys(body.finding_ids))
    if finding_ids:
        found = set((await session.execute(
            select(Vuln.id).join(Target, Target.id == Vuln.target_id)
            .where(Vuln.id.in_(finding_ids), in_project(project_id)))).scalars())
        if len(found) != len(finding_ids):
            raise HTTPException(404, "one or more selected findings were not found in this project")
        where.append(Vuln.id.in_(finding_ids))
    if body.severities:
        where.append(Vuln.severity.in_(body.severities))

    # No descriptions here: a preview of thousands of findings stays small.
    rows = (await session.execute(
        select(Vuln.id, Vuln.target_id, Vuln.severity, Vuln.title, Target.host,
               counts_toward_totals().label("counts"))
        .join(Target, Target.id == Vuln.target_id).where(*where))).all()
    matched = sorted((r for r in rows if r.counts),
                     key=lambda r: (_RANK.get(r.severity, len(_RANK)), r.id))

    prefix = (body.title or "").strip()
    items: list[_Item] = []
    if group_by == "finding":
        items = [_Item(_title(prefix, r.title, len(matched) > 1),
                       _highest([r.severity]), [r.id], [r.target_id]) for r in matched]
    elif matched:
        groups: dict[int, list] = {}
        for r in matched:
            groups.setdefault(r.target_id if group_by == "target" else 0, []).append(r)
        name = (await session.execute(
            select(ReportPack.name).where(ReportPack.id == pack.pack_id))).scalar_one()
        for group in groups.values():
            targets = list(dict.fromkeys(r.target_id for r in group))
            if len(targets) > draftapi.MAX_TARGETS:
                raise HTTPException(
                    422, f"the matches span {len(targets)} targets and one report links at most "
                         f"{draftapi.MAX_TARGETS}; narrow the selection or group by target")
            if group_by == "all":
                title = prefix or name
            elif prefix:
                title = _title(prefix, group[0].host, len(groups) > 1)
            else:
                title = f"{name}: {group[0].host}"[:store.MAX_TITLE]
            items.append(_Item(title, _highest(r.severity for r in group),
                               [r.id for r in group], targets))
    if body.draft and any(len(i.finding_ids) > drafting.MAX_FINDINGS for i in items):
        raise HTTPException(
            422, f"a drafted report takes at most {drafting.MAX_FINDINGS} findings; "
                 "narrow the selection or make one report per finding")
    return _Plan(pack_id, group_by, items, len(matched),
                 len({r.target_id for r in matched}), len(rows) - len(matched))


# ---------------------------------------------------------------- content
def _clip(value: str | None, limit: int, empty: str) -> str:
    value = (value or "").replace("\x00", "").strip()
    if not value:
        return empty
    if len(value) > limit:
        value = value[:limit].rstrip() + " (truncated)"
    # Stored text must not add headings to the report's own structure.
    return re.sub(r"(?m)^([ \t]{0,3})#", r"\1\\#", value)


def _compose(sections: list[str], findings: list, traffic: dict | None = None) -> str:
    """A report body from stored facts. What is not stored is left to write."""
    limit = max(200, min(MAX_FIELD, 200_000 // max(1, len(findings))))

    def each(text) -> str:
        if len(findings) == 1:
            return text(findings[0])
        return "\n\n".join(f"### {_clip(f.title, 300, '')}\n\n{text(f)}" for f in findings)

    def where(f) -> str:
        return f.host + (f" ({f.port}/{f.protocol or 'tcp'})" if f.port else "")

    def rating(f) -> str:
        line = f"Severity: {f.severity}."
        if f.cvss_vector:
            note = ", model-suggested and not confirmed" if f.cvss_source == "model" else ""
            line += f" CVSS 3.1 {f.cvss_score:.1f} ({f.cvss_vector}){note}."
        return line

    out = []
    for section in sections or ["Description", "Affected target", "Remediation"]:
        name = section.casefold()
        if "identifier" in name or name == "title":
            body = "\n".join(f"- {_clip(f.title, 300, '')}" for f in findings)
        elif "target" in name or "scope" in name:
            body = "\n".join(f"- {w}" for w in dict.fromkeys(where(f) for f in findings))
        elif "findings" in name:
            body = "\n".join(f"- {f.severity}: {_clip(f.title, 300, '')} ({where(f)})"
                             for f in findings)
        elif "description" in name or "summary" in name:
            body = each(lambda f: _clip(f.description, limit, "No description is recorded."))
        elif "impact" in name or "severity" in name:
            body = each(rating)
        elif "remediation" in name:
            body = each(lambda f: _clip(f.remediation, limit, "No remediation is recorded."))
        elif traffic and ("evidence" in name or "proof" in name or "reproduc" in name):
            body = each(lambda f: "\n".join(map(findingtraffic.line, traffic.get(f.id, [])))
                        or "No captured exchange is linked.")
        else:
            body = "Not yet written."
        out.append(f"## {section}\n\n{body}")
    text = "\n\n".join(out)
    if len(text) > store.MAX_MARKDOWN:
        text = text[:store.MAX_MARKDOWN - 40].rstrip() + "\n\n(truncated)"
    return text


# ---------------------------------------------------------------- creation
async def _create_one(item: _Item, body: BulkReport, pack_id: int,
                      project_id: int, user_id: int) -> int | None:
    """One report in its own transaction. None: its findings no longer match."""
    async with db.SessionLocal() as session:
        # Access can be withdrawn while a batch is running.
        project, user = await draftapi._scope(session, project_id, user_id)
        rows = (await session.execute(
            select(Vuln.id, Vuln.title, Vuln.severity, Vuln.description, Vuln.remediation,
                   Vuln.port, Vuln.protocol, Vuln.cvss_vector, Vuln.cvss_score,
                   Vuln.cvss_source, Vuln.target_id, Target.host)
            .join(Target, Target.id == Vuln.target_id)
            .where(Vuln.id.in_(item.finding_ids), in_project(project_id),
                   counts_toward_totals()))).all()
        if not rows:
            return None
        order = {i: n for n, i in enumerate(item.finding_ids)}
        rows = sorted(rows, key=lambda r: order[r.id])
        targets = list(dict.fromkeys(r.target_id for r in rows))
        if body.draft:
            made = await draftapi.create_draft(
                draftapi.DraftReport(
                    pack_revision_id=pack_id, title=item.title,
                    finding_ids=[r.id for r in rows], text=body.text,
                    target_ids=targets, severity=item.severity),
                project_id, user_id, session)
            return made.id
        pack = await store._project_pack_revision(session, project_id, pack_id)
        sections = [str(s) for s in (pack.manifest.get("required_sections") or [])]
        report = await store._insert_report(
            session, project, user, title=item.title,
            markdown=body.markdown or _compose(
                sections, rows, await findingtraffic.of(session, [r.id for r in rows])),
            severity=item.severity,
            pack_rev=pack, targets=await store._target_labels(session, project_id, targets))
        await session.commit()
        return report.id


async def _run(job: Job, plan: _Plan, body: BulkReport, project_id: int, user_id: int) -> None:
    try:
        for n, item in enumerate(plan.items, 1):
            try:
                made = await _create_one(item, body, plan.pack_revision_id, project_id, user_id)
            except HTTPException as exc:
                # A budget, a provider or lost access fails every one after it too.
                if exc.status_code in (401, 403, 404, 409, 503):
                    job.status, job.stopped_reason = "stopped", str(exc.detail)
                    return
                job.failures.append(Failure(title=item.title, error=str(exc.detail)))
                continue
            if made is None:
                job.failures.append(Failure(
                    title=item.title, error="its findings were dismissed or removed"))
            else:
                job.report_ids.append(made)
            if n % 25 == 0:
                await store._publish("create", job.project_code)
            await asyncio.sleep(0)
        job.status = "done"
    except Exception:                                       # noqa: BLE001
        log.exception("bulk report job %s failed", job.job_id)
        job.status, job.stopped_reason = "stopped", "an unexpected error; see the server log"
    finally:
        if job.status == "running":  # cancelled, e.g. at shutdown
            job.status, job.stopped_reason = "stopped", "the server stopped the task"
        _busy.discard(project_id)
        await store._publish("create", job.project_code)


@router.post("/preview", response_model=Preview)
async def preview(body: BulkReport,
                  pr: Project = Depends(require_project("user")),
                  session: AsyncSession = Depends(get_session)):
    """How many reports this selection would make. Creates nothing."""
    plan = await _plan(session, pr.id, body)
    by_severity: dict[str, int] = {}
    for item in plan.items:
        key = item.severity or "unrated"
        by_severity[key] = by_severity.get(key, 0) + 1
    return Preview(
        count=len(plan.items), findings=plan.findings, targets=plan.targets,
        excluded_dismissed=plan.excluded, group_by=plan.group_by,
        pack_revision_id=plan.pack_revision_id, by_severity=by_severity,
        sample_titles=[i.title for i in plan.items[:5]],
        confirm_required=len(plan.items) > CONFIRM_ABOVE)


@router.post("", response_model=Job, status_code=201)
async def create(body: BulkReport, response: Response,
                 pr: Project = Depends(require_project("user")),
                 user: User = Depends(get_current_user),
                 session: AsyncSession = Depends(get_session)):
    """Create a report for everything the selection matches.

    201 when they exist on return; 202 when the batch runs in the background,
    to be followed with `GET /api/reports/bulk/{job_id}`.
    """
    project_id, code, user_id = pr.id, pr.code, user.id
    plan = await _plan(session, project_id, body)
    count = len(plan.items)
    if count == 0:
        raise HTTPException(422, "no findings match this selection, so there is nothing to report")
    if count > MAX_REPORTS:
        raise HTTPException(
            422, f"this would create {count} reports; one batch makes at most {MAX_REPORTS}. "
                 "Narrow the selection")
    stated = body.confirm_count
    if (stated is not None and stated != count) or (stated is None and count > CONFIRM_ABOVE):
        raise HTTPException(409, {
            "error": (f"this would create {count} reports; send confirm_count={count} to proceed"
                      if stated is None else
                      f"the number of reports is now {count}, not {stated}; "
                      "check and confirm again"),
            "count": count, "confirm_above": CONFIRM_ABOVE})
    if body.draft:
        await draftapi.usable_model(session, await session.get(Project, project_id))
    # Drop the report type lock taken while planning: each report takes its own.
    await session.rollback()

    # No await between the check and the add.
    if project_id in _busy:
        raise HTTPException(409, "reports are already being created for this project")
    _busy.add(project_id)
    job = Job(job_id=uuid.uuid4().hex, project_code=code, status="running", total=count)
    _jobs[job.job_id] = job
    for old in [k for k, j in _jobs.items() if j.status != "running"][:-MAX_JOBS]:
        del _jobs[old]
    task = asyncio.create_task(_run(job, plan, body, project_id, user_id))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    if body.draft or count > CONFIRM_ABOVE:
        response.status_code = 202
    else:
        await asyncio.shield(task)
    return job


@router.get("/{job_id}", response_model=Job)
async def status(job_id: str, user: User = Depends(get_current_user),
                 session: AsyncSession = Depends(get_session)):
    job = _jobs.get(job_id)
    project = None if job is None else (await session.execute(
        select(Project).where(Project.code == job.project_code))).scalar_one_or_none()
    if project is None or await effective_role(session, user, project.id) is None:
        raise HTTPException(404, "no such batch; it may predate a restart")
    return job
