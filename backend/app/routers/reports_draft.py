"""Source-driven creation. Manual creation remains in the report store."""
from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..agent.accounting import llm_call_from_reply, usage_totals
from ..agent.llmcontent import add_call
from ..agent.taskbudget import Budget
from ..db import get_session
from ..models import (
    ROLE_ORDER,
    Project,
    Report,
    ReportPackRevision,
    ReportRevision,
    Target,
    User,
    Vuln,
)
from ..reports import drafting
from ..security import effective_role, get_current_user, require_project
from ..targetshare import in_project
from . import reports as store

router = APIRouter(prefix="/api/reports", tags=["reports"])

_PositiveId = Annotated[int, Field(strict=True, ge=1, le=2_147_483_647)]


class DraftReport(BaseModel):
    pack_revision_id: _PositiveId
    title: str | None = Field(None, max_length=store.MAX_TITLE)
    finding_ids: list[_PositiveId] = Field(default_factory=list, max_length=drafting.MAX_FINDINGS)
    text: str | None = Field(None, max_length=drafting.MAX_NOTES)
    #: Optional. Omitted, the report is linked to the targets of the selected
    #: findings, in the order the findings were given. Required when the
    #: draft is built from notes alone, since then there is nothing to derive from.
    target_ids: list[_PositiveId] | None = Field(None, min_length=1, max_length=100)
    severity: store.Severity | None = None


async def _scope(session: AsyncSession, project_id: int, user_id: int) -> tuple[Project, User]:
    project = await session.get(Project, project_id)
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "user not found or disabled")
    role = await effective_role(session, user, project_id) if project is not None else None
    if role is None:
        raise HTTPException(404, "no such project")
    if ROLE_ORDER[role] < ROLE_ORDER["user"]:
        raise HTTPException(403, "user required on this project")
    return project, user


MAX_TARGETS = 100


async def _record_usage(session: AsyncSession, reply, **call) -> None:
    """Committed at once: the tokens are spent even if the reply is refused or unsaved."""
    for attempt in (call, {**call, "user_id": None}):
        await add_call(session, llm_call_from_reply(reply, **attempt))
        try:
            await session.commit()
            return
        except IntegrityError:  # project or user deleted during the call
            # Without the user the spend still counts against the project.
            await session.rollback()


async def _draft_target_ids(session: AsyncSession, project_id: int, body: DraftReport,
                            finding_ids: list[int]) -> list[int]:
    """The targets to link: as given, or derived from the selected findings."""
    if body.target_ids is not None:
        return list(body.target_ids)
    if not finding_ids:
        raise HTTPException(
            422, "target_ids is required when no findings are selected: "
                 "there are no findings to take the targets from")
    rows = dict((await session.execute(
        select(Vuln.id, Vuln.target_id)
        .join(Target, Target.id == Vuln.target_id)
        .where(Vuln.id.in_(finding_ids), in_project(project_id)))).all())
    if len(rows) != len(finding_ids):
        raise HTTPException(404, "one or more selected findings were not found in this project")
    derived = list(dict.fromkeys(rows[i] for i in finding_ids))
    if len(derived) > MAX_TARGETS:
        raise HTTPException(
            422, f"the selected findings span {len(derived)} targets; a report links at most "
                 f"{MAX_TARGETS}, so pass target_ids explicitly")
    return derived


async def usable_model(session: AsyncSession, project: Project
                       ) -> tuple[str, str, str, str | None]:
    """The model a draft would use now, or 503/409 saying why there is none."""
    from .agent import _resolve_with_failover

    chain = await _resolve_with_failover(session, project)
    configuration = next((c for c in chain if (c[4] if c[0] == "local" else c[1])), None)
    if configuration is None:
        raise HTTPException(503, "No model provider is configured for report drafting.")
    provider, token, model, _source, base_url, cfg = configuration
    budget = Budget.from_config(cfg, hard_step_cap=1)
    if budget.active:
        verdict = budget.assess(await usage_totals(session, project_id=project.id))
        if not verdict.may_start:
            raise HTTPException(409, verdict.reason)
    return provider, token, model, base_url


async def create_draft(body: DraftReport, project_id: int, user_id: int,
                       session: AsyncSession) -> store.ReportDetail:
    """Use an owned request/tool session; release its read transaction before inference."""
    ids = list(dict.fromkeys(body.finding_ids))
    notes = await asyncio.to_thread(drafting.defensive_notes, body.text or "")
    if not ids and not notes:
        raise HTTPException(422, "select at least one finding or supply defensive notes")
    title = body.title.strip() if body.title is not None else "Draft report"
    if not title or "\x00" in title:
        raise HTTPException(422, "a report needs a valid title")

    project, _ = await _scope(session, project_id, user_id)
    pack_id = body.pack_revision_id
    pack = await store._project_pack_revision(session, project_id, pack_id)
    target_ids = await _draft_target_ids(session, project_id, body, ids)
    await store._target_labels(session, project_id, target_ids)
    digest = pack.sha256
    structure, omitted = await asyncio.to_thread(
        drafting.type_structure, pack.manifest, pack.documents)

    findings = []
    used_ids = []
    scored = []
    if ids:
        rows = (await session.execute(
            select(Vuln.id, Vuln.title, Vuln.severity, Vuln.triage, Vuln.status,
                   Vuln.cvss_vector, Vuln.cvss_score, Vuln.cvss_source)
            .join(Target, Target.id == Vuln.target_id)
            .where(Vuln.id.in_(ids), in_project(project_id)))).all()
        by_id = {row.id: row for row in rows}
        if len(by_id) != len(ids):
            raise HTTPException(404, "one or more selected findings were not found in this project")
        for finding_id in ids:
            row = by_id[finding_id]
            if label := drafting.finding_title(row.title):
                # No IDs, target details, descriptions, remediation prose, proof, or attachments.
                fields = {"title": label}
                for key, allowed in (
                    ("severity", {"critical", "high", "medium", "low", "info"}),
                    ("triage", {"confirmed", "false_positive", "needs_investigating",
                                "accepted_risk"}),
                    ("status", {"open", "closed", "fixed", "resolved"}),
                ):
                    if (value := getattr(row, key)) in allowed:
                        fields[key] = value
                if row.cvss_vector:
                    note = (" - model-suggested, not confirmed"
                            if row.cvss_source == "model" else "")
                    scored.append(f"- {label}: {row.cvss_score:.1f} "
                                  f"({row.cvss_vector}){note}")
                findings.append(fields)
                used_ids.append(finding_id)
    if not findings and not notes:
        raise HTTPException(422, "the selected sources did not contain usable defensive text")

    provider, token, model, base_url = await usable_model(session, project)
    # Release the connection and pack lock. Only plain values cross the model call.
    await session.rollback()
    started = datetime.now(UTC)
    reply = await drafting.generate(provider, token, model, base_url, {
        "report_type": structure, "findings": findings, "notes": notes or None,
    })
    finished = datetime.now(UTC)
    await _record_usage(
        session, reply, provider=provider, model=model, project_id=project_id,
        user_id=user_id, kind="report_draft", started_at=started, finished_at=finished)
    markdown = await asyncio.to_thread(drafting.markdown, reply, omitted)
    if scored:
        # Written here, not by the model, so the numbers are the stored ones.
        markdown += "\n\n## CVSS 3.1\n\n" + "\n".join(scored)

    # Recheck access and lock the exact pin before writing. Archive/delete may
    # win while inference runs; in that case never silently pick another type.
    project, user = await _scope(session, project_id, user_id)
    try:
        pack = await store._project_pack_revision(session, project_id, pack_id)
    except HTTPException as exc:
        if exc.status_code != 404:
            raise
        raise HTTPException(
            409, "The selected report type became unavailable; no draft was saved.") from None
    if pack.sha256 != digest:
        raise HTTPException(409, "The selected report type changed; no draft was saved.")

    # Use the store's version, lint, activity, audit and SSE conventions. The
    # existing revision metadata records provenance without storing pasted notes.
    targets = await store._target_labels(session, project_id, target_ids)
    number = await store._allocate_number(session, project)
    report = Report(project_id=project_id, title=title, slug=store._slug_of(title),
                    revision=1, pack_revision_id=pack_id, created_by=user_id,
                    number=number, position=number)
    session.add(report)
    await session.flush()
    revision = ReportRevision(
        report_id=report.id, revision=1, title=title, markdown=markdown,
        severity=body.severity,
        sha256=hashlib.sha256(markdown.encode()).hexdigest(), pack_revision_id=pack_id,
        author=store._name(user), source="draft", change_note=json.dumps({
            "finding_ids": used_ids,
            "notes_sha256": hashlib.sha256(notes.encode()).hexdigest() if notes else None,
        }, separators=(",", ":")),
    )
    session.add(revision)
    await session.flush()
    store._add_targets(session, revision.id, targets)
    await store._event(session, report, "create", user, detail="Drafted from selected sources")
    required = [str(s) for s in (pack.manifest.get("required_sections") or [])]
    summary = await store._lint_report(session, report, markdown, title, [], required)
    store._store_lint(report, summary)
    await store._audit(session, user, "report.create", report, project.code,
                       f"Drafted report {report.id} under pack revision {pack_id}")
    await session.commit()
    await session.refresh(report)
    await store._publish("create", project.code, report.id)
    return await store._detail(session, report, project, user)


#: Longest edit request taken from a reviewer (a Slack reply).
MAX_EDIT_REQUEST = 4000


async def revise_report(report_id: int, edit_request: str, user_id: int,
                        session: AsyncSession) -> store.ReportDetail:
    """Apply a reviewer's edit request to a report's current revision.

    The same shape as `create_draft`: read what is needed, release the
    transaction across the model call, then save through the store's own
    `save_report`, which re-checks the role, refuses a stale revision
    (409), lints, audits and publishes. The reply is held to the drafting
    rules by `drafting.markdown`.
    """
    from .agent import _resolve_with_failover

    request = (edit_request or "").strip()
    if not request:
        raise HTTPException(422, "say what to change")
    if len(request) > MAX_EDIT_REQUEST:
        raise HTTPException(422, f"an edit request is at most {MAX_EDIT_REQUEST} characters")
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "user not found or disabled")
    report, project = await store._project_for_report(session, user, "user", report_id)
    current = await store._current_revision(session, report)
    if current is None:
        raise HTTPException(409, "this report has no revision to edit")
    base_revision, draft, project_id = report.revision, current.markdown, project.id
    # Procedure sections never reach the model, or `markdown` would refuse them.
    omitted: list[str] = []
    if report.pack_revision_id is not None:
        pack = await session.get(ReportPackRevision, report.pack_revision_id)
        omitted = (await asyncio.to_thread(
            drafting.type_structure, pack.manifest, pack.documents))[1]
    draft, held = await asyncio.to_thread(drafting.hold_sections, draft, omitted)

    chain = await _resolve_with_failover(session, project)
    configuration = next((c for c in chain if (c[4] if c[0] == "local" else c[1])), None)
    if configuration is None:
        raise HTTPException(503, "No model provider is configured for report drafting.")
    provider, token, model, _source, base_url, cfg = configuration
    budget = Budget.from_config(cfg, hard_step_cap=1)
    if budget.active:
        verdict = budget.assess(await usage_totals(session, project_id=project_id))
        if not verdict.may_start:
            raise HTTPException(409, verdict.reason)
    await session.rollback()
    started = datetime.now(UTC)
    reply = await drafting.revise(provider, token, model, base_url, draft, request)
    finished = datetime.now(UTC)
    await _record_usage(
        session, reply, provider=provider, model=model, project_id=project_id,
        user_id=user_id, kind="report_revise", started_at=started, finished_at=finished)
    markdown = await asyncio.to_thread(drafting.markdown, reply, omitted, held)

    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "user not found or disabled")
    return await store.save_report(
        report_id, store.SaveReport(expected_revision=base_revision, markdown=markdown,
                                    change_note=f"Slack edit: {request[:300]}"),
        user=user, session=session)


@router.post("/draft", response_model=store.ReportDetail, status_code=201)
async def draft_report(body: DraftReport,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    return await create_draft(body, pr.id, user.id, session)
