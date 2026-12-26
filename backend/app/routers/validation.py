"""Findings held for validation: what is waiting, what was disproved.

A held finding is not a vulnerability (app/holding.py), so these are the
only routes that show one.
"""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, holding, pocapproval, slack
from ..agent import triage as ai_triage
from ..agent import validator
from ..db import get_session
from ..events import broker
from ..models import ROLE_ORDER, FindingSecret, Project, Target, User, Vuln
from ..security import effective_role, get_current_user, require_person, require_project
from ..targetshare import in_project

router = APIRouter(prefix="/api/validation", tags=["validation"])


class HeldOut(BaseModel):
    id: int
    host: str
    title: str
    severity: str
    scanner: str | None
    port: int | None
    state: str
    reason: str | None
    evidence: str | None
    queued_at: datetime | None
    finished_at: datetime | None
    #: What the proof said is here: hidden from models (app/redact.py).
    proof_sensitive: bool = False


class ValidationOut(BaseModel):
    #: validation_state -> count, held and published.
    counts: dict[str, int]
    #: Both halves, so "nothing is moving" says which one is missing.
    #: "read_only" (read-only scripts run by themselves) or "all" (every
    #: script waits for a person).
    approval_mode: str
    approval_days: int
    model_configured: bool
    ghost_online: bool
    worker: str | None
    triage_worker: str | None
    triage_queued: int
    total: int
    items: list[HeldOut]


@router.get("", response_model=ValidationOut)
async def status(project: str = Query(...),
                 state: str = Query("candidate",
                                    pattern="^(candidate|false_positive)$"),
                 limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0),
                 pr: Project = Depends(require_project("readonly")),
                 user: User = Depends(get_current_user),
                 session: AsyncSession = Depends(get_session)):
    """The queue and the suppression records, with counts."""
    scope = (select(Vuln.id).join(Target, Target.id == Vuln.target_id)
             .where(in_project(pr.id)))
    counts = dict((await session.execute(
        select(Vuln.validation_state, func.count(Vuln.id))
        .where(Vuln.id.in_(scope), Vuln.validation_state.is_not(None))
        .group_by(Vuln.validation_state)
        .execution_options(**holding.SEE))).all())
    states = ((holding.CANDIDATE, holding.VALIDATING, holding.AWAITING)
              if state == "candidate" else (holding.FALSE_POSITIVE,))
    rows = (await session.execute(
        select(Vuln, Target.host).join(Target, Target.id == Vuln.target_id)
        .where(in_project(pr.id), Vuln.validation_state.in_(states))
        .order_by(validator._RANK, Vuln.id)
        .limit(limit).offset(offset)
        .execution_options(**holding.SEE))).all()
    queued = (await session.execute(
        select(func.count(Vuln.id)).where(
            Vuln.id.in_(scope), Vuln.ai_triage_queued_at.is_not(None)))).scalar_one()
    # What a held finding's proof printed, and why, is task output: withheld
    # from read-only users, and from models by app/redact.py.
    role = await effective_role(session, user, pr.id)
    reads = role is not None and ROLE_ORDER[role] >= ROLE_ORDER["user"]
    return ValidationOut(
        counts={k: int(n) for k, n in counts.items()},
        approval_mode=await pocapproval.mode(session),
        approval_days=await pocapproval.days(session),
        model_configured=await session.run_sync(holding.model_ready, pr),
        ghost_online=(await session.execute(
            holding.ghost_query(pr.id))).first() is not None,
        worker=validator.worker.last, triage_worker=ai_triage.worker.last,
        triage_queued=int(queued),
        total=sum(int(counts.get(s, 0)) for s in states),
        items=[HeldOut(
            id=v.id, host=host, title=v.title, severity=v.severity,
            scanner=v.scanner, port=v.port, state=v.validation_state,
            reason=v.validation_reason if reads else None,
            evidence=v.validation_evidence if reads else None,
            proof_sensitive=bool(v.validation_reason or v.validation_evidence),
            queued_at=v.validation_queued_at,
            finished_at=v.validation_finished_at) for v, host in rows])


@router.post("/findings/{vuln_id}/publish", response_model=dict)
async def publish(vuln_id: int, project: str = Query(...),
                  pr: Project = Depends(require_project("user")),
                  user: User = Depends(require_person),
                  session: AsyncSession = Depends(get_session)):
    """Publish a held finding, or one judged a false positive, anyway."""
    v = (await session.execute(
        select(Vuln).join(Target, Target.id == Vuln.target_id)
        .where(Vuln.id == vuln_id, in_project(pr.id))
        .execution_options(**holding.SEE))).scalar_one_or_none()
    if v is None or not holding.is_held(v):
        raise HTTPException(404, f"no held finding {vuln_id} in {pr.code}")
    was = v.validation_state
    reason = (f"published by {user.username} "
              + ("over a false-positive verdict: " + (v.validation_reason or "")
                 if was == holding.FALSE_POSITIVE
                 else "before validation finished"))
    if was == holding.FALSE_POSITIVE:
        v.triage, v.triage_note = "needs_investigating", reason[:4000]
        v.triage_by, v.triage_at = user.username, datetime.now(UTC)
    await validator.publish(session, v, holding.OVERRIDDEN, reason,
                            actor=user.username)
    await audit.record(session, "ui", "finding.publish_held", user=user,
                       project_code=pr.code,
                       detail=f"finding {v.id} ({was})")
    await session.commit()
    target = await session.get(Target, v.target_id)
    await broker.publish("vulns", action="create", project=pr.code,
                         host=target.host)
    await broker.publish("validation", action="update", project=pr.code)
    await slack.announce_finding(
        session, pr, severity=v.severity, host=target.host, title=v.title,
        port=v.port, protocol=v.protocol, detail=v.description, vuln_id=v.id)
    return {"ok": True, "id": v.id, "was": was}


class TriageQueued(BaseModel):
    queued: int
    note: str


@router.post("/triage", response_model=TriageQueued)
async def queue_triage(project: str = Query(...),
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Queue AI triage for the published findings nobody has triaged.

    The only way the backlog is ever swept: the standing order covers new
    findings.
    """
    if not await session.run_sync(holding.model_ready, pr):
        raise HTTPException(
            409, "no model is configured, so nothing can triage. Set one in "
                 "Site Config → Agent.")
    ids = (select(Vuln.id).join(Target, Target.id == Vuln.target_id)
           .where(Target.project_id == pr.id,  # holder only
                  ai_triage.untriaged_clause(),
                  Vuln.ai_triage_queued_at.is_(None),
                  or_(Vuln.validation_state.is_(None),
                      Vuln.validation_state.not_in(holding.HIDDEN)),
                  Vuln.id.not_in(select(FindingSecret.vuln_id))))
    n = (await session.execute(
        update(Vuln).where(Vuln.id.in_(ids))
        .values(ai_triage_queued_at=func.now(), ai_triage_attempts=0)
        .execution_options(synchronize_session=False))).rowcount or 0
    await audit.record(session, "ui", "findings.ai_triage", user=user,
                       project_code=pr.code, detail=f"queued {n}")
    await session.commit()
    return TriageQueued(
        queued=n, note=(f"{n} queued, worst first. A person's verdict is "
                        f"never changed." if n else
                        "Nothing untriaged to queue."))
