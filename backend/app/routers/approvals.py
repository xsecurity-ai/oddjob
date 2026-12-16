"""The interception / approval gate: rules, pending decisions, turbo.

    GET    /api/approvals            decisions on this engagement (pending by default)
    POST   /api/approvals/{id}/decide  approve or deny a held action (human)
    POST   /api/approvals/turbo      turn a thread's auto-approve on or off
    GET    /api/approval-rules       the rules in force (project's own + site-wide)
    POST   /api/approval-rules       write a rule (project admin)
    DELETE /api/approval-rules/{id}  remove a rule (project admin)

The matcher and the enforcement hook are in app/agent/gate.py; this is the
human-facing surface onto the rows it writes. Deciding an approval stamps
it `decided_by=human` with the operator's id, which is the provenance the
whole feature exists to keep.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..agent import gate
from ..db import get_session
from ..models import (
    RULE_EFFECTS,
    RULE_PATTERN_TYPES,
    AgentSession,
    Approval,
    ApprovalRule,
    Project,
    User,
)
from ..security import get_current_user, require_project

router = APIRouter(tags=["approvals"])


# ----------------------------------------------------------------- rules
class RuleOut(BaseModel):
    id: int
    project_id: int | None = None
    scope: str  # "project" | "site"
    name: str
    pattern_type: str
    pattern: str
    effect: str
    enabled: bool
    created_by: str | None = None
    created_at: str | None = None


class RuleIn(BaseModel):
    name: str
    pattern_type: str
    pattern: str
    effect: str = "require"
    enabled: bool = True


def _rule_out(r: ApprovalRule, who: dict[int, str]) -> RuleOut:
    return RuleOut(
        id=r.id, project_id=r.project_id,
        scope="site" if r.project_id is None else "project",
        name=r.name, pattern_type=r.pattern_type, pattern=r.pattern,
        effect=r.effect, enabled=r.enabled,
        created_by=who.get(r.created_by_id or -1),
        created_at=r.created_at.isoformat() if r.created_at else None)


@router.get("/api/approval-rules", response_model=list[RuleOut])
async def list_rules(project: str = Query(...),
                     pr: Project = Depends(require_project("readonly")),
                     session: AsyncSession = Depends(get_session)):
    """The rules the gate will apply on this engagement.

    Its own rules AND the site-wide ones (project_id null), because both
    are evaluated together at decision time -- showing only the project's
    would hide half of what actually gates it.
    """
    rows = (await session.execute(
        select(ApprovalRule).where(
            or_(ApprovalRule.project_id == pr.id,
                ApprovalRule.project_id.is_(None)))
        .order_by(ApprovalRule.id))).scalars().all()
    ids = {r.created_by_id for r in rows if r.created_by_id}
    who = ({u.id: u.username for u in (await session.execute(
        select(User).where(User.id.in_(ids)))).scalars().all()}
           if ids else {})
    return [_rule_out(r, who) for r in rows]


@router.post("/api/approval-rules", response_model=RuleOut)
async def create_rule(body: RuleIn, project: str = Query(...),
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Write a rule that gates this engagement's agent.

    Project-scoped: a site-wide guardrail (project_id null) is a site
    admin's business and is a follow-up. Writing a rule is a project-admin
    decision -- it changes what the agent may do on a client's estate.

    The pattern is validated for its type so a rule that could never match
    is refused at write time rather than sitting inert: an argv_prefix
    pattern must be a JSON array of 1-8 non-empty tokens, a regex must
    compile.
    """
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(422, "a rule needs a name")
    if body.pattern_type not in RULE_PATTERN_TYPES:
        raise HTTPException(
            422, f"pattern_type is one of {', '.join(RULE_PATTERN_TYPES)}")
    if body.effect not in RULE_EFFECTS:
        raise HTTPException(422, f"effect is one of {', '.join(RULE_EFFECTS)}")
    pattern = body.pattern or ""
    if not pattern.strip():
        raise HTTPException(422, "a rule needs a pattern")
    if body.pattern_type == "argv_prefix":
        # Normalised to the canonical JSON the matcher reads: a human may
        # paste `["nmap"]` or `nmap`, and we store the array form.
        toks = _coerce_argv(pattern)
        if toks is None:
            raise HTTPException(
                422, "argv_prefix pattern must be a JSON array of 1-8 "
                     "non-empty tokens, e.g. [\"nmap\"]")
        pattern = json.dumps(toks)
    elif body.pattern_type == "regex":
        import re
        try:
            re.compile(pattern)
        except re.error as e:
            raise HTTPException(422, f"invalid regex: {e}") from e

    r = ApprovalRule(project_id=pr.id, name=name[:200],
                     pattern_type=body.pattern_type, pattern=pattern,
                     effect=body.effect, enabled=bool(body.enabled),
                     created_by_id=user.id)
    session.add(r)
    await session.commit()
    await session.refresh(r)
    return _rule_out(r, {user.id: user.username})


def _coerce_argv(pattern: str) -> list[str] | None:
    """A JSON token array from a pasted array OR a bare command string."""
    toks = gate._argv_tokens(pattern)
    if toks is not None:
        return toks
    # Not JSON: treat it as a command line and take its simple argv.
    argv = gate._simple_argv(pattern)
    if argv and 1 <= len(argv) <= 8:
        return argv
    return None


@router.delete("/api/approval-rules/{rule_id}")
async def delete_rule(rule_id: int, project: str = Query(...),
                      pr: Project = Depends(require_project("admin")),
                      session: AsyncSession = Depends(get_session)):
    r = await session.get(ApprovalRule, rule_id)
    # A site-wide rule is not this project's to delete here, and a 404
    # (not 403) keeps a rule on another engagement from being confirmed.
    if r is None or r.project_id != pr.id:
        raise HTTPException(404, f"no rule {rule_id} on {pr.code}")
    await session.delete(r)
    await session.commit()
    return {"ok": True, "deleted": rule_id}


# ------------------------------------------------------------- decisions
class ApprovalOut(BaseModel):
    id: int
    project_id: int | None = None
    session_id: int | None = None
    tool_name: str
    subject: str
    command: str | None = None
    rule_id: int | None = None
    rule_name: str | None = None
    status: str
    decided_by: str | None = None
    decided_by_user: str | None = None
    decided_at: str | None = None
    note: str | None = None
    requested_at: str | None = None


def _approval_out(a: Approval, rule_name: str | None,
                  who: dict[int, str]) -> ApprovalOut:
    return ApprovalOut(
        id=a.id, project_id=a.project_id, session_id=a.session_id,
        tool_name=a.tool_name, subject=a.subject, command=a.command,
        rule_id=a.rule_id, rule_name=rule_name, status=a.status,
        decided_by=a.decided_by,
        decided_by_user=who.get(a.decided_by_user_id or -1),
        decided_at=a.decided_at.isoformat() if a.decided_at else None,
        note=a.note,
        requested_at=a.created_at.isoformat() if a.created_at else None)


@router.get("/api/approvals", response_model=list[ApprovalOut])
async def list_approvals(project: str = Query(...),
                         status: str = Query(
                             "pending",
                             description="pending | approved | denied | all"),
                         limit: int = Query(100, ge=1, le=500),
                         pr: Project = Depends(require_project("readonly")),
                         session: AsyncSession = Depends(get_session)):
    """What the gate is holding (or has settled) on this engagement.

    Pending by default -- the queue a human works. `readonly` may look;
    deciding is a `user` action below.
    """
    q = (select(Approval).where(Approval.project_id == pr.id)
         .order_by(Approval.id.desc()).limit(limit))
    if status and status != "all":
        if status not in ("pending", "approved", "denied"):
            raise HTTPException(
                422, "status is pending | approved | denied | all")
        q = q.where(Approval.status == status)
    rows = (await session.execute(q)).scalars().all()
    rule_ids = {a.rule_id for a in rows if a.rule_id}
    rules = ({r.id: r.name for r in (await session.execute(
        select(ApprovalRule).where(ApprovalRule.id.in_(rule_ids)))).scalars()}
             if rule_ids else {})
    uids = {a.decided_by_user_id for a in rows if a.decided_by_user_id}
    who = ({u.id: u.username for u in (await session.execute(
        select(User).where(User.id.in_(uids)))).scalars().all()}
           if uids else {})
    return [_approval_out(a, rules.get(a.rule_id), who) for a in rows]


class DecideIn(BaseModel):
    decision: str  # "approve" | "deny"
    note: str | None = None


@router.post("/api/approvals/{approval_id}/decide",
             response_model=ApprovalOut)
async def decide_approval(approval_id: int, body: DecideIn,
                          project: str = Query(...),
                          pr: Project = Depends(require_project("user")),
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """A human decides a held action: approve it, or deny it.

    Stamps `decided_by=human` with the operator's id -- the provenance
    the gate exists to keep. Approving does not itself run the action; it
    lets the agent's next identical attempt through (gate.decide reuses a
    standing approval by subject key). Only a `pending` decision can be
    settled here: re-deciding a settled one is refused rather than
    silently rewriting who decided it.
    """
    a = await session.get(Approval, approval_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, f"no approval {approval_id} on {pr.code}")
    if a.status != "pending":
        raise HTTPException(
            409, f"approval {approval_id} is already {a.status}")
    want = (body.decision or "").strip().lower()
    if want not in ("approve", "deny"):
        raise HTTPException(422, "decision is 'approve' or 'deny'")
    a.status = "approved" if want == "approve" else "denied"
    a.decided_by = "human"
    a.decided_by_user_id = user.id
    a.decided_at = datetime.now(UTC)
    if body.note:
        a.note = body.note[:2000]
    await session.commit()
    await session.refresh(a)
    rule_name = None
    if a.rule_id:
        rule_name = (await session.execute(
            select(ApprovalRule.name).where(
                ApprovalRule.id == a.rule_id))).scalar_one_or_none()
    return _approval_out(a, rule_name, {user.id: user.username})


class TurboIn(BaseModel):
    turbo: bool


@router.post("/api/approvals/turbo")
async def set_turbo(body: TurboIn, project: str = Query(...),
                    thread: int = Query(..., description="The thread to switch"),
                    pr: Project = Depends(require_project("user")),
                    session: AsyncSession = Depends(get_session)):
    """Turn a thread's auto-approve on or off.

    Scoped to ONE thread, deliberately: turbo is "I am watching this
    conversation, approve its holds as they come", not a site switch. It
    auto-approves what a `require` rule held; it does NOT disable a `deny`
    rule (that is enforced in gate.decide, where deny is checked first).
    """
    sess = await session.get(AgentSession, thread)
    if sess is None or sess.project_id != pr.id:
        raise HTTPException(404, f"no thread {thread} on {pr.code}")
    sess.turbo = bool(body.turbo)
    await session.commit()
    return {"ok": True, "thread": thread, "turbo": sess.turbo}
