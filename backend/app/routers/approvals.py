"""The interception / approval gate: rules, pending decisions, turbo.

    GET    /api/approvals            decisions on this engagement (pending by default)
    GET    /api/approvals/waiting    everything waiting, on every engagement you can see
    GET    /api/approvals/waiting/count   how many that is, for the sidebar
    POST   /api/approvals/bulk       approve or deny several at once
    POST   /api/approvals/{id}/decide  approve or deny a held action (human)
    POST   /api/approvals/turbo      turn a thread's auto-approve on or off
    GET    /api/approval-rules       the rules in force (project's own + site-wide)
    POST   /api/approval-rules       write a rule (project admin; site-wide: site admin)
    PATCH  /api/approval-rules/{id}  turn a rule on or off (the same)
    DELETE /api/approval-rules/{id}  remove a rule (the same)

The matcher and the enforcement hook are in app/agent/gate.py; this is the
human-facing surface onto the rows it writes. Deciding an approval stamps
it `decided_by=human` with the operator's id, which is the provenance the
whole feature exists to keep.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, holding, jobs, pocapproval
from ..agent import gate
from ..agent import sessions as agentic
from ..db import get_session
from ..events import broker
from ..models import (
    ROLE_ORDER,
    RULE_EFFECTS,
    RULE_PATTERN_TYPES,
    TASK_RULE_EFFECT,
    TASK_RULE_PATTERN,
    AgentMission,
    AgentSession,
    Approval,
    ApprovalRule,
    Poc,
    Project,
    Service,
    Target,
    User,
)
from ..security import (
    effective_role,
    get_current_user,
    is_site_admin_member,
    require_person,
    require_project,
    visible_project,
    visible_project_ids,
)

router = APIRouter(tags=["approvals"])


# ---------------------------------------------------------------- the task
class TaskRef(BaseModel):
    """The task an approval or a rule belongs to."""
    task_id: int | None = None
    #: The first line of its goal.
    task_name: str | None = None
    #: "Project", a host, or host:port/protocol.
    task_scope: str | None = None
    task_open: bool | None = None


async def task_refs(session: AsyncSession, tasks: list[AgentMission]) -> dict[int, TaskRef]:
    hosts = dict((await session.execute(select(Target.id, Target.host).where(
        Target.id.in_({m.target_id for m in tasks if m.target_id})))).all())
    ports = {i: f"{p}/{proto}" for i, p, proto in (await session.execute(
        select(Service.id, Service.port, Service.protocol).where(
            Service.id.in_({m.service_id for m in tasks if m.service_id})))).all()}

    def scope(m: AgentMission) -> str:
        if m.kind != "session":
            return "Project"
        host = hosts.get(m.target_id, "(removed)")
        return f"{host}:{ports[m.service_id]}" if m.service_id in ports else host

    return {m.id: TaskRef(
        task_id=m.id, task_name=m.goal.strip().split("\n")[0][:160],
        task_scope=scope(m), task_open=m.status in agentic.OPEN) for m in tasks}


async def _by_thread(session: AsyncSession, threads: set[int | None]) -> dict[int, TaskRef]:
    tasks = await jobs.tasks_of(session, {t for t in threads if t is not None})
    refs = await task_refs(session, list({m.id: m for m in tasks.values()}.values()))
    return {t: refs[m.id] for t, m in tasks.items()}


# ----------------------------------------------------------------- rules
class RuleOut(TaskRef):
    id: int
    project_id: int | None = None
    project_code: str | None = None
    scope: str  # "project" | "site" | "task"
    name: str
    pattern_type: str
    pattern: str
    effect: str
    enabled: bool
    #: Why the rule cannot be evaluated. While it is set and the rule is
    #: enabled, every call the rule is tried on waits for a person.
    problem: str | None = None
    #: Whether the reader may turn it on or off, or delete it.
    can_edit: bool = False
    created_by: str | None = None
    created_at: str | None = None


class RuleIn(BaseModel):
    name: str
    pattern_type: str
    pattern: str
    effect: str = "require"
    enabled: bool = True
    #: "project", or "site" for every project, which takes a site admin.
    scope: Literal["project", "site"] = "project"


class RulePatch(BaseModel):
    enabled: bool


def _rule_out(r: ApprovalRule, who: dict[int, str], code: str | None,
              can_edit: bool, task: TaskRef | None = None) -> RuleOut:
    return RuleOut(
        **(task.model_dump() if task else {}),
        id=r.id, project_id=r.project_id, project_code=code, can_edit=can_edit,
        scope=("task" if r.mission_id else
               "site" if r.project_id is None else "project"),
        name=r.name, pattern_type=r.pattern_type, pattern=r.pattern,
        effect=r.effect, enabled=r.enabled,
        problem=gate.rule_problem(r.pattern_type, r.pattern),
        created_by=who.get(r.created_by_id or -1),
        created_at=r.created_at.isoformat() if r.created_at else None)


async def _rule_role(session: AsyncSession, user: User,
                     project_id: int | None, own: bool = False) -> None:
    """Raise unless this person may change the rules of this project, or the
    site-wide ones when it is None. `own`: it is what they allowed a task."""
    if project_id is None:
        if not await is_site_admin_member(session, user.id):
            raise HTTPException(403, "a site-wide rule takes a site admin")
        return
    role = await effective_role(session, user, project_id)
    if own and role in ("user", "admin"):
        return
    if role is None:
        # 404, not 403: a rule on another engagement is not confirmed.
        raise HTTPException(404, "no such rule")
    if role != "admin":
        raise HTTPException(403, "admin required on the rule's project")


async def _rule_to_change(session: AsyncSession, user: User, rule_id: int,
                          project: str | None) -> tuple[ApprovalRule, str | None]:
    """A rule this person may change, and its project's code."""
    r = await session.get(ApprovalRule, rule_id)
    if r is None:
        raise HTTPException(404, "no such rule")
    await _rule_role(session, user, r.project_id,
                     bool(r.mission_id) and r.created_by_id == user.id)
    pr = await session.get(Project, r.project_id) if r.project_id else None
    # `project` names whose rule the caller thinks it is.
    if (project and pr is not None
            and (await visible_project(session, user, project)).id != pr.id):
        raise HTTPException(404, "no such rule")
    return r, pr.code if pr else None


async def _rule_changed(session: AsyncSession, user: User, r: ApprovalRule,
                        code: str | None, what: str) -> None:
    """Audit a change to a rule. The caller commits."""
    await audit.record(
        session, "ui", f"approval_rule.{what}", user=user, project_code=code,
        detail=f"{r.effect} rule {r.id} {r.name!r} "
               f"({f'on {code}' if code else 'site-wide'})")


@router.get("/api/approval-rules", response_model=list[RuleOut])
async def list_rules(project: str | None = Query(None),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """The rules the gate applies: a project's own AND the site-wide ones,
    because both are evaluated together. Without `project`, those of every
    project the caller can see.
    """
    q = (select(ApprovalRule, Project.code)
         .outerjoin(Project, Project.id == ApprovalRule.project_id)
         .order_by(ApprovalRule.id))
    if project:
        pr = await visible_project(session, user, project)
        q = q.where(or_(ApprovalRule.project_id == pr.id,
                        ApprovalRule.project_id.is_(None)))
    elif (seen := await visible_project_ids(session, user)) is not None:
        q = q.where(or_(ApprovalRule.project_id.in_(seen),
                        ApprovalRule.project_id.is_(None)))
    rows = (await session.execute(q)).all()
    ids = {r.created_by_id for r, _ in rows if r.created_by_id}
    who = ({u.id: u.username for u in (await session.execute(
        select(User).where(User.id.in_(ids)))).scalars().all()}
           if ids else {})
    site = await is_site_admin_member(session, user.id)
    role = {pid: await effective_role(session, user, pid)
            for pid in {r.project_id for r, _ in rows if r.project_id}}
    tasks = await task_refs(session, list((await session.execute(
        select(AgentMission).where(AgentMission.id.in_(
            {r.mission_id for r, _ in rows if r.mission_id})))).scalars()))

    def may(r: ApprovalRule) -> bool:
        if r.project_id is None:
            return site
        return role[r.project_id] == "admin" or (
            r.mission_id is not None and r.created_by_id == user.id
            and role[r.project_id] == "user")
    return [_rule_out(r, who, code, may(r), tasks.get(r.mission_id))
            for r, code in rows]


@router.post("/api/approval-rules", response_model=RuleOut)
async def create_rule(body: RuleIn, project: str | None = Query(None),
                      user: User = Depends(require_person),
                      session: AsyncSession = Depends(get_session)):
    """Write a rule that gates the agent on one project, or on all of them.

    A project's rule is a project admin's decision -- it changes what the
    agent may do on a client's estate. A site-wide one is a site admin's.

    The pattern is validated for its type so a rule that could never match
    is refused at write time rather than sitting inert: an argv_prefix
    pattern must be a JSON array of 1-8 non-empty tokens, a regex must be
    one RE2 takes, within the limits in app/agent/gate.py.
    """
    pr = None
    if body.scope == "project":
        if not project:
            raise HTTPException(422, "a project is required for a project's rule")
        pr = await visible_project(session, user, project)
    await _rule_role(session, user, pr.id if pr else None)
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
    if why := gate.rule_problem(body.pattern_type, pattern):
        raise HTTPException(422, why)

    code = pr.code if pr else None
    r = ApprovalRule(project_id=pr.id if pr else None, name=name[:200],
                     pattern_type=body.pattern_type, pattern=pattern,
                     effect=body.effect, enabled=bool(body.enabled),
                     created_by_id=user.id)
    session.add(r)
    await session.flush()
    await _rule_changed(session, user, r, code, "create")
    await session.commit()
    await session.refresh(r)
    await broker.publish("approvals", action="rule", project=code)
    return _rule_out(r, {user.id: user.username}, code, True)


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


@router.patch("/api/approval-rules/{rule_id}", response_model=RuleOut)
async def switch_rule(rule_id: int, body: RulePatch,
                      project: str | None = Query(None),
                      user: User = Depends(require_person),
                      session: AsyncSession = Depends(get_session)):
    """Turn a rule on or off. One that cannot be evaluated stays off: on, it
    would hold every call."""
    r, code = await _rule_to_change(session, user, rule_id, project)
    if body.enabled and (why := gate.rule_problem(r.pattern_type, r.pattern)):
        raise HTTPException(422, why)
    task = await session.get(AgentMission, r.mission_id) if r.mission_id else None
    if body.enabled and task is not None and task.status not in agentic.OPEN:
        raise HTTPException(409, "the task it is for has ended")
    if r.enabled != body.enabled:
        r.enabled = body.enabled
        await _rule_changed(session, user, r, code,
                            "enable" if body.enabled else "disable")
        await session.commit()
        await session.refresh(r)
        await broker.publish("approvals", action="rule", project=code)
    by = await session.get(User, r.created_by_id) if r.created_by_id else None
    refs = await task_refs(session, [task]) if task else {}
    return _rule_out(r, {by.id: by.username} if by else {}, code, True,
                     refs.get(r.mission_id))


@router.delete("/api/approval-rules/{rule_id}")
async def delete_rule(rule_id: int, project: str | None = Query(None),
                      user: User = Depends(require_person),
                      session: AsyncSession = Depends(get_session)):
    r, code = await _rule_to_change(session, user, rule_id, project)
    await _rule_changed(session, user, r, code, "delete")
    await session.delete(r)
    await session.commit()
    await broker.publish("approvals", action="rule", project=code)
    return {"ok": True, "deleted": rule_id}


# ------------------------------------------------------------- decisions
class ApprovalOut(TaskRef):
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
    #: What the call would do, where the call alone does not say it.
    preview: str | None = None
    #: What the person deciding must hold: user, admin or site.
    min_role: str = "user"


def _approval_out(a: Approval, rule_name: str | None, who: dict[int, str],
                  task: TaskRef | None = None) -> ApprovalOut:
    return ApprovalOut(
        **(task.model_dump() if task else {}),
        id=a.id, project_id=a.project_id, session_id=a.session_id,
        tool_name=a.tool_name, subject=a.subject, command=a.command,
        rule_id=a.rule_id, rule_name=rule_name, status=a.status,
        decided_by=a.decided_by,
        decided_by_user=who.get(a.decided_by_user_id or -1),
        decided_at=a.decided_at.isoformat() if a.decided_at else None,
        note=a.note, preview=a.preview, min_role=a.min_role,
        requested_at=a.created_at.isoformat() if a.created_at else None)


@router.get("/api/approvals", response_model=list[ApprovalOut])
async def list_approvals(project: str = Query(...),
                         status: str = Query(
                             "pending",
                             description="pending | approved | denied | all"),
                         task: int | None = Query(
                             None, description="Only what this task and its minions asked"),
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
    if task is not None:
        from .missions import _family
        q = q.where(Approval.session_id.in_(select(AgentMission.session_id).where(
            AgentMission.id.in_(await _family(session, pr, [task])),
            AgentMission.project_id == pr.id)))
    rows = (await session.execute(q)).scalars().all()
    rule_ids = {a.rule_id for a in rows if a.rule_id}
    rules = ({r.id: r.name for r in (await session.execute(
        select(ApprovalRule).where(ApprovalRule.id.in_(rule_ids)))).scalars()}
             if rule_ids else {})
    uids = {a.decided_by_user_id for a in rows if a.decided_by_user_id}
    who = ({u.id: u.username for u in (await session.execute(
        select(User).where(User.id.in_(uids)))).scalars().all()}
           if uids else {})
    tasks = await _by_thread(session, {a.session_id for a in rows})
    return [_approval_out(a, rules.get(a.rule_id), who, tasks.get(a.session_id))
            for a in rows]


async def _may_decide(session: AsyncSession, user: User, a: Approval,
                      role: str | None) -> str | None:
    """Why this person may not decide this one, or None. `role` is theirs on
    its project."""
    if a.min_role == "site":
        return (None if await is_site_admin_member(session, user.id)
                else "a site admin has to decide this one")
    if a.project_id is None:
        # Asked for outside any project: whoever's model it was, or a site admin.
        return (None if a.requested_by_id == user.id
                or await is_site_admin_member(session, user.id)
                else "no such approval")
    return (None if ROLE_ORDER.get(role or "", -1) >= ROLE_ORDER[a.min_role]
            else f"the {a.min_role} role is required on its project")


class DecideIn(BaseModel):
    decision: str  # "approve" | "deny"
    note: str | None = None
    #: With "approve": let the task make further calls of this tool (for a
    #: Ghost task, of this kind) without asking, until it ends.
    for_task: bool = False


async def _allow_for_task(session: AsyncSession, a: Approval, user: User) -> ApprovalRule:
    """The rule "Allow this for this task" leaves. The caller has checked that
    this person may approve the call, and commits."""
    task = await jobs.task_of(session, a.session_id)
    if (task is None or task.project_id != a.project_id
            or a.tool_name in (pocapproval.TOOL, agentic.START_TOOL)):
        raise HTTPException(409, "only a call made by a task can be allowed for it")
    if task.status not in agentic.OPEN:
        raise HTTPException(409, "the task has ended")
    pattern = gate.tool_pattern(a.tool_name, agentic.call_of(a))
    have = (await session.execute(select(ApprovalRule).where(
        ApprovalRule.mission_id == task.id, ApprovalRule.pattern == pattern,
        ApprovalRule.created_by_id == user.id, ApprovalRule.enabled.is_(True))
        .limit(1))).scalars().first()
    if have is not None:
        return have
    r = ApprovalRule(
        project_id=task.project_id, mission_id=task.id, created_by_id=user.id,
        name=f"{pattern} for task {task.id}"[:200], enabled=True,
        pattern_type=TASK_RULE_PATTERN, pattern=pattern, effect=TASK_RULE_EFFECT)
    session.add(r)
    await session.flush()
    code = (await session.get(Project, task.project_id)).code
    await _rule_changed(session, user, r, code, "create")
    return r


#: What was shown is what gets approved, or nothing does.
CHANGED = ("the script was edited after this was asked; deny this, then read "
           "and approve it in the proof's editor")


async def _changed(session: AsyncSession, a: Approval) -> bool:
    poc = await session.get(Poc, a.poc_id, execution_options=holding.SEE)
    return poc is None or pocapproval.stale(poc, a)


async def _settle(session: AsyncSession, a: Approval, want: str,
                  user: User, note: str | None) -> bool:
    """Stamp one pending row, unless somebody else just did. The caller has
    checked that this user may, and commits."""
    values = {"status": "approved" if want == "approve" else "denied",
              "decided_by": "human", "decided_by_user_id": user.id,
              "decided_at": datetime.now(UTC)}
    if note:
        values["note"] = note[:2000]
    done = await session.execute(
        update(Approval).where(Approval.id == a.id, Approval.status == "pending")
        .values(**values).execution_options(synchronize_session=False))
    if done.rowcount != 1:
        return False
    if a.tool_name == pocapproval.TOOL:
        await pocapproval.decided(session, a, want, user)
        return True
    # An agentic session or a mission waiting on this carries on now rather
    # than at its next look.
    if a.session_id is not None:
        await session.execute(
            update(AgentMission).where(AgentMission.session_id == a.session_id)
            .values(next_run_at=datetime.now(UTC))
            .execution_options(synchronize_session=False))
    return True


def _decision(raw: str) -> str:
    want = (raw or "").strip().lower()
    if want not in ("approve", "deny"):
        raise HTTPException(422, "decision is 'approve' or 'deny'")
    return want


@router.post("/api/approvals/{approval_id}/decide",
             response_model=ApprovalOut)
async def decide_approval(approval_id: int, body: DecideIn,
                          project: str = Query(...),
                          pr: Project = Depends(require_project("user")),
                          user: User = Depends(require_person),
                          session: AsyncSession = Depends(get_session)):
    """A human decides a held action: approve it, or deny it.

    Stamps `decided_by=human` with the operator's id -- the provenance
    the gate exists to keep. In a chat, approving does not itself run the
    action; it lets the agent's next identical attempt through (gate.decide
    reuses a standing approval by subject key). An agentic session runs it
    when it resumes. Only a `pending` decision can be settled here:
    re-deciding a settled one is refused rather than silently rewriting who
    decided it.
    """
    a = await session.get(Approval, approval_id)
    if a is None or a.project_id != pr.id:
        raise HTTPException(404, f"no approval {approval_id} on {pr.code}")
    if why := await _may_decide(session, user, a,
                                await effective_role(session, user, pr.id)):
        raise HTTPException(403, why)
    if a.status != "pending":
        raise HTTPException(
            409, f"approval {approval_id} is already {a.status}")
    if (a.tool_name == pocapproval.TOOL and body.decision == "approve"
            and await _changed(session, a)):
        raise HTTPException(409, CHANGED)
    want = _decision(body.decision)
    if body.for_task and want == "approve":
        await _allow_for_task(session, a, user)
    if not await _settle(session, a, want, user, body.note):
        raise HTTPException(409, f"approval {approval_id} was just decided")
    await session.commit()
    await session.refresh(a)
    await broker.publish("approvals", action="update", project=pr.code)
    rule_name = None
    if a.rule_id:
        rule_name = (await session.execute(
            select(ApprovalRule.name).where(
                ApprovalRule.id == a.rule_id))).scalar_one_or_none()
    return _approval_out(a, rule_name, {user.id: user.username},
                         (await _by_thread(session, {a.session_id})).get(a.session_id))


# ------------------------------------------------- the whole waiting queue
class WaitingOut(ApprovalOut):
    #: Null for a call made outside any project.
    project_code: str | None = None
    #: What is waiting: "session" (an agentic session), "mission" (a task)
    #: "chat", or "tool" for one with no thread: an MCP client or Slack.
    source: str = "chat"
    #: The session's or mission's id, when it is one.
    source_id: int | None = None
    title: str | None = None
    #: Whether this caller may decide it.
    can_decide: bool = False


class CountOut(BaseModel):
    count: int


def _visible(ids: list[int] | None, user: User):
    """Pending rows on projects the caller can see, and their own that have no
    project. `ids` None is a site admin: everything."""
    where = [Approval.status == "pending"]
    if ids is not None:
        where.append(or_(Approval.project_id.in_(ids),
                         Approval.project_id.is_(None)
                         & (Approval.requested_by_id == user.id)))
    return where


@router.get("/api/approvals/waiting/count", response_model=CountOut)
async def waiting_count(user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    ids = await visible_project_ids(session, user)
    return CountOut(count=(await session.execute(
        select(func.count(Approval.id)).where(*_visible(ids, user)))).scalar_one())


@router.get("/api/approvals/waiting", response_model=list[WaitingOut])
async def waiting(limit: int = Query(500, ge=1, le=2000),
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Everything waiting for a person, oldest first."""
    return await waiting_rows(session, user, limit)


async def waiting_rows(session: AsyncSession, user: User, limit: int, offset: int = 0,
                       project: Project | None = None) -> list[WaitingOut]:
    ids = await visible_project_ids(session, user)
    q = select(Approval).where(*_visible(ids, user))
    if project is not None:
        q = q.where(Approval.project_id == project.id)
    rows = (await session.execute(
        q.order_by(Approval.id).limit(limit).offset(offset))).scalars().all()
    if not rows:
        return []
    pids = {a.project_id for a in rows if a.project_id is not None}
    codes = dict((await session.execute(
        select(Project.id, Project.code).where(Project.id.in_(pids)))).all())
    roles = {pid: await effective_role(session, user, pid) for pid in pids}
    threads = [a.session_id for a in rows if a.session_id]
    titles = dict((await session.execute(
        select(AgentSession.id, AgentSession.title)
        .where(AgentSession.id.in_(threads)))).all())
    runs = {m.session_id: m for m in (await session.execute(
        select(AgentMission).where(AgentMission.session_id.in_(threads)))).scalars()}
    rules = dict((await session.execute(
        select(ApprovalRule.id, ApprovalRule.name).where(
            ApprovalRule.id.in_({a.rule_id for a in rows if a.rule_id})))).all())
    tasks = await _by_thread(session, set(runs))
    out = []
    for a in rows:
        run = runs.get(a.session_id)
        out.append(WaitingOut(
            **_approval_out(a, rules.get(a.rule_id), {},
                            tasks.get(a.session_id)).model_dump(),
            project_code=codes.get(a.project_id),
            source=("proof" if a.tool_name == pocapproval.TOOL else
                    run.kind if run else "chat" if a.session_id else "tool"),
            source_id=(a.poc_id if a.tool_name == pocapproval.TOOL else
                       run.id if run else None),
            title=titles.get(a.session_id),
            can_decide=await _may_decide(
                session, user, a, roles.get(a.project_id)) is None))
    return out


class BulkIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    decision: str  # "approve" | "deny"
    note: str | None = None


class BulkResult(BaseModel):
    id: int
    ok: bool
    error: str | None = None


class BulkOut(BaseModel):
    decided: int
    results: list[BulkResult]


@router.post("/api/approvals/bulk", response_model=BulkOut)
async def decide_many(body: BulkIn,
                      user: User = Depends(require_person),
                      session: AsyncSession = Depends(get_session)):
    """Approve or deny several. Each is checked against its own project, and
    one the caller may not decide does not stop the others."""
    want = _decision(body.decision)
    roles: dict[int, str | None] = {}
    results, touched = [], set()
    for approval_id in dict.fromkeys(body.ids):
        a = await session.get(Approval, approval_id)
        role = None
        if a is not None and a.project_id is not None:
            if a.project_id not in roles:
                roles[a.project_id] = await effective_role(session, user, a.project_id)
            role = roles[a.project_id]
        if a is None or (a.project_id is not None and role is None):
            # The same answer for another engagement's row and for none.
            error = "no such approval"
        else:
            error = await _may_decide(session, user, a, role)
        if (error is None and a.tool_name == pocapproval.TOOL
                and body.decision == "approve" and await _changed(session, a)):
            error = CHANGED
        if error is not None:
            pass
        elif a.status != "pending" or not await _settle(session, a, want, user, body.note):
            error = "already decided"
        else:
            touched.add(a.project_id)
        results.append(BulkResult(id=approval_id, ok=error is None, error=error))
    await session.commit()
    if touched:
        for code in (await session.execute(
                select(Project.code).where(Project.id.in_(touched)))).scalars():
            await broker.publish("approvals", action="update", project=code)
    return BulkOut(decided=sum(r.ok for r in results), results=results)


class TurboIn(BaseModel):
    turbo: bool


@router.post("/api/approvals/turbo")
async def set_turbo(body: TurboIn, project: str = Query(...),
                    thread: int = Query(..., description="The thread to switch"),
                    pr: Project = Depends(require_project("user")),
                    user: User = Depends(require_person),
                    session: AsyncSession = Depends(get_session)):
    """Turn a thread's auto-approve on or off.

    It covers everything the agent may do here for the person asking: deletes
    and admin changes too.

    Scoped to ONE thread, deliberately: turbo is "I am watching this
    conversation, approve its holds as they come", not a site switch. It
    auto-approves what a `require` rule held; it does NOT disable a `deny`
    rule (that is enforced in gate.decide, where deny is checked first).
    """
    sess = await session.get(AgentSession, thread)
    if sess is None or sess.project_id != pr.id:
        raise HTTPException(404, f"no thread {thread} on {pr.code}")
    was = sess.turbo, sess.turbo_by_id
    sess.turbo = bool(body.turbo)
    sess.turbo_by_id = user.id if sess.turbo else None
    if was != (sess.turbo, sess.turbo_by_id):
        await audit.record(
            session, "ui", "agent.auto_approve", user=user, project_code=pr.code,
            detail=f"auto-approve switched {'on' if sess.turbo else 'off'} "
                   f"for chat {thread}")
    await session.commit()
    return {"ok": True, "thread": thread, "turbo": sess.turbo}
