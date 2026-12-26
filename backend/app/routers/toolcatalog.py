"""What a model can call here: the built-in agent's tools and the MCP server's.

    GET    /api/tools                 every tool, and whether it waits for a person
    GET    /api/tools/agents          the AI workers: role, model, limits, use
    PATCH  /api/tools/{name}          change a tool's switches (site admin, signed in)
    POST   /api/tools/run             run a tool of app/tooldefs.py (the MCP server)
    POST   /api/tools/gate            may this call of another MCP tool run now?
    GET    /api/tools/approvals/{id}  what became of a call that had to wait

The list is read from the two registries themselves, so the page cannot fall
behind them.
"""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, tooldefs, toolrun, toolstats
from ..agent import gate, guard, roster
from ..agent.tools import build
from ..db import get_session, release
from ..models import (
    ROLE_ORDER,
    Approval,
    KnownSoftware,
    Project,
    Report,
    ReportPack,
    Repository,
    Service,
    Target,
    ToolCallDay,
    ToolPolicy,
    User,
    Vuln,
    utcnow,
)
from ..security import (
    effective_role,
    get_current_user,
    is_site_admin_member,
    require_person,
    visible_project_ids,
)

router = APIRouter(prefix="/api/tools", tags=["tools"])


def _type(spec: dict) -> str:
    """A schema's shape in one line: `array of integer`, `string: a | b`."""
    kind = spec.get("type") or ""
    out = " or ".join(kind) if isinstance(kind, list) else str(kind)
    if spec.get("enum"):
        out += ": " + " | ".join(str(v) for v in spec["enum"])
    if spec.get("items"):
        out += f" of {_type(spec['items'])}"
    if props := spec.get("properties"):
        inner = ", ".join(f"{k}: {_type(v)}" for k, v in props.items())
        out += f" {{{inner}}}"
    return out


def _agent_args(schema: dict) -> list[dict]:
    required = set(schema.get("required") or ())
    return [{"name": name, "type": _type(spec),
             "required": name in required,
             "description": str(spec.get("description") or "")}
            for name, spec in (schema.get("properties") or {}).items()]


def catalog() -> list[dict]:
    """One row per capability; a tool both surfaces have is one row, with each
    surface's own arguments."""
    import oddjob_mcp

    # Building only declares the tools, so a placeholder project will do. Both
    # ways round: project writes exist only with a project in view, and
    # `create_project` only without one.
    anywhere = build(None, None, None, True, every=True)
    inside = build(None, SimpleNamespace(id=0, code=""), None, True, role="admin",
                   every=True)
    rows = {t.name: {"name": t.name, "title": t.title, "summary": t.summary,
                     "agent": True, "mcp": [], "writes": t.writes,
                     "description": t.description, "args": _agent_args(t.schema)}
            for t in (*anywhere, *inside)}
    for m in oddjob_mcp.MANIFEST.values():
        row = rows.get(m.agent_equivalent or m.name)
        if row is None:
            row = rows[m.name] = {
                "name": m.name, "title": m.title, "summary": m.summary,
                "agent": False, "mcp": [], "writes": m.writes,
                "description": m.description, "args": []}
        row["mcp"].append({"name": m.name, "title": m.title,
                           "description": m.description, "args": [
            {"name": n, "type": p["annotation"], "required": p["required"],
             "description": ""} for n, p in m.params.items()]})
        row["writes"] = row["writes"] or m.writes
    for row in rows.values():
        row["kind"] = tooldefs.kind_of(row["name"], row["writes"])
    return sorted(rows.values(), key=lambda r: r["name"])


def _default(name: str) -> bool:
    return tooldefs.default_approval(name) or guard.covers(name)


@router.get("")
async def tools(user: User = Depends(get_current_user),
                session: AsyncSession = Depends(get_session)):
    changed = await toolrun.policies(session)
    items = catalog()
    admin = await is_site_admin_member(session, user.id)
    sets = roster.tool_sets({r["name"] for r in items if r["agent"]})
    calls = await _calls(session) if admin else {}
    for row in items:
        name = row["name"]
        row["approval_default"] = _default(name)
        row["require_approval"] = row["writes"] and changed.get(
            name, row["approval_default"])
        row["enabled"] = not toolstats.is_off(name)
        row["agents"] = [a.key for a in roster.AGENTS if name in sets.get(a.key, ())]
        # Null for somebody who may not see them: not the same as none.
        row["calls"] = calls.get(name, NO_CALLS) if admin else None
    return {"items": items, "can_edit": admin, "days": roster.DAYS}


NO_CALLS = {"total": 0, "failed": 0, "by": {}, "last": None}


async def _calls(session: AsyncSession) -> dict[str, dict]:
    """tool -> its calls in the last `roster.DAYS` days, by agent."""
    await toolstats.flush(session)
    out: dict[str, dict] = {}
    for tool, agent, n, failed, last in (await session.execute(
            select(ToolCallDay.tool, ToolCallDay.agent, func.sum(ToolCallDay.calls),
                   func.sum(ToolCallDay.failed), func.max(ToolCallDay.day))
            .where(ToolCallDay.day > utcnow().date() - timedelta(days=roster.DAYS))
            .group_by(ToolCallDay.tool, ToolCallDay.agent))).all():
        row = out.setdefault(tool, {"total": 0, "failed": 0, "by": {}, "last": last})
        row["total"] += n
        row["failed"] += failed
        row["by"][agent] = n
        row["last"] = max(row["last"], last)
    return out


@router.get("/agents")
async def agents(user: User = Depends(get_current_user),
                 session: AsyncSession = Depends(get_session)):
    """Every AI worker: its job, model, limits and, for a site admin, its use."""
    admin = await is_site_admin_member(session, user.id)
    names = {r["name"] for r in catalog() if r["agent"]}
    return {"items": await roster.roster(session, names, usage=admin),
            "days": roster.DAYS}


class PolicyIn(BaseModel):
    require_approval: bool | None = None
    enabled: bool | None = None


@router.patch("/{name}")
async def set_policy(name: str, body: PolicyIn,
                     user: User = Depends(require_person),
                     session: AsyncSession = Depends(get_session)):
    """Whether this tool may be called at all, and whether its calls wait for a
    person, on the whole site."""
    if not await is_site_admin_member(session, user.id):
        raise HTTPException(403, "only a site admin can change a tool")
    row = next((t for t in catalog() if t["name"] == name), None)
    if row is None:
        raise HTTPException(404, f"no tool {name!r}")
    if body.require_approval is not None and not row["writes"]:
        raise HTTPException(404, f"no tool {name!r} that changes anything")
    return await store_policy(session, user, name, body)


async def store_policy(session: AsyncSession, user: User, name: str, body: PolicyIn) -> dict:
    """Keep a site admin's answer about one tool. The caller checked both."""
    default = _default(name)
    policy = await session.get(ToolPolicy, name)
    approval = policy.require_approval if policy else default
    enabled = policy.enabled if policy else True
    for new, action, what in (
            (body.require_approval, "tool.require_approval", "Require Approval switched"),
            (body.enabled, "tool.enabled", "Switched")):
        if new is not None:
            await audit.record(session, "ui", action, user=user,
                               detail=f"{what} {'on' if new else 'off'} for {name}")
    approval = approval if body.require_approval is None else body.require_approval
    enabled = enabled if body.enabled is None else body.enabled
    if approval == default and enabled:
        if policy is not None:
            await session.delete(policy)
    elif policy is None:
        session.add(ToolPolicy(name=name, require_approval=approval, enabled=enabled,
                               updated_by_id=user.id))
    else:
        policy.require_approval, policy.enabled = approval, enabled
        policy.updated_by_id = user.id
    await session.commit()
    await toolstats.refresh(session)
    return {"name": name, "require_approval": approval, "enabled": enabled,
            "approval_default": default}


class CallIn(BaseModel):
    tool: str = Field(max_length=128)
    project: str | None = Field(default=None, max_length=64)
    args: dict = Field(default_factory=dict)


async def _project(session: AsyncSession, user: User, code: str | None) -> Project | None:
    """The project a call names, or None where it names none this person sees."""
    if not code:
        return None
    pr = (await session.execute(
        select(Project).where(Project.code == code.strip().upper()))).scalar_one_or_none()
    if pr is None or await effective_role(session, user, pr.id) is None:
        return None
    return pr


#: The argument that names a row -> where that row's project is.
_NAMED = {
    "finding_id": (Vuln, Target), "vuln_id": (Vuln, Target),
    "ids": (Vuln, Target), "service_id": (Service, Target),
    "report_id": (Report, None), "pack_id": (ReportPack, None),
    "software_id": (KnownSoftware, None),
    "repository_id": (Repository, None)}


async def _project_of(session: AsyncSession, user: User, args: dict) -> Project | None:
    """The one project the rows of a call are in, for a tool that names rows
    and no project. None when it is not one, or not the caller's to see."""
    for name, (model, via) in _NAMED.items():
        ids = args.get(name)
        ids = ids if isinstance(ids, list) else [ids]
        if not ids or not all(type(i) is int for i in ids):
            continue
        q = select(Target.project_id if via else model.project_id)
        if via:
            q = q.join(model, model.target_id == Target.id)
        pids = set((await session.execute(
            q.where(model.id.in_(ids[:2000])))).scalars())
        if len(pids) == 1 and (pid := pids.pop()) and await effective_role(
                session, user, pid):
            return await session.get(Project, pid)
        return None
    return None


def _context(request: Request, user: User, project: Project | None,
             rules: bool) -> gate.GateContext:
    key = getattr(request.state, "api_key_name", None)
    return gate.GateContext(
        project_id=project.id if project else None, session_id=None,
        user_id=user.id, rules=rules, guarded=True,
        key_bypass=key if getattr(request.state, "api_key_bypass", False) else None)


@router.post("/run")
async def run_tool(body: CallIn, request: Request,
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Run one of the shared tools as the holder of this API key.

    A refusal is an answer (`error`), not an HTTP error: the model reads it.
    """
    op = tooldefs.BY_NAME.get(body.tool)
    if op is None or not op.mcp:
        raise HTTPException(404, f"no tool {body.tool!r}")
    if toolstats.is_off(op.name):
        return {"error": toolstats.OFF.format(name=op.name)}
    pr = await _project(session, user, body.project)
    if pr is None and (op.project_bound or body.project):
        raise HTTPException(404, f"no project {body.project!r}" if body.project
                            else f"{op.name} needs a project")
    ctx = _context(request, user, pr, rules=True)
    caller = toolrun.Caller(
        user=user, project=pr, via="mcp",
        key=getattr(request.state, "api_key_name", None),
        authorization=request.headers.get("Authorization"))

    if op.writes and (why := await guard.mcp_refusal(
            session, user.id, op.name, body.args, pr.id if pr else None)):
        return {"error": why, "refused": True}
    # The tool works in sessions of its own; do not hold this one open.
    await release(session)
    with gate.active(ctx):
        return await toolrun.call(op, body.args, caller)


@router.post("/gate")
async def may_run(body: CallIn, request: Request,
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Whether an MCP tool that calls a route of its own may do so now.

    The route still applies the caller's role. Rules written for the built-in
    agent are not applied: they name that agent's arguments.
    """
    if toolstats.is_off(body.tool):
        return {"allow": False, "error": toolstats.OFF.format(name=body.tool)}
    pr = await _project(session, user, body.project)
    if pr is None and not body.project:
        pr = await _project_of(session, user, body.args)
    if why := await guard.mcp_refusal(session, user.id, body.tool, body.args,
                                      pr.id if pr else None):
        return {"allow": False, "error": why, "refused": True}
    if pr is None and type(body.args.get("repository_id")) is int:
        return {"allow": True}      # not theirs to see: the route says "not found"
    if pr is not None:
        role = await effective_role(session, user, pr.id)
        need = tooldefs.min_role(body.tool)
        if need != "site" and ROLE_ORDER[role] < ROLE_ORDER[need]:
            return {"allow": True}      # refused by the route, not by a person
    with gate.active(_context(request, user, pr, rules=False)):
        d = await gate.decide(body.tool, body.args)
    if d is None or d.allow:
        return {"allow": True}
    return {"allow": False, "error": d.reason, "approval_required": True,
            "approval_id": d.approval_id}


@router.get("/approvals/{approval_id}")
async def approval_status(approval_id: int,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    a = await session.get(Approval, approval_id)
    ids = await visible_project_ids(session, user)
    if a is None or not (ids is None or a.requested_by_id == user.id
                         or a.project_id in ids):
        raise HTTPException(404, f"no approval {approval_id}")
    said = {
        "pending": "Nobody has decided yet. It has not run.",
        "denied": "A person refused it. Do not try it another way.",
        "approved": ("It already ran." if a.ran_at else
                     f"Approved. Call {a.tool_name} again with exactly the same "
                     "arguments to run it, once."),
    }
    return {"id": a.id, "tool": a.tool_name, "status": a.status, "note": a.note,
            "ran": a.ran_at is not None, "next": said[a.status]}
