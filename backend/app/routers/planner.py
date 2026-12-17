"""The autonomous planner endpoints (feat-06), first slice.

Two doors onto `app/agent/planner.py`:

    GET/POST /api/planner/plan    rank the frontier into a plan; record it
                                  as goal/intents when writes are on
    POST     /api/planner/step    run ONE bounded, gated, paced cycle

Both are scoped exactly like the frontier they read -- `resolve_project`
plus the project ACL -- so a planner never ranks or advances one
engagement's moves from another. The frontier itself is read through
`routers/exploration.frontier`, the one place that computes it, so the
planner and the read model cannot drift.

Autonomy is opt-in and default OFF: `Project.autonomy_max_cycles` is 0
until an admin raises it, and with it 0 `step` refuses to act and the
plan is proposal-only. The planner says which half is missing (no model,
no budget, no frontier, autonomy off, writes off) rather than looping.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..agent import planner
from ..db import get_session
from ..models import ROLE_ORDER, Project, User
from ..schemas import CycleOut, FrontierOut, PlanOut
from ..security import effective_role, get_current_user, require_project
from .agent import _resolve
from .exploration import frontier as read_frontier

router = APIRouter(prefix="/api/planner", tags=["planner"])

#: How many frontier rows the planner reads per list. Wide enough that a
#: cycle's top move is really the top of the whole frontier, not of a
#: short page -- but still bounded, the same discipline the frontier has.
PLAN_READ_LIMIT = 200


async def _frontier(session: AsyncSession, user: User, pr: Project) -> FrontierOut:
    """Read the project's frontier through the one endpoint that computes
    it, so the planner's input is byte-for-byte the read model."""
    return await read_frontier(project=pr.code, limit=PLAN_READ_LIMIT,
                               user=user, session=session)


async def _readiness(session: AsyncSession, pr: Project, user: User
                     ) -> tuple[dict, bool, bool, str]:
    """-> (cfg, model_configured, allow_writes, actor).

    `model_configured` and `allow_writes` are resolved exactly as the chat
    route resolves them (`_resolve` for the provider/token, the site write
    switch tightened by the caller's role), so the planner cannot act where
    the chat agent could not.
    """
    provider, token, _model, _source, base_url, cfg = await _resolve(session, pr)
    model_configured = bool(base_url) if provider == "local" else bool(token)
    allow = bool(cfg.get("agent.allow_writes", False))
    role = await effective_role(session, user, pr.id)
    # A reader never gains write access through the planner, whatever the
    # site setting says -- the same rule the chat route holds.
    if allow and ROLE_ORDER.get(role or "", -1) < ROLE_ORDER["user"]:
        allow = False
    return cfg, model_configured, allow, f"planner({user.username})"


def _max_steps(cfg: dict) -> int:
    return max(1, min(int(cfg.get("agent.max_steps") or 12), 50))


@router.get("/plan", response_model=PlanOut)
@router.post("/plan", response_model=PlanOut)
async def plan(request: Request, project: str = Query(...),
               record: bool = Query(
                   True, description="Record the plan as goal/intent nodes "
                                     "when writes are on (POST only)"),
               limit: int = Query(12, ge=1, le=100,
                                   description="max steps returned/recorded"),
               pr: Project = Depends(require_project("readonly")),
               user: User = Depends(get_current_user),
               session: AsyncSession = Depends(get_session)):
    """Rank the frontier into a plan, worst-explored-first.

    `readonly` may read a plan -- it is this engagement's own next moves,
    nothing from the client's estate. Recording the plan (a write to the
    goal/intent layer) happens only on a POST, only when writes are on and
    the caller is at least `user`; a GET, or a reader, gets the ranked plan
    without writing anything. `blocked` names the half a cycle would miss.
    """
    cfg, model_ok, allow_writes, actor = await _readiness(session, pr, user)
    # A GET is a read: it never writes, whatever `record` says. Only a POST
    # records, and then only when writes are on (the planner checks that).
    do_record = bool(record) and request.method == "POST"
    fro = await _frontier(session, user, pr)
    return await planner.propose(
        session, pr, fro, cfg=cfg, model_configured=model_ok,
        allow_writes=allow_writes, actor=actor,
        fire_probes=pr.autonomy_fire_probes, limit=limit,
        max_steps=_max_steps(cfg), record=do_record)


@router.post("/step", response_model=CycleOut)
async def step(project: str = Query(...),
               pr: Project = Depends(require_project("readonly")),
               user: User = Depends(get_current_user),
               session: AsyncSession = Depends(get_session)):
    """Run ONE bounded autonomous cycle, or say why it cannot.

    Opt-in and default OFF: with `autonomy_max_cycles` at 0 this refuses
    with `autonomy_off` and changes nothing. With it positive, and a model,
    a budget and an actionable frontier move present, it advances exactly
    one cycle -- picking the top move, taking it through the approval gate
    and the noise profile, recording the result, and re-reading the
    frontier. A gate deny or hold stops it; it is never worked around.

    `readonly` may POST because the gate and the write switch are what
    actually decide whether anything happens -- a reader hits `writes_off`
    and nothing runs -- exactly as chat is open to readonly while its
    writes are governed separately.
    """
    cfg, model_ok, allow_writes, actor = await _readiness(session, pr, user)
    fro = await _frontier(session, user, pr)

    async def reread() -> FrontierOut:
        return await _frontier(session, user, pr)

    return await planner.step(
        session, pr, fro, cfg=cfg, model_configured=model_ok,
        allow_writes=allow_writes, actor=actor, reread=reread,
        fire_probes=pr.autonomy_fire_probes, user=user,
        max_steps=_max_steps(cfg))
