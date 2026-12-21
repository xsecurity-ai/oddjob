"""HTTP surface for the campaign orchestrator (app/orchestrator.py).

One route, read-only and project-scoped: a DRY-RUN plan of what the agent
would do across the engagement's top-ranked hosts. It queues nothing, so a
`readonly` role is enough; running any of it is a separate, gated act.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from .. import orchestrator, ranking
from ..db import get_session
from ..models import Project, User
from ..security import get_current_user, require_project

router = APIRouter(prefix="/api/campaign", tags=["campaign"])


class Approval(BaseModel):
    """One `confirm`-tier task an operator approves, by its plan triple."""
    host: str
    skill: str
    kind: str


class ConfirmIn(BaseModel):
    approvals: list[Approval] = []


@router.get("/plan")
async def campaign_plan(limit: int = 10, kind: str = "all",
                        pr: Project = Depends(require_project("readonly")),
                        _: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """A dry-run campaign plan: the top hosts, the skills each matches, and
    the Ghost tasks those skills would run — each marked queue / confirm /
    operator / refused. Queues nothing."""
    k = (kind or "all").strip().lower()
    if k not in ranking.KINDS:
        k = "all"
    return await orchestrator.plan(session, pr, limit=limit, kind=k)


@router.post("/run")
async def campaign_run(limit: int = 10, kind: str = "all", confirm: bool = False,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Run the campaign plan. `confirm=false` (default) queues nothing and
    returns the plan; `confirm=true` queues the auto-eligible (recon-tier,
    in-scope) tasks and only those, routing each through the Ghost task
    chokepoint so scope/RoE are enforced once. Needs `user` role — it writes."""
    k = (kind or "all").strip().lower()
    if k not in ranking.KINDS:
        k = "all"
    return await orchestrator.execute(session, pr, user, limit=limit, kind=k,
                                      confirm=confirm)


@router.post("/confirm")
async def campaign_confirm(body: ConfirmIn, limit: int = 10, kind: str = "all",
                           pr: Project = Depends(require_project("user")),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """The per-task human go: queue the `confirm`-tier tasks named in
    `approvals` (each a `{host, skill, kind}` triple from `/plan`), and only
    those — and only while they are still `confirm`-tier. A triple that is
    now `queue`, `operator` or `refused` is rejected, not queued. With no
    approvals it lists the confirm-tier tasks available to approve. Needs
    `user` role — it writes. Each queue routes through the Ghost-task
    chokepoint, so scope/RoE are enforced once."""
    k = (kind or "all").strip().lower()
    if k not in ranking.KINDS:
        k = "all"
    return await orchestrator.confirm_tasks(
        session, pr, user,
        approvals=[a.model_dump() for a in body.approvals],
        limit=limit, kind=k)


@router.get("/fanout")
async def campaign_fanout(limit: int = 10, kind: str = "all",
                          workers: int | None = None,
                          pr: Project = Depends(require_project("readonly")),
                          _: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Split the campaign plan into disjoint host shards for parallel
    sub-agents, each with a slice of the shared connection budget. Queues
    nothing — it is the division of labour."""
    k = (kind or "all").strip().lower()
    if k not in ranking.KINDS:
        k = "all"
    return await orchestrator.fanout(session, pr, workers=workers, limit=limit,
                                     kind=k)
