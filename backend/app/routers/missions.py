"""Start, watch and stop the agent's missions. The work is app/agent/missions.py."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..agent import missions, missionscrub, writeback
from ..agent.missionctx import ACTIVE, writing
from ..db import get_session
from ..models import AgentMission, AgentSession, Project, User
from ..security import get_current_user, require_project
from .agent import _resolve_with_failover

router = APIRouter(prefix="/api/agent/missions", tags=["agent"])


class MissionIn(BaseModel):
    goal: str = Field(min_length=1, max_length=4000)
    max_turns: int = Field(10, ge=1, le=50)
    max_minutes: int = Field(120, ge=1, le=1440)
    max_tokens: int = Field(500_000, ge=1000, le=5_000_000)


class MissionOut(BaseModel):
    id: int
    thread: int
    goal: str
    status: str
    reason: str | None = None
    report: str | None = None
    active: bool
    #: Its thread takes no other messages: live, or still finishing a turn.
    writing: bool = False
    owner: str | None = None
    turns_used: int
    max_turns: int
    tokens_used: int
    max_tokens: int
    waiting_on: int = 0
    deadline: datetime
    created_at: datetime
    last_turn_at: datetime | None = None
    finished_at: datetime | None = None


async def _out(session: AsyncSession, m: AgentMission) -> MissionOut:
    owner = await session.get(User, m.owner_id) if m.owner_id else None
    return MissionOut(
        thread=m.session_id, active=m.status in ACTIVE,
        writing=await writing(session, m.session_id),
        owner=owner.username if owner else None,
        waiting_on=await missions.outstanding(session, m.id),
        **{k: getattr(m, k) for k in (
            "id", "goal", "status", "reason", "report", "turns_used",
            "max_turns", "tokens_used", "max_tokens", "deadline",
            "created_at", "last_turn_at", "finished_at")})


@router.get("", response_model=list[MissionOut])
async def list_missions(pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    """This project's recent missions, newest first."""
    rows = (await session.execute(
        select(AgentMission).where(AgentMission.project_id == pr.id)
        .order_by(AgentMission.id.desc()).limit(20))).scalars().all()
    return [await _out(session, m) for m in rows]


@router.post("", response_model=MissionOut, status_code=201)
async def start_mission(body: MissionIn,
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Give the agent a goal to work at unattended. One at a time per project."""
    goal = body.goal.strip()
    if not goal:
        raise HTTPException(422, "a mission needs a goal")
    provider, token, _model, _src, base_url, _cfg = (
        await _resolve_with_failover(session, pr))[0]
    if not (base_url if provider == "local" else token):
        raise HTTPException(422, "no model is configured for this project")
    now = datetime.now(UTC)
    thread = AgentSession(project_id=pr.id, opened_by_id=user.id, last_at=now,
                          title=f"Mission: {goal}"[:200])
    session.add(thread)
    await session.flush()
    m = AgentMission(
        project_id=pr.id, session_id=thread.id, owner_id=user.id, goal=goal,
        status="running", max_turns=body.max_turns, max_tokens=body.max_tokens,
        deadline=now + timedelta(minutes=body.max_minutes), next_run_at=now)
    session.add(m)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "a mission is already running on this "
                                 "project; stop it first") from None
    await session.refresh(m)
    return await _out(session, m)


@router.post("/{mission_id}/stop", response_model=MissionOut)
async def stop_mission(mission_id: int,
                       pr: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Stop it. A turn in progress runs no further tools, and its queued
    tasks are cancelled; tasks a Ghost already holds run to the end."""
    m = (await session.execute(
        select(AgentMission).where(AgentMission.id == mission_id,
                                   AgentMission.project_id == pr.id)
        .with_for_update())).scalars().first()
    if m is None:
        raise HTTPException(404, f"no mission {mission_id} on {pr.code}")
    if m.status in ACTIVE:
        missions.finish(m, "stopped", f"stopped by {user.username}")
        await missions.cancel_queued(session, m.id)
        await writeback.mission_ended(session, m,
                                      await missionscrub.stored(session, pr.id))
    await session.commit()
    await session.refresh(m)
    return await _out(session, m)
