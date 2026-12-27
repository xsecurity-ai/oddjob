"""What AI tasks ask a person, and the answers (app/agent/questions.py).

    GET  /api/questions               those of a project, a task or everything you see
    POST /api/questions/{id}/answer   answer one; from an API key, suggest an answer
    POST /api/questions/{id}/dismiss  no answer: the agent decides by itself

An answer approves nothing. Approvals are in routers/approvals.py.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit
from ..agent import questions
from ..agent.missionctx import ACTIVE
from ..db import get_session
from ..events import broker
from ..models import (
    ROLE_ORDER,
    AgentJob,
    AgentMission,
    AgentQuestion,
    Project,
    User,
)
from ..security import (
    effective_role,
    get_current_user,
    require_person,
    require_project,
    visible_project,
    visible_project_ids,
)
from .approvals import TaskRef, task_refs

router = APIRouter(prefix="/api/questions", tags=["approvals"])


class QuestionOut(TaskRef):
    id: int
    project_code: str
    #: The minion or planner that asked. Null: the task itself.
    asked_by: str | None = None
    #: A model's words.
    question: str
    options: list[str] = []
    status: Literal["open", "answered", "dismissed", "timed_out", "ended"]
    asked_at: datetime
    #: When whoever asked is told to decide by itself. Null once settled.
    decides_at: datetime | None = None
    answer: str | None = None
    settled_by: str | None = None
    settled_at: datetime | None = None
    #: An answer an API key or an MCP client suggested. Not sent.
    draft: str | None = None
    draft_by: str | None = None
    can_answer: bool = False


class AnswerIn(BaseModel):
    answer: str = Field(min_length=1, max_length=questions.MAX_ANSWER)


def is_open():
    """Open, and whoever asked is still there to read an answer."""
    return AgentQuestion.status == "open", AgentQuestion.mission_id.in_(
        select(AgentMission.id).where(AgentMission.status.in_(ACTIVE)))


async def count_open(session: AsyncSession, ids: list[int] | None) -> int:
    """`ids`: the projects somebody sees; None is every one."""
    q = select(func.count(AgentQuestion.id)).where(*is_open())
    if ids is not None:
        q = q.where(AgentQuestion.project_id.in_(ids))
    return await session.scalar(q) or 0


async def _out(session: AsyncSession, user: User,
               rows: list[AgentQuestion]) -> list[QuestionOut]:
    if not rows:
        return []
    pids = {q.project_id for q in rows}
    codes = dict((await session.execute(
        select(Project.id, Project.code).where(Project.id.in_(pids)))).all())
    may = {p: ROLE_ORDER.get(await effective_role(session, user, p) or "", -1)
           >= ROLE_ORDER["user"] for p in pids}
    refs = await task_refs(session, list((await session.execute(
        select(AgentMission).where(AgentMission.id.in_({q.task_id for q in rows})))
    ).scalars()))
    helpers = {j.mission_id: f"{(j.role or 'minion').capitalize()}: {j.title}"
               for j in (await session.execute(select(AgentJob).where(
                   AgentJob.parent_id.is_not(None),
                   AgentJob.mission_id.in_({q.mission_id for q in rows
                                            if q.mission_id != q.task_id})))).scalars()}
    who = dict((await session.execute(select(User.id, User.username).where(
        User.id.in_({q.settled_by_id for q in rows if q.settled_by_id})))).all())
    ends = await questions.limits(session, [q for q in rows if q.status == "open"])
    return [QuestionOut(
        **refs[q.task_id].model_dump(), id=q.id, project_code=codes[q.project_id],
        asked_by=helpers.get(q.mission_id), question=q.question,
        options=json.loads(q.options), status=q.status, asked_at=q.created_at,
        decides_at=ends.get(q.id), answer=q.answer,
        settled_by=who.get(q.settled_by_id), settled_at=q.settled_at,
        draft=q.draft if q.status == "open" else None,
        draft_by=q.draft_by if q.status == "open" else None,
        can_answer=q.status == "open" and may[q.project_id]) for q in rows]


@router.get("", response_model=list[QuestionOut])
async def list_questions(project: str | None = Query(None),
                         task: int | None = Query(None, description="One AI Task's"),
                         status: Literal["open", "all"] = Query("open"),
                         limit: int = Query(200, ge=1, le=1000),
                         offset: int = Query(0, ge=0),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Questions AI tasks put to a person, oldest first. Without `project`,
    those of every project the caller sees."""
    q = select(AgentQuestion)
    if project:
        q = q.where(AgentQuestion.project_id
                    == (await visible_project(session, user, project)).id)
    elif (ids := await visible_project_ids(session, user)) is not None:
        q = q.where(AgentQuestion.project_id.in_(ids))
    if task is not None:
        q = q.where(AgentQuestion.task_id == task)
    if status == "open":
        q = q.where(*is_open())
    rows = (await session.execute(
        q.order_by(AgentQuestion.id).limit(limit).offset(offset))).scalars().all()
    return await _out(session, user, list(rows))


async def _open(session: AsyncSession, pr: Project, question_id: int) -> AgentQuestion:
    q = await session.get(AgentQuestion, question_id)
    if q is None or q.project_id != pr.id:
        raise HTTPException(404, f"no question {question_id} on {pr.code}")
    m = await session.get(AgentMission, q.mission_id)
    if q.status != "open" or m.status not in ACTIVE:
        raise HTTPException(409, "this question is no longer open")
    return q


async def _settled(session: AsyncSession, pr: Project, user: User, q: AgentQuestion,
                   status: str, answer: str | None = None) -> QuestionOut:
    if not await questions.settle(session, q, status, answer, user.id):
        raise HTTPException(409, "this question is no longer open")
    await audit.record(session, "ui", f"question.{status}", user=user,
                       project_code=pr.code,
                       detail=f"question {q.id} of task {q.task_id}")
    await session.commit()
    await session.refresh(q)
    await broker.publish("approvals", action="question", project=pr.code)
    return (await _out(session, user, [q]))[0]


@router.post("/{question_id}/answer", response_model=QuestionOut)
async def answer_question(question_id: int, body: AnswerIn, request: Request,
                          project: str = Query(...),
                          pr: Project = Depends(require_project("user")),
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    """Answer it. The agent goes on with it as a person's words, within its
    limits and rules; it approves no held call and widens nothing.

    From an API key (an MCP client too) it is kept as a suggestion, `draft`, and
    a person signed in sends it: a model must not answer a model.
    """
    text = body.answer.strip()
    if not text:
        raise HTTPException(422, "the answer is empty")
    key = getattr(request.state, "api_key_name", None)
    if key is None:
        await require_person(request, user)     # a tool of ours is not a person
        q = await _open(session, pr, question_id)
        return await _settled(session, pr, user, q, "answered", text)
    q = await _open(session, pr, question_id)
    await session.execute(
        update(AgentQuestion)
        .where(AgentQuestion.id == q.id, AgentQuestion.status == "open")
        .values(draft=text, draft_by=f"{user.username}, API key {key}"[:200])
        .execution_options(synchronize_session=False))
    await session.commit()
    await session.refresh(q)
    await broker.publish("approvals", action="question", project=pr.code)
    return (await _out(session, user, [q]))[0]


@router.post("/{question_id}/dismiss", response_model=QuestionOut)
async def dismiss_question(question_id: int, project: str = Query(...),
                           pr: Project = Depends(require_project("user")),
                           user: User = Depends(require_person),
                           session: AsyncSession = Depends(get_session)):
    """No answer: the agent is told to decide by itself."""
    q = await _open(session, pr, question_id)
    return await _settled(session, pr, user, q, "dismissed")
