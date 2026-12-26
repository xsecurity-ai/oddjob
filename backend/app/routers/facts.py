"""HTTP surface for the engagement fact-graph (app/factgraph.py).

Working memory IS engagement data, so every route is project-scoped through
`require_project`: a `readonly` role reads, a `user` role writes. The
`project_id` filter in `factgraph` is what keeps one engagement's memory out
of another's; the role check here is what keeps a reader out of an engagement
that is not theirs.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from .. import factgraph
from ..db import get_session
from ..models import Fact, Project, User
from ..security import get_current_user, require_project

router = APIRouter(prefix="/api/facts", tags=["facts"])


def _row(f) -> dict:
    return {"id": f.id, "kind": f.kind, "subject": f.subject, "body": f.body,
            "source": f.source,
            "created_at": f.created_at.isoformat() if f.created_at else None}


class NewFact(BaseModel):
    kind: str
    subject: str
    body: str
    source: str | None = None


@router.get("")
async def list_facts(subject: str = "", kind: str = "",
                     pr: Project = Depends(require_project("readonly")),
                     session: AsyncSession = Depends(get_session)):
    """This engagement's working memory, newest first. Filter by `subject`
    (substring, case-insensitive) or `kind` (fact|intent|hint)."""
    try:
        rows = await factgraph.read(session, pr.id, subject=subject or None,
                                    kind=kind or None)
    except factgraph.FactRejected as e:
        raise HTTPException(422, str(e)) from e
    return {"items": [_row(f) for f in rows], "total": len(rows)}


class FactPatch(BaseModel):
    kind: str | None = None
    subject: str | None = None
    body: str | None = None


async def _one(session: AsyncSession, pr: Project, fact_id: int) -> Fact:
    f = await session.get(Fact, fact_id)
    if f is None or f.project_id != pr.id:
        raise HTTPException(404, f"no fact {fact_id} on {pr.code}")
    return f


@router.patch("/{fact_id}")
async def edit_fact(fact_id: int, body: FactPatch,
                    pr: Project = Depends(require_project("user")),
                    session: AsyncSession = Depends(get_session)):
    f = await _one(session, pr, fact_id)
    try:
        if body.kind is not None:
            f.kind = factgraph.clean_kind(body.kind)
        if body.subject is not None:
            f.subject = factgraph.clean_subject(body.subject)
        if body.body is not None:
            f.body = factgraph.clean_body(body.body)
    except factgraph.FactRejected as e:
        raise HTTPException(422, str(e)) from e
    await session.commit()
    return _row(f)


@router.delete("/{fact_id}", status_code=204)
async def delete_fact(fact_id: int,
                      pr: Project = Depends(require_project("user")),
                      session: AsyncSession = Depends(get_session)):
    await session.delete(await _one(session, pr, fact_id))
    await session.commit()


@router.post("")
async def add_fact(body: NewFact,
                   pr: Project = Depends(require_project("user")),
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Write one fact/intent/hint into this engagement's memory."""
    try:
        f = await factgraph.record(
            session, pr.id, body.kind, body.subject, body.body,
            source=body.source or f"user:{user.username}")
    except factgraph.FactRejected as e:
        raise HTTPException(422, str(e)) from e
    await session.commit()
    return _row(f)
