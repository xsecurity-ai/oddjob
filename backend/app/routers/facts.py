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
from ..models import Project, User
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
