"""Engagement working memory -- a per-engagement Fact / Intent / Hint graph.

A campaign's reasoning used to live only in the chat thread, so it was lost
the moment tool results fell out of context (`agent/budget.py`). The
fact-graph gives every worker in an engagement a durable place to write and
read that reasoning:

  fact    something observed and now known      ("cms1 runs Drupal 10.2")
  intent  something to pursue next              ("try CVE-2026-132165 on cms1")
  hint    a caveat worth recalling later        ("443 on cms1 is an Akamai edge")

Each is keyed by a `subject` -- a host, a product, a technique -- so a later
worker can ask "what do we already know about X" and get the answer instead of
re-deriving it. Everything is scoped HARD to the project: every read filters on
`project_id`, so one engagement's memory is invisible to another. That is the
same isolation the agent's tool layer enforces, kept here at the data layer so
a careless caller cannot cross it.

This module is the small, testable core: validate, write, read. The router
(`app/routers/facts.py`) and the agent tools call it; neither re-implements the
rules.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Fact

#: The three kinds. Named once so the API, the tools and the tests agree.
KINDS = ("fact", "intent", "hint")
MAX_SUBJECT = 200
MAX_BODY = 8000
MAX_SOURCE = 64
#: A single read never returns more than this; the caller narrows by subject.
READ_CAP = 200


class FactRejected(ValueError):
    """A fact that must not be stored, with a reason naming what is wrong."""


def clean_kind(kind: str) -> str:
    k = (kind or "").strip().lower()
    if k not in KINDS:
        raise FactRejected(f"kind must be one of {', '.join(KINDS)}, not {kind!r}")
    return k


def clean_subject(subject: str) -> str:
    s = (subject or "").strip()
    if not s:
        raise FactRejected("a fact needs a subject (what it is about)")
    if len(s) > MAX_SUBJECT:
        raise FactRejected(f"subject is at most {MAX_SUBJECT} characters")
    if "\n" in s or "\r" in s:
        raise FactRejected("a subject is one line")
    return s


def clean_body(body: str) -> str:
    b = (body or "").strip()
    if not b:
        raise FactRejected("a fact needs a body (what is known)")
    if len(b) > MAX_BODY:
        raise FactRejected(f"body is at most {MAX_BODY} characters")
    return b


async def record(session: AsyncSession, project_id: int, kind: str,
                 subject: str, body: str, *, source: str | None = None) -> Fact:
    """Write one fact into an engagement's memory. Caller commits.

    Raises `FactRejected` when the entry is malformed, so a bad write is a
    named refusal rather than a row that reads as knowledge and is not.
    """
    fact = Fact(project_id=project_id, kind=clean_kind(kind),
                subject=clean_subject(subject), body=clean_body(body),
                source=(source or "").strip()[:MAX_SOURCE] or None)
    session.add(fact)
    await session.flush()
    return fact


async def read(session: AsyncSession, project_id: int, *,
               subject: str | None = None, kind: str | None = None,
               limit: int = READ_CAP) -> list[Fact]:
    """An engagement's facts, newest first. Always scoped to `project_id`.

    `subject` matches case-insensitively and by substring, so "cms1" finds
    "cms1.acme.example"; `kind` filters to one of fact/intent/hint.
    """
    q = select(Fact).where(Fact.project_id == project_id)
    if subject and subject.strip():
        q = q.where(Fact.subject.ilike(f"%{subject.strip()}%"))
    if kind and kind.strip():
        q = q.where(Fact.kind == clean_kind(kind))
    q = q.order_by(Fact.created_at.desc(), Fact.id.desc()).limit(
        max(1, min(limit, READ_CAP)))
    return list((await session.execute(q)).scalars().all())
