"""Turn a model reply into one usage record.

The two providers report spend under different names, and this is the
one place that knows the mapping, so nothing downstream -- the call-log,
and the budget feat-02 will read from the same rows -- has to care which
provider answered.

  Anthropic   input_tokens, output_tokens,
              cache_read_input_tokens, cache_creation_input_tokens
  OpenAI      prompt_tokens, completion_tokens, total_tokens, and
              cached_tokens, which the loop lifts out of the nested
              prompt_tokens_details when the server reports it

OpenAI counts cached input INSIDE prompt_tokens and Anthropic counts it
beside input_tokens. The columns follow Anthropic: `prompt_tokens` is what
was read fresh, so the parts add up to the total for both.

`usage_breakdown` collapses both onto the column names, and
`llm_call_from_reply` builds the ORM row the callers add to their own
session and commit. It is deliberately pure of IO: the caller owns the
transaction, which is what lets the chat endpoint record the call in the
same commit as the turns it belongs to.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import LlmCall

#: The token columns a budget sums over, in one place so the aggregate
#: and the per-row serialiser cannot drift apart. Derived from the
#: table, never hand-listed: a column added to `LlmCall` with "tokens"
#: in its name joins the totals automatically.
TOKEN_COLUMNS = tuple(
    c.name for c in LlmCall.__table__.columns if c.name.endswith("_tokens"))


def usage_breakdown(usage: dict[str, Any] | None) -> dict[str, int]:
    """Normalise a provider usage dict onto the LlmCall token columns.

    Reads only the keys it knows and coerces each to an int, so a
    provider that adds a field, or reports a float, cannot land a bad
    value in a NOT NULL integer column. `total_tokens` is the provider's
    own figure when it gave one (OpenAI does), otherwise the sum of the
    parts (Anthropic does not report a total, and its input_tokens
    already excludes the cached ones, so the four add up without
    double-counting).
    """
    u = usage or {}

    def i(*names: str) -> int:
        for n in names:
            v = u.get(n)
            if isinstance(v, bool):      # bool is an int subclass; not a count
                continue
            if isinstance(v, (int, float)):
                return int(v)
        return 0

    prompt = i("prompt_tokens", "input_tokens")
    completion = i("completion_tokens", "output_tokens")
    cache_read = i("cache_read_input_tokens", "cache_read_tokens")
    cache_write = i("cache_creation_input_tokens", "cache_write_tokens")
    total = i("total_tokens")
    if cached := min(i("cached_tokens"), prompt):
        prompt, cache_read = prompt - cached, cached
    if not total:
        total = prompt + completion + cache_read + cache_write
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "cache_read_tokens": cache_read,
        "cache_write_tokens": cache_write,
        "total_tokens": total,
    }


def llm_call_from_reply(reply, *, provider: str, model: str,
                        project_id: int | None,
                        started_at: datetime | None = None,
                        finished_at: datetime | None = None,
                        user_id: int | None = None,
                        session_id: int | None = None,
                        kind: str = "chat",
                        label: str | None = None) -> LlmCall:
    """Build the usage row for one `anthropic_chat`/`openai_chat` reply.

    The caller adds it with `llmcontent.add_call` and commits -- see the
    module docstring. `reply` is a `providers.Reply`; only its `usage`, `turns`
    and `stop_reason` are read, so a test can hand in a stub.
    """
    tokens = usage_breakdown(getattr(reply, "usage", None))
    duration_ms = None
    if started_at is not None and finished_at is not None:
        duration_ms = max(0, int((finished_at - started_at).total_seconds() * 1000))
    call = LlmCall(
        project_id=project_id,
        session_id=session_id,
        user_id=user_id,
        kind=kind,
        label=(label or None),
        provider=(provider or "")[:16],
        model=(model or "")[:128],
        turns=int(getattr(reply, "turns", 0) or 0),
        stop_reason=(getattr(reply, "stop_reason", None) or None),
        started_at=started_at,
        duration_ms=duration_ms,
        **tokens,
    )
    # Not a column. `llmcontent.add_call` masks and stores it.
    call.__dict__["_reply"] = reply
    return call


async def usage_totals(session: AsyncSession, *, project_id: int,
                       since: datetime | None = None,
                       agent_session_id: int | None = None,
                       kind: str | None = None) -> dict[str, int]:
    """Sum one project's spend, optionally within a window or a thread.

    **This is the read feat-02's budget enforces against.** A cap is a
    ceiling on a SUM over some window -- "this project may spend N tokens
    a day" -- so the budget asks here for the total since the window
    opened and compares it, rather than re-deriving the accounting. Kept
    an in-process function, not only an HTTP route, so the enforcement
    path never leaves the process to read a number it must trust.

    Returns `calls`, `turns` and one entry per token column. A project
    that has spent nothing reads as zeros, never as missing keys, so a
    caller never has to coalesce.
    """
    cols = [func.count().label("calls"),
            func.coalesce(func.sum(LlmCall.turns), 0).label("turns")]
    cols += [func.coalesce(func.sum(getattr(LlmCall, n)), 0).label(n)
             for n in TOKEN_COLUMNS]
    q = select(*cols).where(LlmCall.project_id == project_id)
    if since is not None:
        q = q.where(LlmCall.created_at >= since)
    if agent_session_id is not None:
        q = q.where(LlmCall.session_id == agent_session_id)
    if kind is not None:
        q = q.where(LlmCall.kind == kind)
    row = (await session.execute(q)).one()
    return {k: int(v or 0) for k, v in row._mapping.items()}
