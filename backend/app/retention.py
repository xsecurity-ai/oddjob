"""Retention for the telemetry tables that grow with traffic, not with
the engagement.

Three tables accumulate a row per event for ever: `events` (the per-target
activity feed), `agent_debug_logs` (ghost debug lines) and
`task_resource_samples` (the per-task CPU/RAM samples). None of them is
engagement evidence the way a finding or a captured exchange is -- they are
operational exhaust -- and on a long-running instance they are hundreds of
megabytes of it.

Unlike `audit.prune` (always on, a safety default of 7 days) and
`tasking.prune_task_output` (always on, 14 days), these are **off by
default**: a window of 0 means "keep for ever", because deleting an
operator's activity history or a ghost's debug trail is a choice they
should make deliberately, not one a deploy makes for them. Set a window in
site settings to turn each on.

Deletes run in bounded batches so a first sweep over a large backlog
neither locks the table nor builds one enormous transaction.

`events.at` and `agent_debug_logs.at` are indexed, so their sweep is an
index range scan. `task_resource_samples` is keyed on the TimestampMixin
`created_at`, which is NOT indexed -- acceptable while the table is small
(tens of thousands of rows), but if it grows an index on `created_at` is
the fix (left to a migration, not done here).
"""
from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .agent import llmcontent
from .models import AgentDebugLog, Event, LlmCallContent, TaskResourceSample

log = logging.getLogger(__name__)

#: Rows deleted per transaction. Large enough to clear a backlog in a
#: sensible number of round trips, small enough that one DELETE never
#: locks the table for long or bloats a single transaction.
BATCH = 5000

#: setting key -> (model, timestamp column). The default for each is 0
#: (disabled); see settings_spec.
_TABLES = {
    "events.retain_days": (Event, Event.at),
    "agent_debug_logs.retain_days": (AgentDebugLog, AgentDebugLog.at),
    "task_resource_samples.retain_days": (
        TaskResourceSample, TaskResourceSample.created_at),
}


async def _window(session: AsyncSession, key: str) -> int:
    """The configured window in days, or 0 (disabled) if unset/invalid.

    Note the semantics are the OPPOSITE of audit/output retention: here 0
    means keep for ever, because these sweeps are opt-in.
    """
    from .routers.settings import load_all
    try:
        return max(0, int((await load_all(session)).get(key)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


async def _prune(session: AsyncSession, model, ts_col, days: int) -> int:
    """Delete rows older than `days`, in batches. -> rows removed.

    Returns 0 immediately when disabled (days <= 0).
    """
    if days <= 0:
        return 0
    cutoff = datetime.now(UTC) - timedelta(days=days)
    total = 0
    while True:
        ids = (await session.execute(
            select(model.id).where(ts_col < cutoff).limit(BATCH))
        ).scalars().all()
        if not ids:
            break
        res = await session.execute(
            delete(model).where(model.id.in_(ids)))
        await session.commit()
        total += int(res.rowcount or 0)
        # A short batch means we have reached the end of the matching
        # rows; stop rather than issue one more query that finds none.
        if len(ids) < BATCH:
            break
    return total


async def sweep(session: AsyncSession) -> dict[str, int]:
    """Prune every telemetry table whose window is set. -> {key: removed}.

    Each table is independent: one failing (or being disabled) does not
    stop the others. Never raises -- a lost sweep costs disk, and the
    caller is a background loop that must outlive it.
    """
    removed: dict[str, int] = {}
    for key, (model, ts_col) in _TABLES.items():
        try:
            days = await _window(session, key)
            n = await _prune(session, model, ts_col, days)
            if n:
                removed[key] = n
        except Exception:                        # noqa: BLE001
            log.exception("retention sweep failed for %s", key)
            await session.rollback()
    # Model prompts and replies. Unlike the above, bounded by default, and 0
    # means "record none", so it also removes what is already there.
    try:
        days = await llmcontent.retain_days(session)
        cutoff = datetime.now(UTC) - timedelta(days=days)
        res = await session.execute(delete(LlmCallContent).where(
            LlmCallContent.created_at < cutoff))
        await session.commit()
        if res.rowcount:
            removed[llmcontent.RETAIN_KEY] = int(res.rowcount)
    except Exception:                            # noqa: BLE001
        log.exception("retention sweep failed for %s", llmcontent.RETAIN_KEY)
        await session.rollback()
    return removed
