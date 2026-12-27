"""How often each tool is called and by whom, and which tools are switched off.

Counts are by day, never by call: no argument, project or person is kept. They
are held in memory and added to `tool_call_days` every half minute, so counting
never adds a write to a tool call. A crash loses at most that half minute.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
from collections import Counter
from datetime import UTC, date, datetime

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("oddjob.toolstats")

#: Sent by `oddjob_mcp.py` with each request a tool makes, and with the first.
HEADER, FIRST = "X-Oddjob-Tool", "X-Oddjob-Tool-Call"
MCP = "mcp"
OFF = "a site admin switched the tool {name} off on this Oddjob"
EVERY = 30

#: (day, tool, agent) -> calls, and of those the ones that answered an error.
_calls: Counter[tuple[date, str, str]] = Counter()
_failed: Counter[tuple[date, str, str]] = Counter()
#: Read synchronously wherever tools are listed or run. See `refresh`.
_off: frozenset[str] = frozenset()


def note(tool: str, agent: str, *, failed: bool = False, called: bool = True) -> None:
    key = (datetime.now(UTC).date(), tool, agent)
    if called:
        _calls[key] += 1
    if failed:
        _failed[key] += 1


def is_off(tool: str) -> bool:
    return tool in _off


async def refresh(session: AsyncSession) -> None:
    global _off
    from .models import ToolPolicy
    _off = frozenset((await session.execute(
        select(ToolPolicy.name).where(ToolPolicy.enabled.is_(False)))).scalars())


async def flush(session: AsyncSession) -> int:
    """Add what was counted to the table. Commits. -> rows written."""
    from .models import ToolCallDay
    if not _calls and not _failed:
        return 0
    calls, failed = dict(_calls), dict(_failed)
    _calls.clear()
    _failed.clear()
    keys = sorted(calls.keys() | failed.keys())
    stmt = insert(ToolCallDay).values([
        {"day": k[0], "tool": k[1], "agent": k[2], "calls": calls.get(k, 0),
         "failed": failed.get(k, 0)} for k in keys])
    try:
        await session.execute(stmt.on_conflict_do_update(
            index_elements=["day", "tool", "agent"],
            set_={"calls": ToolCallDay.calls + stmt.excluded.calls,
                  "failed": ToolCallDay.failed + stmt.excluded.failed}))
        await session.commit()
    except BaseException:
        _calls.update(calls)
        _failed.update(failed)
        raise
    return len(keys)


@functools.cache
def mcp_tools() -> dict[str, str]:
    """MCP tool name -> its name in the catalog."""
    import oddjob_mcp
    return {m.name: m.agent_equivalent or m.name for m in oddjob_mcp.MANIFEST.values()}


def from_mcp(headers) -> str | None:
    """Count the MCP tool a request came from. -> why it may not run, if so.

    The header is the MCP server's word for which tool is running. It grants
    nothing: a request without it is what the same key could always send.
    """
    name = mcp_tools().get(headers.get(HEADER) or "")
    if name is None:
        return None
    if headers.get(FIRST) == "1":
        note(name, MCP)
    return OFF.format(name=name) if is_off(name) else None


async def loop() -> None:
    from . import workers
    from .db import SessionLocal
    while True:
        await asyncio.sleep(EVERY)
        try:
            async with SessionLocal() as s:
                n = await flush(s)
                await refresh(s)
            workers.report("tool_stats", f"{n} count(s) written" if n else "nothing new")
        except Exception as e:                               # noqa: BLE001
            log.warning("tool call counts not written: %s", type(e).__name__)
            workers.report("tool_stats", error=type(e).__name__)


async def stop(task: asyncio.Task) -> None:
    from .db import SessionLocal
    task.cancel()
    with contextlib.suppress(Exception):
        async with SessionLocal() as s:
            await flush(s)
