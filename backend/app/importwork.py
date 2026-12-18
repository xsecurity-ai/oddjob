"""Deferred scan-import worker — bound the memory a reporting fleet costs.

Importing a ghost's scan output is the memory-heavy half of
`routers/agents.submit_result`: the body arrives as one string and the
importer expands it into a document several times its size, parsed again
to scope it. One import at a time is cheap. But a fleet of ghosts
reporting large crawls at the same moment put one such document per
in-flight request into resident memory together, and the single-worker
uvicorn process climbed from ~100 MB to the OOM killer in minutes — then
`restart: unless-stopped` brought it back to do it again. A server meant
to take 100+ ghosts reporting at once cannot parse 100 crawls in 100
concurrent request handlers.

So import is decoupled from ingestion. The result handler still imports
inline when nothing else is importing — `begin_if_free()` takes the one
global lock without waiting on it, so the ordinary low-load path (and
every test, which posts a result then reads it straight back) is
unchanged and synchronous. When an import is already running, the
handler marks the task `import_state = "pending"` and returns fast; this
worker drains the pending tasks ONE AT A TIME, holding the same lock, so
however many ghosts report at once only a single crawl is ever being
parsed. Memory is bounded by the largest single result, not by the
fleet size.

This is the fourth of the worker shapes `CLAUDE.md` describes: one
subject at a time, a bounded failure per subject, and a loop that
outlives any single error because a crashed background task fails
silently and for ever.
"""

from __future__ import annotations

import asyncio
import json
import logging

from sqlalchemy import select

from . import heap
from .events import broker

log = logging.getLogger("oddjob.importwork")

#: Idle re-poll. The worker is normally woken the instant a task is
#: deferred (`worker.wake()` from the handler), so this timer only
#: catches a task left `pending` by a process that died mid-handoff.
CYCLE_SECS = 60
#: After an unexpected failure, before looping again — long enough not to
#: spin on a persistent fault, short enough to recover on its own.
ERROR_SLEEP = 30

#: The one lock that serialises every scan import, inline or deferred.
#: Held by `submit_result` for an inline import and by this worker for a
#: deferred one, so the two can never parse two documents at once.
_import_lock = asyncio.Lock()


async def begin_if_free() -> bool:
    """Take the import lock iff no import is running, without waiting.

    Returns True and holds the lock (the caller must `end()`), or returns
    False at once if an import is already in flight. Race-free in
    single-threaded asyncio: `locked()` is checked and the free lock is
    acquired with no `await` suspension between them (an uncontended
    `Lock.acquire()` returns without yielding to the event loop), so no
    other coroutine can slip in and take it first.
    """
    if _import_lock.locked():
        return False
    await _import_lock.acquire()
    return True


def end() -> None:
    """Release the lock taken by `begin_if_free()`."""
    _import_lock.release()


class ImportWorker:
    """Drains deferred scan imports, one document at a time, for ever."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.running = False
        self.last = "not started"
        self._wake = asyncio.Event()

    async def _cycle(self) -> bool:
        """Import the oldest pending task, if any. Returns whether it did
        work, so the loop can drain a backlog promptly rather than wait
        out the timer between each one."""
        from .db import SessionLocal
        from .models import Agent, AgentTask, Project
        from .routers.agents import import_scan_result

        async with SessionLocal() as s:
            t = (await s.execute(
                select(AgentTask)
                .where(AgentTask.import_state == "pending")
                .order_by(AgentTask.id).limit(1))).scalar_one_or_none()
            if t is None:
                self.last = "idle"
                return False

            pr = await s.get(Project, t.project_id)
            if pr is None:
                # The project was deleted out from under the task. Nothing
                # to import into; clear the flag so it is not re-selected.
                t.import_state = None
                await s.commit()
                return True
            a = await s.get(Agent, t.agent_id) if t.agent_id else None
            actor = f"ghost:{a.name}" if a is not None else "ghost:deferred"

            # The same lock the inline path takes, so a deferred import and
            # an inline one never run together. Normally free by the time
            # the worker is woken (the inline holder that caused the defer
            # has returned), but held if a fresh result is importing inline
            # right now — then this simply waits its turn.
            async with _import_lock:
                try:
                    await import_scan_result(s, pr, t, actor=actor)
                    t.import_state = None
                except Exception as e:                   # noqa: BLE001
                    # `import_scan_result` already swallows a rejected
                    # import (HTTPException) and keeps the result. This
                    # is the bound for anything else: record it and clear
                    # `pending` to "error" so one poison result cannot
                    # wedge the whole queue behind it for ever.
                    log.exception("deferred import of task %s failed", t.id)
                    t.import_state = "error"
                    t.import_result = json.dumps(
                        {"error": f"{type(e).__name__}: {e}"[:500]})
                await s.commit()

            # The same notifications the inline path publishes, so a UI
            # watching the project sees the deferred import land too.
            code = pr.code
            await broker.publish("agents", action="result", project=code)
            for ch in ("targets", "services", "vulns", "web"):
                await broker.publish(ch, action="agent", project=code)
            self.last = f"imported task {t.id}"
            return True

    async def _loop(self) -> None:
        log.info("deferred-import worker started")
        while True:
            try:
                did = await self._cycle()
                # Hand the parsed document's memory back to the OS before
                # the next one, for the same reason the asset worker does:
                # glibc keeps freed arenas, and the next import otherwise
                # meets a ceiling made of memory nobody is using.
                heap.trim()
                if did:
                    # More may be queued behind it. Drain promptly, still
                    # one at a time, rather than sleep between each.
                    continue
                # Nothing pending. Wait to be poked by a fresh defer, or
                # re-poll on the timer in case one was orphaned.
                try:
                    await asyncio.wait_for(self._wake.wait(), timeout=CYCLE_SECS)
                except TimeoutError:
                    pass
                finally:
                    self._wake.clear()
            except asyncio.CancelledError:
                log.info("deferred-import worker stopped")
                raise
            except Exception:
                # Must outlive any single failure. A crashed background
                # task fails silently and for ever, and this one dying
                # means deferred imports pile up as `pending` and a
                # client's scan results never land.
                log.exception("deferred-import worker iteration failed")
                await asyncio.sleep(ERROR_SLEEP)

    def start(self) -> None:
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())
            self.running = True

    def wake(self) -> None:
        """Run a cycle as soon as possible instead of waiting out the
        timer. Safe before the loop has started (the flag is simply
        already set when it first waits) and safe to call many times.
        Called from the request handler the moment it defers an import."""
        self._wake.set()


worker = ImportWorker()
