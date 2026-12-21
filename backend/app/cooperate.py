"""Give the event loop back during a long pass over plain data.

Oddjob is one uvicorn worker on one event loop, so a loop over a few
hundred thousand rows that never awaits holds every request, Ghost
heartbeat and MCP call for as long as it runs (issue #511: ~5-28 s at a
time, once a minute). An async generator yielding to its consumer does
NOT give the loop back -- only an await on something that suspends does.

`Slicer` is the cheapest correct fix for such a loop: call
`await slicer.tick()` once per item, and it suspends (`asyncio.sleep(0)`)
only when the current slice has run for `slice_s`. The check is one
`perf_counter()` call, so it is cheap enough per row, and the loop
holds the event loop for at most about one slice plus one item.

It does not make the work faster, and it is not a lock: anything the
loop reads must stay valid across the yield. Data already fetched into
Python (rows, dicts) does; an ORM object another coroutine may expire,
or a cursor another coroutine may use, would not -- which is why the
loops this is used in iterate fetched rows only.
"""
from __future__ import annotations

import asyncio
import time

#: How long one slice may hold the loop. 50 ms is below what a person
#: notices in the UI and far below anything a Ghost's timeouts care about.
SLICE_S = 0.05


class Slicer:
    __slots__ = ("slice_s", "_since", "yields")

    def __init__(self, slice_s: float = SLICE_S) -> None:
        self.slice_s = slice_s
        self._since = time.perf_counter()
        #: How many times this pass gave the loop back, for tests.
        self.yields = 0

    async def tick(self) -> None:
        now = time.perf_counter()
        if now - self._since >= self.slice_s:
            # THREE trips round the loop, deliberately (#545). One
            # `sleep(0)` puts this task at the END of the current
            # iteration's ready queue, but whatever came due during the
            # slice is still two hops away from running: a due timer (or a
            # readable socket) is moved into the ready queue at the START of
            # the next iteration, BEHIND this task, and its callback only
            # resolves a future -- the task waiting on that future is woken
            # with call_soon, one iteration later again. With a single yield
            # the next slice started before any of it, and a waiting task
            # sat through two or three slices: measured, a 10 ms timer held
            # 160 ms by a 50 ms slicer; 110 ms with two yields; 60 ms with
            # three, i.e. one slice plus its own period. Each extra yield
            # is one pass of an otherwise idle loop, microseconds.
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            self.yields += 1
            self._since = time.perf_counter()
