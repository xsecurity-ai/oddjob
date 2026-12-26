"""What every bulk route shares: the limits, and the turn-taking.

A bulk read answers in one request what a caller would otherwise loop for. It
is cheaper for the server than the loop, and it is also the one request that
can hold megabytes, so how many run at once is bounded here. Nothing else is
limited: a Ghost's heartbeat or a page load never waits for a slot.
"""
from __future__ import annotations

import contextlib
from collections import Counter
from collections.abc import Iterator

from fastapi import HTTPException

#: Names one request may carry.
MAX_IDS = 5000
#: Rows on one page.
MAX_PAGE = 1000
#: How much of one page may be bytes: the default, and the most a caller gets.
PAGE_BYTES = 4 * 1024 * 1024
MAX_PAGE_BYTES = 8 * 1024 * 1024
#: A long text (a task's output) on one row, when it is asked for.
ROW_BYTES = 16 * 1024
MAX_ROW_BYTES = 1024 * 1024

#: The largest id PostgreSQL's integer holds. A larger one names nothing.
MAX_ID = 2**31 - 1


class Slots:
    """How many bulk reads may run at once, in all and for one user.

    Refuses rather than queues: a queued request holds a connection, and a
    caller told to come back in a second can say so."""

    def __init__(self, total: int = 4, each: int = 2) -> None:
        self.total, self.each = total, each
        self._held: Counter[int] = Counter()

    @contextlib.contextmanager
    def hold(self, user_id: int) -> Iterator[None]:
        if self._held[user_id] >= self.each or self._held.total() >= self.total:
            raise HTTPException(
                429, f"too many bulk reads at once: {self.each} for one user, "
                     f"{self.total} for everyone. Try again in a second",
                headers={"Retry-After": "1"})
        self._held[user_id] += 1
        try:
            yield
        finally:
            self._held[user_id] -= 1
            if not self._held[user_id]:
                del self._held[user_id]


reads = Slots()
