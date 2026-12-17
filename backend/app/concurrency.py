"""Concurrency budget for a fanned-out campaign (Phase 3.3).

The human operator's rule, written down: a *few* agents, sharing one connection
budget divided among them, so parallel work never turns a pentest into a DoS.
The oddjob-targeting workflow states it as "max 5 subagents, max 64 concurrent
connections across all of them"; this is that, in two numbers and two
functions, so the orchestrator's fan-out and anyone reading it agree on the
ceiling.

(Named `concurrency`, not `budget`: `app/agent/budget.py` already means
something else — fitting a conversation to the model's context window.)
"""
from __future__ import annotations

#: Few agents. One campaign fans out to at most this many sub-agents, however
#: many hosts there are — the point of a cap is that it does not grow with the
#: target list.
MAX_WORKERS = 5

#: The shared ceiling: total concurrent connections across ALL workers at once,
#: not per worker. Divided by `connections_per_worker`, never multiplied.
CONNECTION_BUDGET = 64


def workers_for(n_targets: int, requested: int | None = None) -> int:
    """How many workers to actually use.

    At most one worker per target (two agents on one host is double-work), at
    most `MAX_WORKERS`, at least one when there is anything to do. `requested`
    lets a caller ask for fewer, never more than the cap.
    """
    if n_targets <= 0:
        return 0
    cap = MAX_WORKERS if requested is None else max(1, min(requested, MAX_WORKERS))
    return max(1, min(cap, n_targets))


def connections_per_worker(n_workers: int) -> int:
    """The shared `CONNECTION_BUDGET`, divided among the workers and floored at
    one. The division is the safeguard: more workers means a smaller slice
    each, so the total in flight stays under the ceiling."""
    if n_workers <= 0:
        return 0
    return max(1, CONNECTION_BUDGET // n_workers)
