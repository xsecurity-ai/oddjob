"""The order Ghost work goes out in, in one place.

Three things decide it, outermost first:

1. **Priority band** -- critical, high, normal, low. Stored as a number
   on `AgentTask.priority` (200, 100, 0, -100) so the ORDER BY is one
   comparison. The "somebody is sitting and waiting" jump a replay, a
   PoC and the assistant use is the HIGH band; that was the number 100
   before the bands had names, so those rows did not move.
2. **Manual position** within the band -- `AgentTask.queue_pos`. NULL
   is "wherever fairness puts it"; negative pins a task ahead of the
   fair middle, positive behind it.
3. **Fairness** -- round-robin across kinds, oldest first within a kind.
   See `routers.agents._next_up` for why that is not optional.

A "queue" is one agent's addressed work, or a project's pool
(`agent_id IS NULL`). The two are drained separately -- an agent takes
its own work first, then the pool -- so a task only ever moves among
the tasks in its own queue and band.

The dispatcher and every listing build their ORDER BY from `ranked()`
and `order_of()` below. Two copies of that ordering is how the listing
and the dispatcher would come to disagree, and the listing is the only
way an operator can see the order at all.
"""
from __future__ import annotations

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AgentTask

PRIORITY_CRITICAL = 200
PRIORITY_HIGH = 100
#: The ordinary band. Everything a scan, a standing order or the bulk
#: dialog queues sits here.
PRIORITY_NORMAL = 0
PRIORITY_LOW = -100

#: "Launch now" (`POST /tasks/{id}/launch`): above every band, so the
#: ranking below -- band first -- puts a launched task ahead of even a
#: critical one, and `routers.agents._express` hands it over past a
#: full set of slots. Not one of the LEVELS an operator picks from:
#: it means "this ghost, next beat", which only the launch endpoint
#: can promise (it also addresses the task to a live ghost). A caller
#: that sends a number this high through the task API asks for the
#: same thing, and `parse_priority` keeps it. 1000 rather than the
#: next step up so rows launched before the bands had names still
#: read as launched.
PRIORITY_LAUNCH = 1000

#: Name -> stored number, highest first. The order is the dispatch order.
LEVELS: dict[str, int] = {
    "critical": PRIORITY_CRITICAL,
    "high": PRIORITY_HIGH,
    "normal": PRIORITY_NORMAL,
    "low": PRIORITY_LOW,
}

DIRECTIONS = ("top", "up", "down", "bottom")


def level_name(p: int | None) -> str:
    """The band a stored number falls in.

    Thresholds rather than an exact lookup, so a number written before
    the bands existed -- the first reorder wrote 101, 1, -1 -- still
    reads as the band it behaves like.
    """
    p = p or 0
    if p >= PRIORITY_LAUNCH:
        return "launch"
    if p >= PRIORITY_CRITICAL:
        return "critical"
    if p >= PRIORITY_HIGH:
        return "high"
    if p > PRIORITY_LOW:
        return "normal"
    return "low"


def _snap(p: int) -> int:
    """A raw number -> the band it falls in, launch kept as launch."""
    return PRIORITY_LAUNCH if p >= PRIORITY_LAUNCH else LEVELS[level_name(p)]


def parse_priority(v: str | int | None) -> int | None:
    """An API caller's priority -> the stored band number, or None.

    A level name is the interface. An integer is still accepted because
    the MCP server, the assistant and older scripts sent `priority: 100`
    for "interactive"; it is snapped to the band it falls in so the
    column only ever holds the four values -- or PRIORITY_LAUNCH, which
    a number at or above it has meant since "launch now" existed and
    still means. Anything else is a ValueError, which pydantic turns
    into a 422 naming the choices.
    """
    if v is None:
        return None
    if isinstance(v, bool):
        raise ValueError("priority is one of critical, high, normal, low")
    if isinstance(v, int):
        return _snap(v)
    s = str(v).strip().lower()
    if not s:
        return None
    if s in LEVELS:
        return LEVELS[s]
    try:
        return _snap(int(s))
    except ValueError:
        raise ValueError(
            f"priority {v!r} is not one of critical, high, normal, low"
        ) from None


def ranked(*where):
    """The queued rows matching `where`, with their fairness rank.

    `rn` is the row's place among tasks of its own kind, in its own
    queue and band, oldest first. Partitioned by band as well as kind
    so a critical nmap does not push the normal band's nmap lane one
    step behind every other kind's.

    Computed over every row, pinned or not, so pinning one task does
    not reshuffle the fair order of the rest: the unpinned tail of a
    band reads the same before and after a move.
    """
    rn = func.row_number().over(
        partition_by=[AgentTask.agent_id, AgentTask.priority, AgentTask.kind],
        order_by=AgentTask.id).label("rn")
    return select(AgentTask.id.label("id"),
                  AgentTask.agent_id.label("agent_id"),
                  AgentTask.priority.label("prio"),
                  AgentTask.queue_pos.label("pos"),
                  rn).where(*where).subquery()


def order_of(r) -> list:
    """The dispatch ORDER BY over a `ranked()` subquery.

    Band, then the three regions of a band -- pinned ahead (negative
    pos), the fair middle (NULL), pinned behind (positive) -- then the
    position within a pinned region, then round-robin, then age. A
    bucket rather than `pos NULLS ...`, because NULL has to sort
    BETWEEN the negatives and the positives, which neither NULLS FIRST
    nor NULLS LAST says.
    """
    bucket = case((r.c.pos < 0, 0), (r.c.pos.is_(None), 1), else_=2)
    return [r.c.prio.desc(), bucket, r.c.pos, r.c.rn, r.c.id]


async def queue_order(session: AsyncSession, project_id: int) -> list[tuple]:
    """Every queued task on a project, in the order it will go out.

    -> `[(id, queue_rank, band_rank, band_size)]`. Band first across
    the whole project -- every critical task, then every high one --
    and within a band the pool before each agent's addressed work, each
    in its own dispatch order. There is no single order across queues
    (agents drain them concurrently), so that is a reading order; within
    any one queue it is exactly the dispatch order. `queue_rank` is
    1-based within the queue, `band_rank` within its band of that queue;
    `band_size` is what "already at the bottom" is measured against.

    Postgres groups NULL agent_ids into one partition, which is exactly
    "the pool".
    """
    r = ranked(AgentTask.project_id == project_id,
               AgentTask.status == "queued")
    key = order_of(r)
    q = select(
        r.c.id,
        func.row_number().over(partition_by=r.c.agent_id, order_by=key),
        func.row_number().over(partition_by=[r.c.agent_id, r.c.prio],
                               order_by=key),
        func.count().over(partition_by=[r.c.agent_id, r.c.prio]),
    ).order_by(key[0], r.c.agent_id.nulls_first(), *key[1:])
    return [tuple(row) for row in (await session.execute(q)).all()]


async def band_of(session: AsyncSession, t: AgentTask) -> list[AgentTask]:
    """The queued tasks sharing `t`'s queue and band, in dispatch order."""
    where = [AgentTask.project_id == t.project_id,
             AgentTask.status == "queued",
             AgentTask.priority == t.priority,
             (AgentTask.agent_id.is_(None) if t.agent_id is None
              else AgentTask.agent_id == t.agent_id)]
    r = ranked(*where)
    return list((await session.execute(
        select(AgentTask).join(r, AgentTask.id == r.c.id)
        .order_by(*order_of(r)))).scalars())


def plan_move(order: list[tuple[int, int | None]], task_id: int,
              direction: str) -> dict[int, int | None]:
    """The `queue_pos` writes that move one task, or `{}` for none.

    `order` is the band in dispatch order as `(id, queue_pos)`. Pure, so
    the awkward cases can be reasoned about without a database.

    Top and bottom write one row: one less than the frontmost pin, one
    more than the hindmost. Up and down are a swap with the neighbor,
    and the neighbor may be in the fair middle, whose order is not
    stored anywhere -- so the run from the front of the band to the
    swapped pair (or from the pair to the back) is pinned in its new
    order. That is as many rows as the task is deep, which is the price
    of "one step" meaning one row on the screen; the common case, a
    task near the top, is a handful.
    """
    ids = [i for i, _ in order]
    pos = dict(order)
    if task_id not in pos or direction not in DIRECTIONS:
        return {}
    i, n = ids.index(task_id), len(ids)
    if direction in ("top", "up") and i == 0:
        return {}
    if direction in ("bottom", "down") and i == n - 1:
        return {}
    if direction == "top":
        lo = min((p for p in pos.values() if p is not None and p < 0),
                 default=0)
        return {task_id: lo - 1}
    if direction == "bottom":
        hi = max((p for p in pos.values() if p is not None and p > 0),
                 default=0)
        return {task_id: hi + 1}

    j = i - 1 if direction == "up" else i + 1
    new = ids[:]
    new[i], new[j] = new[j], new[i]
    a, b = min(i, j), max(i, j)
    n_front = sum(1 for p in pos.values() if p is not None and p < 0)
    back_start = n - sum(1 for p in pos.values() if p is not None and p > 0)
    if b >= back_start and a >= n_front:
        # The pair touches the back region and does not reach into the
        # front: renumber from the pair (or the start of the back
        # region, whichever is first) to the end, 1, 2, 3 ...
        s = min(a, back_start)
        plan = {new[k]: k - s + 1 for k in range(s, n)}
    else:
        # Otherwise renumber from the front of the band through the
        # pair, and through every existing front pin, -k .. -1.
        p = max(b, n_front - 1)
        plan = {new[k]: k - (p + 1) for k in range(p + 1)}
    return {k: v for k, v in plan.items() if pos.get(k) != v}
