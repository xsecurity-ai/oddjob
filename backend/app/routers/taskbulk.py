"""Many Ghost tasks in one request, and what the failed ones have in common.

`POST /api/ghosts/tasks/detail` is everything `ghost_task_status` says about a
task, for up to 1,000 of them a page. `GET /api/ghosts/tasks/failures` counts
failures by reason, which is usually the question a loop over them was asking.

A page is read in two steps. The first reads sizes only and decides how many
rows fit in the byte limit, so the second never fetches a body it will not
send. The rows are then built in a thread: parsing and writing megabytes of
JSON on the event loop would stop every other request and Ghost.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import case, func, literal, null, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import browserkinds, bulkops, redact, taskfailures
from ..cooperate import Slicer
from ..db import get_session, release
from ..models import Agent, AgentTask, Project, User
from ..security import get_current_user, require_project
from ..tasking import NOT_TESTED
from ..taskqueue import level_name
from .agents import (
    TaskOrder,
    TaskTimeField,
    _cursor,
    _operator,
    _read_cursor,
    _served,
    _settle_cancels,
    _state,
    _subject,
    _task_filters,
)

router = APIRouter(prefix="/api/ghosts", tags=["ghosts"])
log = logging.getLogger("oddjob.taskbulk")

IN_POOL = ("still in the project pool, so there is no per-ghost record and no "
           "import result yet")
#: A requeued task keeps what its last run left behind. Reported as it stands,
#: that would read as the result of a run that has not happened.
WENT_BACK = ("back in the project pool after an earlier run; `notes` says why. "
             "That run's results are left out, since they are not this one's")
GHOST_GONE = "the ghost that ran it has been deleted; its results are kept"

#: More of a sign-in check's receipt than one ever holds.
_RECEIPT = 64 * 1024


class TaskFull(BaseModel):
    """One task: the row, what it was asked, and what came of it."""
    id: int
    kind: str
    subject: str = ""
    #: awaiting | in progress | cancelling | complete | not tested | failed |
    #: cancelled.
    state: str
    raw_status: str = ""
    agent_id: int | None = None
    agent_name: str | None = None
    #: Failed runs so far. Restarting a task by hand sets it back to 0, so
    #: compare `updated_at` as well to see that a task moved on.
    attempts: int = 0
    interruptions: int = 0
    oom_kills: int = 0
    priority: str = "normal"
    region: str | None = None
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    #: When anything about the task last changed.
    updated_at: datetime | None = None
    cancel_requested_at: datetime | None = None
    cancel_acked_at: datetime | None = None
    #: Why it failed, or why it went back in the queue.
    notes: str | None = None
    requested_by: str | None = None
    #: Whether a run's results are reported here. `note` says why not.
    detail_available: bool = True
    note: str | None = None
    #: As shown everywhere else: from an allowlist, credentials withheld.
    args: dict = {}
    summary: str | None = None
    exit_code: int | None = None
    error: str | None = None
    import_as: str | None = None
    needs_decision: bool = False
    unknown_hosts: list[str] = []
    import_result: dict | None = None
    #: A browser task's bounded result.
    browser_result: dict | None = None
    #: What the caller may not read is withheld. See app/redact.py.
    sensitive: bool = False
    #: Bytes of raw output. The output itself only when asked for.
    output_size: int = 0
    output: str | None = None
    #: `output` was cut at `output_bytes`.
    output_truncated: bool = False


FIELDS = tuple(TaskFull.model_fields)
#: On every row: what identifies a task and shows that it moved on.
ALWAYS = frozenset({"id", "kind", "state", "attempts", "finished_at", "updated_at",
                    "sensitive"})
DEFAULT = frozenset(FIELDS) - {"output", "output_truncated"}


class TaskBulkIn(BaseModel):
    """Which tasks, and how much of each. Name them in `ids`, or filter."""
    model_config = {"extra": "forbid"}

    ids: list[int] | None = Field(None, max_length=bulkops.MAX_IDS)
    state: str | None = None
    status: str | None = None
    kind: str | None = None
    agent_id: int | None = None
    since: str | None = None
    until: str | None = None
    time_field: TaskTimeField = "created"
    order: TaskOrder | None = None
    cursor: str | None = None
    limit: int = Field(500, ge=1, le=bulkops.MAX_PAGE)
    #: Leave out for everything but `output`.
    fields: list[str] | None = None
    include_output: bool = False
    #: The most of one task's output to return.
    output_bytes: int = Field(bulkops.ROW_BYTES, ge=1, le=bulkops.MAX_ROW_BYTES)
    #: The page ends early rather than pass this.
    max_bytes: int = Field(bulkops.PAGE_BYTES, ge=1024, le=bulkops.MAX_PAGE_BYTES)

    @model_validator(mode="after")
    def _one_way_to_choose(self):
        if self.ids is not None and any(
                v is not None for v in (self.state, self.status, self.kind, self.agent_id,
                                        self.since, self.until)):
            raise ValueError("send `ids` or filters, not both; each row says its state")
        if unknown := sorted(set(self.fields or ()) - set(FIELDS)):
            raise ValueError(f"no such field: {', '.join(unknown)}. "
                             f"The fields are {', '.join(FIELDS)}")
        return self

    def wanted(self) -> frozenset[str]:
        want = DEFAULT if self.fields is None else frozenset(self.fields) | ALWAYS
        if self.include_output or "output" in want:
            want |= {"output", "output_truncated"}
        return want


class BulkError(BaseModel):
    id: int
    error: str


class TaskBulkOut(BaseModel):
    items: list[TaskFull]
    #: Ids that name no task on this project. A task on another project is
    #: here too, without a sign that it exists.
    missing: list[int] = []
    errors: list[BulkError] = []
    #: Pass `next_cursor` back as `cursor`, with the same body, while true.
    has_more: bool
    next_cursor: str | None = None
    #: The page ended at `max_bytes`, before `limit`. Nothing was dropped.
    truncated: bool = False


def _parsed(raw: str | None) -> Any:
    try:
        return json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return None


def _build(r: Any, operator: bool, want: frozenset[str], output_bytes: int) -> dict:
    """One row as it is sent. The same masking as every other task route."""
    args = _parsed(r.args)
    args = args if isinstance(args, dict) else {}
    replay = r.kind == browserkinds.REPLAY
    pooled = r.agent_id is None and r.status == "queued"
    imported = None if pooled else _parsed(r.import_result)
    if r.import_result and not pooled and not isinstance(imported, dict):
        imported = {"error": "import result is not valid JSON"}
    size, output = r.output_size or 0, r.output
    if replay:
        # Only the receipt is shown, so only the receipt is measured.
        output = browserkinds.task_output(r.output, args)
        size = len(output.encode())
    if pooled:
        size, output = 0, None
    cut = (output or "").encode()[:output_bytes].decode("utf-8", "ignore")
    note = browserkinds.task_note(r.status, r.error) if replay else r.error
    row = _served(TaskFull(
        id=r.id, kind=r.kind, subject=_subject(r.kind, args), state=_state(r),
        raw_status=r.status, agent_id=r.agent_id, agent_name=r.agent_name,
        attempts=r.attempts or 0, interruptions=r.interruptions or 0,
        oom_kills=r.oom_kills or 0, priority=level_name(r.priority), region=r.region,
        created_at=r.created_at, started_at=r.started_at, finished_at=r.finished_at,
        updated_at=r.updated_at, cancel_requested_at=r.cancel_requested_at,
        cancel_acked_at=r.cancel_acked_at, notes=note, error=note,
        requested_by=r.requested_by, detail_available=not pooled,
        note=((WENT_BACK if r.error else IN_POOL) if pooled else
              GHOST_GONE if r.agent_id is None and r.status in (
                  "done", "failed", NOT_TESTED) else None),
        args=redact.args(browserkinds.task_args(r.kind, args)),
        summary=(None if pooled else
                 browserkinds.task_note(r.status, r.summary) if replay else r.summary),
        exit_code=None if pooled else r.exit_code, import_as=r.import_as,
        needs_decision=bool((imported or {}).get("needs_decision")),
        unknown_hosts=[str(u.get("host")) for u in (imported or {}).get("unknown_hosts") or []
                       if isinstance(u, dict)],
        import_result=imported,
        browser_result=browserkinds.agent_result(r.output) if replay and not pooled else None,
        sensitive=redact.sensitive(r.kind, r.args), output_size=size,
        output=cut if "output" in want else None,
        output_truncated="output" in want and size > len(cut.encode()),
    ), operator)
    return row.model_dump(mode="json", include=set(want))


def _render(rows: list, operator: bool, want: frozenset[str], output_bytes: int,
            max_bytes: int) -> tuple[list[bytes], list[dict], int | None]:
    """-> (rows as JSON, rows that could not be read, the last id used when the
    byte limit ended the page). Always at least one row, so a walk moves on."""
    out: list[bytes] = []
    errors: list[dict] = []
    used = 0
    last = None
    for r in rows:
        try:
            blob = json.dumps(_build(r, operator, want, output_bytes),
                              separators=(",", ":")).encode()
        except Exception:                                            # noqa: BLE001
            # One bad row must not cost the caller the other 999.
            log.exception("bulk: task %s could not be read", r.id)
            errors.append({"id": r.id, "error": "this task could not be read"})
        else:
            if out and used + len(blob) > max_bytes:
                return out, errors, last
            used += len(blob)
            out.append(blob)
        last = r.id
    return out, errors, None


def _size(column: Any) -> Any:
    # Reads the stored length, so the text does not leave the database.
    return func.coalesce(func.octet_length(column), 0)


async def _bodies(session: AsyncSession, pr: Project, ids: list[int],
                  want: frozenset[str], output_bytes: int) -> dict[int, Any]:
    imports = bool(want & {"import_result", "needs_decision", "unknown_hosts"})
    receipt = func.substr(AgentTask.output, 1, _RECEIPT)
    # A character is at least a byte, so this many hold the bytes asked for.
    asked = func.substr(AgentTask.output, 1, output_bytes) if "output" in want else null()
    t = AgentTask
    rows = await session.execute(
        select(t.id, t.kind, t.args, t.status, t.agent_id, t.attempts, t.interruptions,
               t.oom_kills, t.priority, t.region, t.created_at, t.started_at, t.finished_at,
               t.updated_at, t.cancel_requested_at, t.cancel_acked_at, t.error, t.exit_code,
               t.import_as, _size(t.output).label("output_size"),
               (t.summary if "summary" in want else literal(None)).label("summary"),
               (t.import_result if imports else literal(None)).label("import_result"),
               case((t.kind == browserkinds.REPLAY, receipt), else_=asked).label("output"),
               Agent.name.label("agent_name"), User.username.label("requested_by"))
        .outerjoin(Agent, Agent.id == t.agent_id)
        .outerjoin(User, User.id == t.requested_by)
        .where(t.project_id == pr.id, t.id.in_(ids)))
    return {r.id: r for r in rows}


async def read_tasks(session: AsyncSession, user: User, pr: Project, body: TaskBulkIn,
                     *, end_transaction: bool = False) -> tuple[list[bytes], dict]:
    """One page: the rows as JSON, and everything else the answer says."""
    with bulkops.reads.hold(user.id):
        await _settle_cancels(session, pr)
        t = AgentTask
        order = body.order or "desc"
        after = None
        if body.cursor:
            was, after = _read_cursor(body.cursor)
            if body.order is not None and body.order != was:
                raise HTTPException(422, f"this cursor was issued for order={was}")
            order = was
        down = order == "desc"
        if body.ids is None:
            asked: list[int] = []
            where = _task_filters(
                pr, state=body.state, status=body.status, kind=body.kind,
                agent_id=body.agent_id, since=body.since, until=body.until,
                time_field=body.time_field)
            if after is not None:
                where.append(t.id < after if down else t.id > after)
        else:
            asked = sorted({i for i in body.ids if after is None
                            or (i < after if down else i > after)}, reverse=down)
            where = [t.project_id == pr.id,
                     t.id.in_([i for i in asked if 0 < i <= bulkops.MAX_ID])]
        want = body.wanted()

        # What each row would weigh, without reading it.
        weight = _size(t.args) + 2 * _size(t.error) + 700
        if "summary" in want:
            weight += _size(t.summary)
        if want & {"import_result", "needs_decision", "unknown_hosts"}:
            weight += _size(t.import_result)
        if "output" in want:
            weight += func.least(_size(t.output), body.output_bytes)
        found = (await session.execute(
            select(t.id, weight.label("weight")).where(*where)
            .order_by(t.id.desc() if down else t.id.asc()).limit(body.limit + 1))).all()
        more = len(found) > body.limit
        chosen: list[int] = []
        heavy = 0
        cut = False
        for task_id, w in found[:body.limit]:
            if chosen and heavy + w > body.max_bytes:
                more = cut = True
                break
            chosen.append(task_id)
            heavy += w

        got = await _bodies(session, pr, chosen, want, body.output_bytes) if chosen else {}
        operator = await _operator(session, user, pr)
        if end_transaction:
            await release(session)
        blobs, errors, stopped = await asyncio.to_thread(
            _render, [got[i] for i in chosen if i in got], operator, want,
            body.output_bytes, body.max_bytes)
        if stopped is not None:
            more = cut = True
        last = stopped if stopped is not None else chosen[-1] if chosen else None

        # Every id is answered for once: on the page whose range it falls in.
        # A task deleted between the two reads is missing as well.
        passed = asked if not more or last is None else [
            i for i in asked if (i >= last if down else i <= last)]
        gone = {i for i in chosen if i not in got and
                (last is None or (i >= last if down else i <= last))}
        seen = set(chosen) - gone
        missing = sorted({i for i in passed if i not in seen} | gone, reverse=down)
        return blobs, {"missing": missing, "errors": errors, "has_more": more,
                       "next_cursor": _cursor(order, last) if more and last is not None
                       else None, "truncated": cut}


@router.post("/tasks/detail", response_model=TaskBulkOut)
async def bulk_tasks(body: TaskBulkIn,
                     pr: Project = Depends(require_project("readonly")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Many tasks with their detail, by `ids` or by the task list's filters.

    Use this instead of reading tasks one at a time. Each row is what one
    task's detail says. Output is left out and its size given; ask with
    `include_output`, cut at `output_bytes` a row. A page ends at `limit` rows
    or `max_bytes`, whichever is first; `next_cursor` continues it.

    A POST because a list of ids does not fit in a URL. It changes nothing.
    Answers 429 with Retry-After when too many bulk reads run at once.
    """
    blobs, rest = await read_tasks(session, user, pr, body, end_transaction=True)
    # Joined, not parsed and written again: the rows are already JSON.
    return Response(b'{"items":[' + b",".join(blobs) + b"]," + json.dumps(rest).encode()[1:],
                    media_type="application/json")


class FailureGroup(BaseModel):
    kind: str
    #: One of a few fixed words, such as "timed out". See app/taskfailures.py.
    category: str
    #: The failure with hosts, addresses, numbers and Ghost names taken out.
    reason: str
    count: int
    #: Withheld from this caller, so tasks that failed differently share a row.
    sensitive: bool = False
    first_at: datetime | None = None
    last_at: datetime | None = None
    #: The newest few. Read them with /tasks/detail.
    example_ids: list[int] = []


class FailureSummary(BaseModel):
    total: int
    groups: list[FailureGroup]
    #: Groups past `limit`, and the tasks in them.
    other_groups: int = 0
    other_tasks: int = 0
    by_category: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    #: True when more tasks failed than one request reads: narrow the window.
    truncated: bool = False
    time_field: Literal["created", "started", "finished"] = "created"
    since: str | None = None
    until: str | None = None


#: Tasks read at a time, and in all.
FAILURE_BATCH = 2000
FAILURE_MAX = 200_000


async def failure_summary(session: AsyncSession, user: User, pr: Project, *,
                          limit: int = 50, examples: int = 5, withhold: bool = False,
                          **filters: Any) -> FailureSummary:
    """Failed tasks by kind and reason, read in bounded batches.

    Not one GROUP BY: whether a failure may be shown depends on the task's
    arguments, and that rule exists once, in `redact.sensitive`."""
    with bulkops.reads.hold(user.id):
        await _settle_cancels(session, pr)
        operator = not withhold and await _operator(session, user, pr)
        ghosts = taskfailures.ghost_names(list((await session.execute(
            select(Agent.name).where(Agent.project_id == pr.id))).scalars()))
        t = AgentTask
        where = _task_filters(pr, status="failed", **filters)
        columns = [t.id, t.kind, func.substr(t.error, 1, taskfailures.READ).label("error"),
                   t.finished_at]
        if not operator:
            columns.append(t.args)
        groups: dict[tuple[str, str, str, bool], FailureGroup] = {}
        words: dict[str | None, tuple[str, str]] = {}
        slicer = Slicer()
        total = 0
        last = None
        while total < FAILURE_MAX:
            page = (await session.execute(
                select(*columns).where(*where, *([t.id < last] if last is not None else []))
                .order_by(t.id.desc()).limit(FAILURE_BATCH))).all()
            for r in page:
                await slicer.tick()
                said = r.error
                if r.kind == browserkinds.REPLAY:
                    said = browserkinds.task_note("failed", said)
                if said not in words:
                    if len(words) > 20_000:
                        words.clear()
                    words[said] = (taskfailures.category(said),
                                   taskfailures.reason(said, ghosts))
                category, reason = words[said]
                hidden = not operator and redact.sensitive(r.kind, r.args)
                if hidden:
                    reason = redact.MASK
                key = (r.kind, category, reason, hidden)
                g = groups.get(key)
                if g is None:
                    g = groups[key] = FailureGroup(
                        kind=r.kind, category=category, reason=reason, count=0,
                        sensitive=hidden)
                g.count += 1
                if len(g.example_ids) < examples:
                    g.example_ids.append(r.id)
                if r.finished_at:
                    g.first_at = min(g.first_at or r.finished_at, r.finished_at)
                    g.last_at = max(g.last_at or r.finished_at, r.finished_at)
            total += len(page)
            if len(page) < FAILURE_BATCH:
                break
            last = page[-1].id
        by_category: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        for g in groups.values():
            by_category[g.category] = by_category.get(g.category, 0) + g.count
            by_kind[g.kind] = by_kind.get(g.kind, 0) + g.count
        ranked = sorted(groups.values(), key=lambda g: (-g.count, g.kind, g.reason))
        rest = ranked[limit:]

        def most_first(counts: dict[str, int]) -> dict[str, int]:
            return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

        return FailureSummary(
            total=total, groups=ranked[:limit], other_groups=len(rest),
            other_tasks=sum(g.count for g in rest), by_category=most_first(by_category),
            by_kind=most_first(by_kind), truncated=total >= FAILURE_MAX,
            time_field=filters.get("time_field", "created"),
            since=filters.get("since"), until=filters.get("until"))


@router.get("/tasks/failures", response_model=FailureSummary)
async def summarise_failures(
        kind: str | None = None,
        agent_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        time_field: TaskTimeField = "created",
        limit: int = Query(50, ge=1, le=500),
        examples: int = Query(5, ge=0, le=50),
        withhold: bool = Query(False, description="group as a model may see it: a "
                               "sensitive task's reason is withheld"),
        pr: Project = Depends(require_project("readonly")),
        user: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """Why tasks failed, counted by kind and reason, with a few example ids.

    Read this before any task's detail. Hosts, addresses, numbers and Ghost
    names are taken out of a failure first, so the same fault on a thousand
    hosts is one row. The filters are the task list's.
    """
    return await failure_summary(
        session, user, pr, limit=limit, examples=examples, withhold=withhold,
        kind=kind, agent_id=agent_id, since=since, until=until, time_field=time_field)
