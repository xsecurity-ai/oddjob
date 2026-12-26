"""Has this already been asked of this project?

One implementation, because two would disagree and the disagreement
would be invisible: one half quietly re-scanning what the other
considered finished, at a client, for a question already answered.

Lives on its own rather than in `automation.py` so that the modules
deciding WHAT to queue can use it without `automation` having to
import them back. That cycle is what kept `auto_web` reading a
narrower list of URLs than the dialog did.
"""
from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, not_, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import redact
from .cooperate import Slicer
from .models import AgentTask

log = logging.getLogger("oddjob.tasking")

#: Statuses that mean no agent ever took the task, so nothing was sent.
#:
#: `cancelled` only, and only for a task no agent ever claimed: a task
#: cancelled while it was RUNNING was on a ghost sending packets until
#: it was stopped, which is why the queries below go through `was_sent`
#: rather than reading this tuple alone. Killing an agent marks its work
#: `failed`, not this.
#:
#: `failed` is deliberately NOT here. It covers a scan that ran and
#: errored as well as one refused at dispatch, and re-running the
#: first against a client because the second shares its status is the
#: worse mistake of the two.
NEVER_SENT = ("cancelled",)


def was_sent():
    """SQL: this task may have put traffic on the wire.

    `cancelled` meant "never left the queue" for as long as a task could
    only be cancelled while queued. A RUNNING task can now be cancelled
    too (see `routers/agents.py`, "cancelling running work"), and that
    one was on a ghost, sending packets, until it was stopped -- so the
    status alone no longer proves nothing was sent. `claimed_at` does:
    it is set when an agent takes the task and kept when it is cancelled
    from there, and a task deleted from the queue was never claimed.

    Counting a stopped scan as attempted is the safe side for both
    callers: a standing order must not quietly re-run what an operator
    has just pressed Cancel on.
    """
    return or_(AgentTask.status.notin_(NEVER_SENT),
               AgentTask.claimed_at.is_not(None))


#: The status of a sweep that ran and could tell nothing: the site gives a
#: name that does not exist the same answer as one that does. Neither
#: `failed` (nothing went wrong, and a retry gets the same) nor `done`
#: (which reads as "looked, and found nothing").
NOT_TESTED = "not_tested"

#: How such a result opens its error (ghost/internal/tasks/notfound.go). The
#: Ghost sends it as `done`, so a server that predates this files it as a
#: finished task with the reason beside it. The second kind stopped partway
#: and carries what it found before that.
NOT_TESTED_MARK = "not tested: "
PARTLY_TESTED_MARK = "not fully tested: "
NOT_TESTED_KINDS = ("gobuster", "vhost")

#: When a standing order may try such a site again. The interval
#: `versionmatch.RECHECK_AFTER` uses, for the same reason: sites change, and
#: nothing announces it. A person can rerun one at any time.
RETEST_AFTER = timedelta(days=7)


def finished_as(kind: str, error: str | None) -> str:
    """The status to store for a result a Ghost reported as done."""
    if kind in NOT_TESTED_KINDS and (error or "").startswith(
            (NOT_TESTED_MARK, PARTLY_TESTED_MARK)):
        return NOT_TESTED
    return "done"


def has_findings(t: AgentTask) -> bool:
    """Whether a finished task's output is worth importing. An empty import
    would record that the host was looked at, which is what did not happen."""
    return t.status == "done" or (
        t.status == NOT_TESTED and (t.error or "").startswith(PARTLY_TESTED_MARK))


def _spent():
    """SQL: could not be tested, long enough ago to ask again."""
    return and_(AgentTask.status == NOT_TESTED,
                func.coalesce(AgentTask.finished_at, AgentTask.created_at)
                < datetime.now(UTC) - RETEST_AFTER)


async def not_tested(session: AsyncSession, project_id: int,
                     kinds: tuple[str, ...] = NOT_TESTED_KINDS) -> list[dict]:
    """The subjects whose newest finished run could not test them, and why."""
    rows = (await session.execute(
        select(AgentTask.id, AgentTask.kind, AgentTask.args, AgentTask.error,
               AgentTask.finished_at)
        .where(AgentTask.project_id == project_id, AgentTask.kind.in_(kinds),
               AgentTask.status == NOT_TESTED)
        .order_by(AgentTask.id))).all()
    if not rows:
        return []
    slicer = Slicer()
    out: dict[tuple[str, str], dict] = {}
    for tid, kind, raw, error, at in rows:
        await slicer.tick()
        for sub in _targets(raw):
            out[(kind, sub.lower())] = {
                "kind": kind, "subject": sub, "task_id": tid,
                "partly": (error or "").startswith(PARTLY_TESTED_MARK),
                # The reason can quote where a signed-in request was sent.
                "reason": (redact.MASK if redact.sensitive(kind, raw)
                           else error or ""),
                "finished_at": at.isoformat() if at else None}
    # Settled since by a run that did work.
    for tid, kind, raw in (await session.execute(
            select(AgentTask.id, AgentTask.kind, AgentTask.args)
            .where(AgentTask.project_id == project_id, AgentTask.kind.in_(kinds),
                   AgentTask.status == "done", AgentTask.id > rows[0][0]))).all():
        await slicer.tick()
        for sub in _targets(raw):
            held = out.get((kind, sub.lower()))
            if held and held["task_id"] < tid:
                del out[(kind, sub.lower())]
    return sorted(out.values(), key=lambda r: (r["subject"], r["kind"]))


def _targets(raw: str | None) -> list[str]:
    try:
        return [str(s) for s in json.loads(raw or "{}").get("targets") or []]
    except (ValueError, AttributeError):
        return []


async def tasked_subjects(
        session: AsyncSession, project_id: int,
        kinds: tuple[str, ...]) -> set[tuple[str, str]]:
    """Every (kind, subject) this project has ever really tasked.

    "Ever", including FAILED: the question both callers ask is whether
    the work was ATTEMPTED, not whether it succeeded. A scan that ran
    and found nothing has still been run, and the packets still went
    to the client.

    Cancelled is the other answer, and it used to be counted here as
    though it were the same thing. It is not: a task is only ever
    cancelled while it is still queued -- nothing in this codebase
    moves a claimed task to `cancelled`, and the UI refuses to delete
    one -- so no agent ever took it and nothing was sent anywhere. By
    this docstring's own test it was not attempted, and marking its
    subject done retires it permanently: a standing order will never
    propose it again, because the only record of it is the proof that
    it must not be repeated.

    A queue cleanup must not make an untouched subject look complete.

    `not_tested` counts too, until `RETEST_AFTER`: the traffic was sent, and
    asking again at once would get the same answer for ever.

    `args` is JSON, so it is parsed here rather than matched in SQL --
    a LIKE against a serialised blob would match `a.example` inside
    `xa.example` and silently skip a host.

    Shared by the standing orders and by the "never scanned" selection
    in the scan dialog, because two implementations of "has this been
    done" would disagree and the disagreement would be invisible: one
    would quietly re-scan what the other considered finished.
    """
    out: set[tuple[str, str]] = set()
    # Sliced: one JSON parse per task, and a long engagement has hundreds
    # of thousands of them (#511).
    slicer = Slicer()
    for kind, raw in (await session.execute(
            select(AgentTask.kind, AgentTask.args).where(
                AgentTask.project_id == project_id,
                AgentTask.kind.in_(kinds),
                was_sent(), not_(_spent())))).all():
        await slicer.tick()
        try:
            a = json.loads(raw or "{}")
        except ValueError:
            continue
        if kind == "amass":
            if d := a.get("domain"):
                out.add(("amass", str(d).lower()))
            continue
        for sub in (a.get("targets") or []):
            out.add((kind, str(sub).lower()))
    return out


#: A task that has not finished. Work is "in flight" in all three:
#: waiting for an agent, handed to one, or executing on it.
OUTSTANDING = ("queued", "claimed", "running")


async def outstanding_subjects(
        session: AsyncSession, project_id: int,
        kinds: tuple[str, ...]) -> set[tuple[str, str]]:
    """Every (kind, subject) this project already has work in flight for.

    Distinct from `tasked_subjects`, which answers "has this ever been
    attempted". This answers "is it happening right now", and the two
    are wanted in different places: the standing orders must not
    repeat finished work, and the queueing path must not stack a
    second copy of work that has not finished.

    Subjects are lowercased, matching `tasked_subjects`. The two
    disagreeing on case is exactly how one project came to hold five
    queued copies of the same URL.
    """
    out: set[tuple[str, str]] = set()
    # Sliced: one JSON parse per task, and a long engagement has hundreds
    # of thousands of them (#511).
    slicer = Slicer()
    for kind, raw in (await session.execute(
            select(AgentTask.kind, AgentTask.args).where(
                AgentTask.project_id == project_id,
                AgentTask.kind.in_(kinds),
                AgentTask.status.in_(OUTSTANDING)))).all():
        await slicer.tick()
        try:
            a = json.loads(raw or "{}")
        except ValueError:
            continue
        if kind == "amass":
            if d := a.get("domain"):
                out.add(("amass", str(d).lower()))
            continue
        for sub in (a.get("targets") or []):
            out.add((kind, str(sub).lower()))
    return out


def amass_mode(mode: str | None) -> str:
    """Normalise an amass task's mode to the two the Ghost acts on.

    The Ghost reads anything but the exact string ``active`` as passive
    (``ghost/internal/tasks/amass.go``: ``cfg.Passive = mode != "active"``),
    so this collapses to the same two values -- used as the key that tells
    a zone's passive pass from its active one.
    """
    return "active" if (mode or "").strip().lower() == "active" else "passive"


async def amass_mode_history(
        session: AsyncSession, project_id: int, *, in_flight: bool,
) -> set[tuple[str, str]]:
    """``{(zone, mode)}`` for this project's amass tasks, mode-aware.

    amass is the one kind the standing order runs more than once per
    subject -- a passive AND an active pass per zone -- so the zone-only
    key in `tasked_subjects` / `outstanding_subjects` cannot tell the two
    apart, and keying on the zone alone would let the first mode queued
    suppress the other for ever. This asks the same two questions those
    functions do, but per mode: with ``in_flight`` it counts only work not
    yet finished (the `outstanding_subjects` question), otherwise
    everything ever sent (the `tasked_subjects` question).
    """
    where = AgentTask.status.in_(OUTSTANDING) if in_flight else was_sent()
    out: set[tuple[str, str]] = set()
    slicer = Slicer()
    for (raw,) in (await session.execute(
            select(AgentTask.args).where(
                AgentTask.project_id == project_id,
                AgentTask.kind == "amass", where))).all():
        await slicer.tick()
        try:
            a = json.loads(raw or "{}")
        except ValueError:
            continue
        if d := a.get("domain"):
            out.add((str(d).lower(), amass_mode(a.get("mode"))))
    return out

# ----------------------------------------------------- output retention
#
# A finished task keeps the scanner's raw stdout. That is the right
# default while the task is recent -- it is what an operator reads
# when an import looks wrong, and what a re-import runs against -- and
# it is the wrong default for ever.
#
# Measured on the production mirror: 13 GB of `output` across 74,023
# done tasks, one row holding 94 MB, the oldest four weeks old. It is
# the largest thing in the database by a wide margin, and it is the
# reason a query that selected whole `AgentTask` rows OOM-killed the
# application container.
#
# The TASK is not deleted. What a Ghost was asked to do and what it
# reported is engagement history; the megabytes of XML behind it stop
# being evidence once they have been imported, which happens the
# moment the result arrives.

#: How long a finished task keeps its raw output.
#:
#: Fourteen days rather than the audit table's seven: the question
#: this answers is "why did that scan import badly", which is asked
#: days later, against a scan somebody has just noticed.
DEFAULT_OUTPUT_RETAIN_DAYS = 14


async def output_retain_days(session) -> int:
    """The configured task-output window, falling back to the default.

    Mirrors `audit.retain_days`: the UI exposes `tasks.output_retain_days`
    (see settings_spec), and a value of 0 or less is treated as the
    default rather than as "keep nothing".
    """
    from .routers.settings import load_all
    try:
        raw = (await load_all(session)).get("tasks.output_retain_days")
        d = int(raw)                             # type: ignore[arg-type]
        return d if d > 0 else DEFAULT_OUTPUT_RETAIN_DAYS
    except (TypeError, ValueError):
        return DEFAULT_OUTPUT_RETAIN_DAYS


async def prune_task_output(session, days: int | None = None) -> tuple[int, int]:
    """Drop the raw bodies of long-finished tasks. -> (rows, bytes).

    Nulls `output`, `stderr` and `import_result` -- all three are the
    "what came back" of a task and all three TOAST into gigabytes (the
    parsed `import_result` is often as large as the raw `output`). The
    task row, its status, timing and `summary` are kept: what a Ghost
    was asked and what became of it is engagement history.

    Only `done`, `not_tested` and `cancelled` tasks, and only past the window.

    **`failed` is deliberately exempt.** A failed task's output is the
    only account of HOW it failed, there is no imported result standing
    in for it, and the whole set is 21 kB -- the rounding error on a
    13 GB table. Sweeping it would save nothing and lose the one thing
    worth keeping.
    """
    try:
        d = DEFAULT_OUTPUT_RETAIN_DAYS if days is None else int(days)
    except (TypeError, ValueError):
        d = DEFAULT_OUTPUT_RETAIN_DAYS
    # As in `audit.prune`: "keep nothing" is a configuration mistake
    # rather than an instruction, and it would throw away the output
    # of a scan that finished this morning.
    if d <= 0:
        d = DEFAULT_OUTPUT_RETAIN_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=d)
    stale = (AgentTask.status.in_(("done", NOT_TESTED, "cancelled")),
             AgentTask.created_at < cutoff,
             or_(AgentTask.output.is_not(None),
                 AgentTask.stderr.is_not(None),
                 AgentTask.import_result.is_not(None)))
    _len = lambda c: func.coalesce(func.length(c), 0)  # noqa: E731
    try:
        freed = int((await session.execute(
            select(func.coalesce(func.sum(
                _len(AgentTask.output) + _len(AgentTask.stderr)
                + _len(AgentTask.import_result)), 0))
            .where(*stale))).scalar() or 0)
        res = await session.execute(
            update(AgentTask).where(*stale)
            .values(output=None, stderr=None, import_result=None,
                    # Said in the row itself. An operator opening a
                    # task to read its output needs to know the
                    # difference between "it produced none" and "it
                    # produced plenty and we no longer keep it".
                    summary=func.coalesce(AgentTask.summary, "")
                    + " [raw output dropped by retention]"))
        await session.commit()
        return int(res.rowcount or 0), freed
    except Exception:                            # noqa: BLE001
        log.exception("task output retention sweep failed")
        await session.rollback()
        return 0, 0
