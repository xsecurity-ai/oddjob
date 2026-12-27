"""The health page's checks on work: queues, failures, imports, sessions.

Every poll of the page runs these, so each is an index range or a small set,
and the one that reads the most rows is cached. A check answers with one of:

  ok         working
  attention  something a person should look at; the rest still works
  failing    broken now
  unused     nothing has ever used it
  off        not configured, or switched off

and with `note` (what is wrong) and `fix` (what to do) when it is not ok.
Nothing here quotes a host, a file name or raw tool output: reasons are fixed
phrases, matched from the stored error.
"""
from __future__ import annotations

import re
import shutil
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import load_only

from . import ipv6
from .models import (
    Agent,
    AgentMission,
    AgentTask,
    Approval,
    ImportJob,
    Project,
)

IN_FLIGHT = ("claimed", "running")

#: name -> (good until, value). One process, so one dict.
_cache: dict[str, tuple[float, Any]] = {}


async def cached(name: str, seconds: float, read: Callable[[], Awaitable[Any]],
                 keep: Callable[[Any], bool] = lambda _v: True) -> Any:
    """`read()`, at most once in `seconds` while `keep(value)` holds."""
    hit = _cache.get(name)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    value = await read()
    if keep(value):
        _cache[name] = (time.monotonic() + seconds, value)
    return value


async def count_rows(session, model) -> int:
    """How many rows a table holds. A big one is counted every ten minutes:
    counting reads all of it."""
    async def read() -> int:
        return int((await session.execute(
            select(func.count()).select_from(model))).scalar_one())
    return await cached(f"rows:{model.__tablename__}", 600, read, lambda n: n > 20_000)


def _aware(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=UTC) if dt is not None and dt.tzinfo is None else dt


def _age(dt: datetime | None, now: datetime) -> float | None:
    dt = _aware(dt)
    return round((now - dt).total_seconds(), 1) if dt else None


# ------------------------------------------------------------ failed tasks
#: Why a task failed, in words that name no host. First match wins.
REASONS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile("|".join(words), re.I)) for label, words in (
        ("its Ghost was stopped or removed",
         ("agent was killed", "^closed: ", "was deleted while")),
        ("refused by the engagement's rules",
         ("refused by this engagement", "refused by the project", "out of scope")),
        ("ran out of time",
         ("ran out of time", "timed? ?out", "deadline exceeded", "time limit")),
        ("ran out of memory", (r"\boom\b", "out of memory", "signal: killed")),
        ("its Ghost stopped while running it", ("agent stopped", "interrupted")),
        ("the Ghost cannot run this kind",
         ("no runner", "does not have", "not installed", "executable file not found")),
        ("the target did not answer",
         ("connection refused", "no route", "unreachable", "no such host",
          "reset by peer")),
        ("the tool exited with an error", ("exit status", "exited", "exit code")),
    ))
#: Failures that say nothing about whether scanning works.
DELIBERATE = frozenset({"its Ghost was stopped or removed",
                        "refused by the engagement's rules"})
OTHER = "other"


def reason_of(error: str | None) -> str:
    return next((label for label, rx in REASONS if rx.search(error or "")), OTHER)


def task_failures(counts: list[tuple[str, int, int, int, int]],
                  failed: list[tuple[str, str | None, bool]]) -> dict:
    """The failure table. No database.

    `counts` is (kind, done in a day, failed in a day, done in an hour, failed
    in an hour); `failed` is (kind, error, within the hour) for the newest
    failures.
    """
    why: dict[str, Counter] = {}
    deliberate_1h = 0
    for kind, error, lately in failed:
        r = reason_of(error)
        why.setdefault(kind, Counter())[r] += 1
        deliberate_1h += lately and r in DELIBERATE
    rows = [{"kind": k, "done_24h": d, "failed_24h": f, "done_1h": d1, "failed_1h": f1,
             "rate_24h": round(f / (d + f), 3) if d + f else 0.0,
             "reasons": [{"reason": r, "count": n}
                         for r, n in why.get(k, Counter()).most_common(3)]}
            for k, d, f, d1, f1 in counts]
    rows.sort(key=lambda r: (-r["failed_24h"], r["kind"]))
    done_1h, failed_1h = sum(r["done_1h"] for r in rows), sum(r["failed_1h"] for r in rows)
    bad = max(0, failed_1h - deliberate_1h)
    total = done_1h + bad
    out = {"state": "ok" if rows else "unused",
           "note": None if rows else "no task has finished in the last day",
           "done_1h": done_1h, "failed_1h": failed_1h,
           "done_24h": sum(r["done_24h"] for r in rows),
           "failed_24h": sum(r["failed_24h"] for r in rows),
           "by_kind": rows}
    if bad >= 10 and bad >= total / 2:
        top = Counter()
        for c in why.values():
            top.update({r: n for r, n in c.items() if r not in DELIBERATE})
        said = f"; most often {top.most_common(1)[0][0]}" if top else ""
        out |= {"state": "attention",
                "note": f"{bad} of {total} tasks failed in the last hour{said}",
                "fix": "Open the failed tasks to see which Ghost and tool they "
                       "share, then retry them."}
    return out


async def failures(session, now: datetime) -> dict:
    async def read() -> dict:
        day, hour = now - timedelta(hours=24), now - timedelta(hours=1)

        def n(status: str, since=None):
            cond = AgentTask.status == status
            if since is not None:
                cond = cond & (AgentTask.finished_at >= since)
            return func.coalesce(func.sum(case((cond, 1), else_=0)), 0)
        counts = [(k, int(a), int(b), int(c), int(d)) for k, a, b, c, d in (
            await session.execute(
                select(AgentTask.kind, n("done"), n("failed"),
                       n("done", hour), n("failed", hour))
                .where(AgentTask.finished_at >= day,
                       AgentTask.status.in_(("done", "failed")))
                .group_by(AgentTask.kind))).all()]
        failed = [(k, e, _aware(at) >= hour) for k, e, at in (
            await session.execute(
                select(AgentTask.kind, func.left(AgentTask.error, 400),
                       AgentTask.finished_at)
                .where(AgentTask.finished_at >= day, AgentTask.status == "failed")
                .order_by(AgentTask.finished_at.desc()).limit(2000))).all()]
        return task_failures(counts, failed)
    return await cached("failures", 30, read, lambda v: v["done_24h"] + v["failed_24h"] > 2000)


# ------------------------------------------------------------- stuck tasks
STUCK_AFTER = timedelta(hours=24)


async def stuck(session, now: datetime) -> dict:
    """Running tasks that will not finish: no Ghost, a dead one, or a day old."""
    from .routers.agents import LOST_AFTER
    rows = []
    for tid, kind, code, since, aid, name, status, seen in (await session.execute(
            select(AgentTask.id, AgentTask.kind, Project.code,
                   func.coalesce(AgentTask.started_at, AgentTask.claimed_at),
                   Agent.id, Agent.name, Agent.status, Agent.last_seen)
            .join(Project, Project.id == AgentTask.project_id)
            .outerjoin(Agent, Agent.id == AgentTask.agent_id)
            .where(AgentTask.status.in_(IN_FLIGHT))
            .order_by(AgentTask.id))).all():
        since, seen = _aware(since), _aware(seen)
        if aid is None:
            why = "no Ghost is holding it"
        elif status == "disabled":
            why = "its Ghost is disabled"
        elif seen is not None and now - seen > LOST_AFTER:
            why = "its Ghost stopped answering"
        elif since is not None and now - since > STUCK_AFTER:
            why = "running for more than a day"
        else:
            continue
        rows.append({"task_id": tid, "kind": kind, "project": code, "ghost": name,
                     "seconds": _age(since, now), "reason": why})
    # The sweep settles the first three within minutes, so only what outlives
    # it is worth a person's time.
    old = [r for r in rows if (r["seconds"] or 0) > 3600]
    out = {"state": "attention" if old else "ok", "count": len(rows), "tasks": rows[:50]}
    if old:
        out["note"] = f"{len(old)} running task(s) will not finish: " + "; ".join(
            f"{n} {r}" for r, n in Counter(r["reason"] for r in old).most_common())
        out["fix"] = "Open Running work below and cancel them."
    return out


# ------------------------------------------------- queued work nobody takes
async def waiting(session, now: datetime) -> dict:
    """Queued tasks that wait for a Ghost that will not come.

    Three shapes: addressed to a Ghost that is disabled or lost, queued on a
    project with no Ghost switched on, and passed over because its targets are
    on IPv6 only and no Ghost that could take it has IPv6. The second can be
    deliberate, so it is never the fleet's fault; all stay until a person
    decides.
    """
    from .routers.agents import LOST_AFTER, PINNED_KINDS
    hour = now - timedelta(hours=1)
    staffed = set((await session.execute(
        select(Agent.project_id).distinct()
        .where(Agent.status != "disabled"))).scalars())
    gone = (Agent.status == "disabled") | (Agent.last_seen < now - LOST_AFTER)
    with_ipv6 = set((await session.execute(
        select(Agent.project_id).distinct()
        .where(Agent.status != "disabled", Agent.ipv6_ok.is_(True),
               Agent.last_seen >= now - LOST_AFTER))).scalars())
    # An outer join: no Agent row is a task in the pool.
    no_ipv6 = ipv6.waiting() & case(
        (AgentTask.agent_id.is_(None), AgentTask.project_id.not_in(with_ipv6)),
        else_=Agent.ipv6_ok.is_not(True))
    where = (AgentTask.status == "queued", AgentTask.created_at < hour,
             gone | AgentTask.project_id.not_in(staffed) | no_ipv6)
    total = int((await session.execute(
        select(func.count()).select_from(AgentTask)
        .outerjoin(Agent, Agent.id == AgentTask.agent_id).where(*where))).scalar_one())
    rows, projects = [], set()
    for t, code, name, status, v6 in (await session.execute(
            select(AgentTask, Project.code, Agent.name, Agent.status, no_ipv6)
            .options(load_only(AgentTask.id, AgentTask.kind, AgentTask.project_id,
                               AgentTask.created_at, AgentTask.agent_id))
            .join(Project, Project.id == AgentTask.project_id)
            .outerjoin(Agent, Agent.id == AgentTask.agent_id)
            .where(*where).order_by(AgentTask.created_at).limit(50))).all():
        projects.add(code)
        if t.project_id not in staffed:
            why = "the project has no Ghost switched on"
        elif v6:
            why = (ipv6.WAIT_REASON if t.agent_id is None else
                   "its Ghost has no working IPv6, and its targets have no IPv4 address")
        else:
            why = ("it is addressed to a Ghost that is "
                   + ("disabled" if status == "disabled" else "not answering"))
        rows.append({
            "task_id": t.id, "kind": t.kind, "project": code, "ghost": name,
            "seconds": _age(t.created_at, now), "reason": why,
            "can_unpin": t.agent_id is not None and t.kind not in PINNED_KINDS})
    out: dict[str, Any] = {"state": "ok", "count": total, "tasks": rows}
    if total:
        why = "; ".join(f"{n} because {r}" for r, n in
                        Counter(r["reason"] for r in rows).most_common())
        out |= {"state": "attention",
                "note": f"{total} queued task(s) will not run "
                        f"({', '.join(sorted(projects)[:5])}): {why}",
                "fix": "Open Waiting work below to cancel a task, or to unpin it so "
                       "another Ghost on the project can take it."}
    return out


# ------------------------------------------------------------------ imports
async def imports(session, now: datetime) -> dict:
    day = now - timedelta(hours=24)
    by = {s: (int(n), _aware(at)) for s, n, at in (await session.execute(
        select(ImportJob.status, func.count(), func.min(ImportJob.created_at))
        .where(ImportJob.status.in_(("queued", "running")))
        .group_by(ImportJob.status))).all()}
    failed = int((await session.execute(
        select(func.count()).select_from(ImportJob)
        .where(ImportJob.status == "failed", ImportJob.finished_at >= day))).scalar_one())
    pending, oldest = (await session.execute(
        select(func.count(), func.min(AgentTask.finished_at))
        .where(AgentTask.import_state == "pending"))).one()
    unread = int((await session.execute(
        select(func.count()).select_from(AgentTask)
        .where(AgentTask.import_state == "error",
               AgentTask.finished_at >= day))).scalar_one())
    out: dict[str, Any] = {
        "state": "ok", "queued": by.get("queued", (0, None))[0],
        "running": by.get("running", (0, None))[0], "failed_24h": failed,
        "results_pending": int(pending), "results_failed_24h": unread,
        "oldest_pending_seconds": _age(oldest, now)}
    if (out["oldest_pending_seconds"] or 0) > 3600:
        out |= {"state": "attention",
                "note": f"{pending} scan result(s) are waiting to be imported, "
                        f"the oldest for over an hour",
                "fix": "Check the deferred imports worker below."}
    elif failed or unread:
        out |= {"state": "attention",
                "note": f"{failed + unread} import(s) failed in the last day",
                "fix": "Open the import or the task to read why, then import it again."}
    return out


# ------------------------------------------------------- agentic sessions
async def sessions(session, now: datetime) -> dict:
    live = {}
    for kind, status, n in (await session.execute(
            select(AgentMission.kind, AgentMission.status, func.count())
            .where(AgentMission.status.in_(
                ("proposed", "queued", "running", "waiting", "paused")))
            .group_by(AgentMission.kind, AgentMission.status))).all():
        live.setdefault(kind, {})[status] = int(n)
    ended = {s: int(n) for s, n in (await session.execute(
        select(AgentMission.status, func.count())
        .where(AgentMission.finished_at >= now - timedelta(hours=24))
        .group_by(AgentMission.status))).all()}
    pending, oldest = (await session.execute(
        select(func.count(), func.min(Approval.created_at))
        .where(Approval.status == "pending"))).one()
    age = _age(oldest, now)
    out: dict[str, Any] = {"state": "ok" if live or ended else "unused",
                           "open": live, "ended_24h": ended,
                           "approvals_pending": int(pending),
                           "oldest_approval_seconds": age}
    if (age or 0) > 3600:
        out |= {"state": "attention",
                "note": f"{pending} request(s) are waiting for a person's approval, "
                        f"the oldest for over an hour",
                "fix": "Approve or deny them in Approvals. A waiting session "
                       "does nothing until then."}
    return out


# --------------------------------------------------------------- the server
def disk(path: str = "/") -> dict:
    try:
        d = shutil.disk_usage(path)
    except OSError:
        return {"state": "unused", "note": "disk use could not be read"}
    free = d.free / d.total if d.total else 1.0
    out: dict[str, Any] = {"state": "ok", "total": d.total, "free": d.free,
                           "free_fraction": round(free, 3)}
    if free < 0.10:
        out |= {"state": "failing" if free < 0.03 else "attention",
                "note": f"the server's disk is {round((1 - free) * 100)}% full",
                "fix": "Free space on the server or give it a larger disk."}
    return out


def event_loop(lag: dict) -> dict:
    """The server is one process: while its loop is held, nothing answers."""
    out = {"state": "ok", **lag}
    if (lag.get("max_5m_ms") or 0) >= 1000:
        out |= {"state": "attention",
                "note": f"the server stopped answering for "
                        f"{lag['max_5m_ms'] / 1000:.1f} s in the last five minutes",
                "fix": "The server log names what held it (\"event loop blocked\")."}
    return out


def pool_use(checked_out: int, size: int, overflow: int) -> dict:
    limit = size + max(overflow, 0)
    out: dict[str, Any] = {"state": "ok", "in_use": checked_out, "limit": limit}
    if limit and checked_out >= 0.8 * limit:
        out |= {"state": "attention",
                "note": f"{checked_out} of {limit} database connections are in use",
                "fix": "Raise ODDJOB_POOL_SIZE if this lasts, within what the "
                       "database allows."}
    return out


# --------------------------------------------------------------- the verdict
RANK = {"failing": 0, "attention": 1}


def verdict(blocks: list[tuple[str, str, dict]]) -> dict:
    """Only what needs a person, worst first. `blocks` is (area, title, block)."""
    items = [{"area": area, "title": title, "state": b["state"],
              "reason": b.get("note") or b.get("last_error") or "no reason was recorded",
              "fix": b.get("fix")}
             for area, title, b in blocks if b.get("state") in RANK]
    items.sort(key=lambda i: RANK[i["state"]])      # stable: page order within
    failing = sum(1 for i in items if i["state"] == "failing")
    return {"state": items[0]["state"] if items else "ok",
            "failing": failing, "attention": len(items) - failing, "items": items}
