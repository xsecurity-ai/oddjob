"""Retention bounds the tables that grow with traffic, not the engagement (#477).

Three properties, each a safety property as much as a cleanup one:

  * `tasking.prune_task_output` drops the raw BODY -- output, stderr AND
    the parsed import_result -- of done/cancelled tasks past the window,
    keeps the row and its summary, and never touches a failed or an
    in-flight task;
  * `retention._prune` deletes rows past a window in bounded batches and
    terminates, and a window of 0 (the default) deletes NOTHING;
  * `retention.sweep` prunes only the telemetry tables whose window is
    set in settings, and returns nothing on a default install -- the
    "off by default" guarantee that makes merging this delete no data.

DB-only: it drives `app` in-process with one asyncio.run() per section
(the server the harness starts beside it is not used).
"""
import asyncio
import os
import sys
from datetime import UTC, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import func, select  # noqa: E402

from app import retention  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentDebugLog,
    AgentTask,
    Event,
    Project,
    Setting,
    Target,
    TaskResourceSample,
)
from app.tasking import prune_task_output  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


OLD = datetime.now(UTC) - timedelta(days=60)
NEW = datetime.now(UTC)


# ---------------------------------------------------------------- task bodies
async def _task_bodies():
    async with SessionLocal() as s:
        p = Project(code="RETASK", name="Ret Task")
        s.add(p)
        await s.flush()

        def mk(status, created, out="x" * 1000):
            return AgentTask(project_id=p.id, kind="nmap", status=status,
                             created_at=created, output=out,
                             stderr="a warning", import_result='{"hosts": 3}')

        old_done = mk("done", OLD)
        old_cancelled = mk("cancelled", OLD)
        old_failed = mk("failed", OLD)        # exempt: the only account of why
        new_done = mk("done", NEW)            # inside the window
        running = AgentTask(project_id=p.id, kind="nmap", status="running",
                            created_at=OLD, output=None)  # in flight
        for t in (old_done, old_cancelled, old_failed, new_done, running):
            s.add(t)
        await s.flush()
        ids = {k: t.id for k, t in {
            "old_done": old_done, "old_cancelled": old_cancelled,
            "old_failed": old_failed, "new_done": new_done}.items()}

        rows, freed = await prune_task_output(s, days=14)
        s.expire_all()

        bodies = {}
        for k, tid in ids.items():
            t = await s.get(AgentTask, tid)
            bodies[k] = (t.output, t.stderr, t.import_result, t.summary or "")
        return ids, rows, freed, bodies


_ids, _rows, _freed, _b = asyncio.run(_task_bodies())
check("exactly the two old done/cancelled tasks were swept", _rows == 2, _rows)
check("freed bytes are reported and non-zero", _freed > 0, _freed)
check("old done task: output, stderr and import_result all nulled",
      _b["old_done"][:3] == (None, None, None), _b["old_done"])
check("...and the row says so in its summary",
      "[raw output dropped by retention]" in _b["old_done"][3], _b["old_done"])
check("old cancelled task is swept too", _b["old_cancelled"][:3] == (None,) * 3,
      _b["old_cancelled"])
check("a FAILED task is exempt (its output is why it failed)",
      _b["old_failed"][0] is not None, _b["old_failed"])
check("a recent done task is inside the window and kept",
      _b["new_done"][0] is not None, _b["new_done"])


# ------------------------------------------------------- generic batched prune
async def _batched():
    async with SessionLocal() as s:
        p = Project(code="RETEV", name="Ret Ev")
        s.add(p)
        await s.flush()
        t = Target(project_id=p.id, host="a.acme.example", kind="host")
        s.add(t)
        await s.flush()

        def ev(at):
            return Event(target_id=t.id, at=at, kind="scan", summary="x")

        old = [ev(OLD) for _ in range(5)]
        new = ev(NEW)
        for e in (*old, new):
            s.add(e)
        await s.flush()
        tid = t.id

        # Disabled (0) deletes nothing.
        none_removed = await retention._prune(s, Event, Event.at, 0)

        # A window with a tiny batch size: proves batching deletes the
        # whole backlog and the loop terminates, not just one batch.
        saved = retention.BATCH
        retention.BATCH = 2
        try:
            removed = await retention._prune(s, Event, Event.at, 30)
        finally:
            retention.BATCH = saved

        s.expire_all()
        left = (await s.execute(select(func.count(Event.id))
                .where(Event.target_id == tid))).scalar()
        newest_alive = (await s.execute(select(Event.id)
                        .where(Event.target_id == tid))).scalars().all()
        return none_removed, removed, left, newest_alive


_none, _removed, _left, _alive = asyncio.run(_batched())
check("a window of 0 (disabled) deletes nothing", _none == 0, _none)
check("batched prune removes the whole backlog across batches", _removed == 5,
      _removed)
check("...and the loop terminates leaving the one in-window row", _left == 1,
      _left)


# ------------------------------------------------------------- sweep + settings
async def _sweep():
    async with SessionLocal() as s:
        p = Project(code="RETSW", name="Ret Sw")
        s.add(p)
        await s.flush()
        t = Target(project_id=p.id, host="b.acme.example", kind="host")
        a = Agent(project_id=p.id, name="g1", callback_key_hash="x")
        s.add_all([t, a])
        await s.flush()
        tid, aid = t.id, a.id   # plain ints: commit below expires the objects
        # One old row in each telemetry table.
        s.add(Event(target_id=tid, at=OLD, kind="scan", summary="x"))
        s.add(AgentDebugLog(agent_id=aid, project_id=p.id, at=OLD, line="x"))
        task = AgentTask(project_id=p.id, kind="nmap", status="done",
                         created_at=OLD)
        s.add(task)
        await s.flush()
        s.add(TaskResourceSample(task_id=task.id, created_at=OLD))
        await s.commit()

        # Default install: no retain settings set -> sweep does nothing.
        off = await retention.sweep(s)

        # Turn one table on; the other two stay off.
        s.add(Setting(key="events.retain_days", value="30"))
        await s.commit()
        on = await retention.sweep(s)

        events_left = (await s.execute(
            select(func.count(Event.id)).where(Event.target_id == tid))
        ).scalar()
        debug_left = (await s.execute(
            select(func.count(AgentDebugLog.id))
            .where(AgentDebugLog.agent_id == aid))).scalar()
        return off, on, events_left, debug_left


_off, _on, _ev_left, _dbg_left = asyncio.run(_sweep())
check("OFF BY DEFAULT: sweep with no retain settings prunes nothing",
      _off == {}, _off)
check("a set window prunes that table", _on.get("events.retain_days") == 1, _on)
check("...and only that table (the old event is gone)", _ev_left == 0, _ev_left)
check("...a table left unset is untouched (the debug log survives)",
      _dbg_left == 1, _dbg_left)


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
sys.exit(1 if fail else 0)
