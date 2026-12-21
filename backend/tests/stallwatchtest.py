"""The event-loop stall watchdog (app/stallwatch.py), driven against a loop
we block on purpose.

No server and no database. A coroutine calls a deliberately blocking
`time.sleep` -- the stand-in for any CPU-bound pass between two awaits --
and the watchdog must log ONE warning whose stack names that function and
the task running it, then an "unblocked after" line with the duration. A
healthy loop must log nothing, a second stall inside the rate-limit window
must log no second stack, the stack must carry no frame locals, and the
thread's own overhead must be negligible.
"""
import asyncio
import logging
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import app.stallwatch as SW  # noqa: E402

passed = 0


def check(label, cond, got=None):
    global passed
    if not cond:
        raise AssertionError(f"{label}: {got!r}")
    passed += 1
    print(f"  PASS  {label}" + (f"  {got}" if got is not None else ""), flush=True)


class Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(record.getMessage())


cap = Capture()
SW.log.addHandler(cap)
SW.log.setLevel(logging.INFO)
SW.log.propagate = False


SECRET = "hunter2-token-value"


def deliberately_blocking_function(seconds):
    # A local the stack must NOT reveal: only code is logged, never data.
    bearer = SECRET  # noqa: F841
    time.sleep(seconds)


async def blocker_coro(seconds):
    await asyncio.sleep(0)
    deliberately_blocking_function(seconds)
    await asyncio.sleep(0)


async def scenario():
    wd = SW.StallWatchdog(threshold_s=0.3, stack_every_s=30.0, tick_s=0.05)
    wd.start()
    try:
        # --- healthy: a busy but yielding loop logs nothing -------------
        end = time.monotonic() + 1.0
        while time.monotonic() < end:
            await asyncio.sleep(0.01)
        check("a healthy loop logs nothing", cap.lines == [], cap.lines)
        check("and counts no stall", wd.stalls == 0, wd.stalls)

        # --- one stall: one stack naming the blocking function ----------
        t = asyncio.get_running_loop().create_task(blocker_coro(1.0),
                                                   name="the-blocker")
        await t
        await asyncio.sleep(0.3)            # let the thread see the beat move
        blocked = [ln for ln in cap.lines if ln.startswith("event loop blocked for")]
        unblocked = [ln for ln in cap.lines if ln.startswith("event loop unblocked after")]
        check("exactly one 'blocked' line", len(blocked) == 1, cap.lines)
        line = blocked[0]
        print("    " + line)
        check("the stack names the blocking function",
              "deliberately_blocking_function" in line)
        check("and the coroutine that called it", "blocker_coro" in line)
        check("and the source line it was stuck on", "time.sleep(seconds)" in line)
        check("the task is named", "task=the-blocker" in line, line)
        check("paths are relative to the backend, not absolute",
              "tests/stallwatchtest.py" in line and SW._BACKEND_DIR not in line)
        check("no frame locals reach the log", SECRET not in line)
        # #559: the coroutine is module-qualified, and the app's own frames
        # are named as a compact outermost-first path beside the stack.
        check("the coroutine is module-qualified",
              "coro=tests.stallwatchtest.blocker_coro" in line, line)
        check("the app path names the chain, outermost first",
              " app=" in line and "tests.stallwatchtest.blocker_coro > "
              "tests.stallwatchtest.deliberately_blocking_function gc=" in line, line)
        check("a plain sleep is not blamed on GC", " gc=none" in line, line)
        check("one line, greppable (no newlines)", "\n" not in line)
        check("exactly one 'unblocked' line", len(unblocked) == 1, cap.lines)
        dur = float(unblocked[0].split("after ")[1].split("s", 1)[0])
        check("the unblocked line carries the real duration (~1.0s)",
              0.7 <= dur <= 1.5, dur)

        # --- rate limit: a second stall in the window logs no stack -----
        cap.lines.clear()
        await asyncio.get_running_loop().create_task(blocker_coro(0.6))
        await asyncio.sleep(0.3)
        check("a second stall inside the window logs no second stack",
              not any(ln.startswith("event loop blocked for") for ln in cap.lines),
              cap.lines)
        check("but still says it happened, and that the stack was suppressed",
              any(ln.startswith("event loop unblocked after") and "rate limit" in ln
                  for ln in cap.lines), cap.lines)
        check("both stalls were counted", wd.stalls == 2, wd.stalls)
        check("one stack logged in total", wd.stacks_logged == 1, wd.stacks_logged)

        # --- overhead: the thread is asleep, not spinning ---------------
        p0 = time.process_time()
        await asyncio.sleep(1.0)
        p1 = time.process_time()
        check("watching an idle loop costs well under 5% of a core",
              (p1 - p0) < 0.05, round(p1 - p0, 4))
    finally:
        await wd.stop()
    check("stop() ends the thread", wd._thread is None)


asyncio.run(scenario())


# --- #559: a stall that a GC collection overlapped says so ----------------
_heap = []


def gc_heavy_function(seconds):
    # Enough cyclic garbage that one full collection is well over the
    # monitor's NOTE_S, then a plain block so the stall clears the threshold
    # whatever this machine's GC speed.
    # A live heap of a million containers is what makes a full collection
    # take tens of milliseconds -- the walk is over everything tracked,
    # garbage or not.
    _heap.extend([] for _ in range(1_000_000))
    for _ in range(100_000):
        a = []
        a.append(a)
    import gc as _gc
    _gc.collect()
    _heap.clear()
    time.sleep(seconds)


async def gc_coro(seconds):
    await asyncio.sleep(0)
    gc_heavy_function(seconds)
    await asyncio.sleep(0)


async def gc_scenario():
    cap.lines.clear()
    mon = SW.GcMonitor()
    wd = SW.StallWatchdog(threshold_s=0.3, stack_every_s=30.0, tick_s=0.05, gc_mon=mon)
    wd.start()
    try:
        check("start() installs the GC callback", mon.installed and mon._callback in __import__("gc").callbacks)
        await asyncio.get_running_loop().create_task(gc_coro(0.6))
        await asyncio.sleep(0.3)
        blocked = [ln for ln in cap.lines if ln.startswith("event loop blocked for")]
        unblocked = [ln for ln in cap.lines if ln.startswith("event loop unblocked after")]
        check("a GC-overlapped stall logs one stack", len(blocked) == 1, cap.lines)
        print("    " + blocked[0][:400])
        check("...attributing a full (gen2) collection to it",
              re.search(r" gc=[1-9]\d* collection\(s\) [0-9.]+s \(longest gen2 ", blocked[0])
              is not None, blocked[0])
        check("...and the unblocked line says so too",
              len(unblocked) == 1 and "longest gen2" in unblocked[0], unblocked)
        print("    " + unblocked[0])
        check("the monitor counted collections and their time",
              mon.collections > 0 and mon.total_s > 0 and mon.max_s >= SW.GcMonitor.NOTE_S,
              (mon.collections, round(mon.total_s, 4), round(mon.max_s, 4)))
        m = mon.take_max()
        check("take_max() reports the worst pause, then resets",
              m >= SW.GcMonitor.NOTE_S and mon.take_max() < m, m)
    finally:
        await wd.stop()
        mon.uninstall()
    check("uninstall() removes the callback", mon._callback not in __import__("gc").callbacks)


asyncio.run(gc_scenario())

# --- GcMonitor never raises, and overlap is arithmetic --------------------
_m = SW.GcMonitor()
try:
    _m._callback("start", {})                 # no "generation" key
    _m._callback("stop", None)                # nonsense info
    _m._callback("stop", {"generation": 2})   # stop with no start
    check("the GC callback swallows anything it is handed", True)
except Exception as e:                          # noqa: BLE001
    check("the GC callback swallows anything it is handed", False, e)
_m.recent.extend([(10.0, 10.5, 2, 7, "a"), (11.0, 11.01, 0, 8, "b"), (20.0, 20.2, 1, 9, "c")])
check("overlap counts only collections inside the window, and names the thread",
      [round(x, 6) if isinstance(x, float) else x
       for x in _m.overlapping(10.2, 11.5)] == [2, 0.31, 0.5, 2, (7, "a")],
      _m.overlapping(10.2, 11.5))
check("a window with no collection is none", _m.overlapping(12, 19)[0] == 0)
check("an uninstalled monitor says it did not look",
      SW.describe_gc(_m, 0, 1) == " gc=?", SW.describe_gc(_m, 0, 1))


# --- #559: a stall caused from ANOTHER thread names that thread ----------
# Production: stalls with `task=<none: callback>` and the loop parked in an
# ssl read -- the GIL held elsewhere. A collection triggered on a worker
# thread must be attributed to that thread, and a busy worker thread must
# be listed by what it was running.
import threading  # noqa: E402


def collect_on_a_worker():
    big = [[] for _ in range(1_000_000)]
    import gc as _gc
    _gc.collect()
    del big


def spin_python(seconds):
    end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < end:
        n += 1


async def thread_scenario():
    cap.lines.clear()
    mon = SW.GcMonitor()
    wd = SW.StallWatchdog(threshold_s=0.3, stack_every_s=30.0, tick_s=0.05, gc_mon=mon)
    wd.start()
    try:
        spinner = threading.Thread(target=spin_python, args=(1.5,), name="spinner")
        spinner.start()
        gcer = threading.Thread(target=collect_on_a_worker, name="gc-maker")
        gcer.start()
        # The loop blocks in a call that releases the GIL, as an ssl read
        # does; the other threads are what is really running.
        time.sleep(0.8)
        await asyncio.sleep(0.3)
        gcer.join()
        spinner.join()
        blocked = [ln for ln in cap.lines if ln.startswith("event loop blocked for")]
        unblocked = [ln for ln in cap.lines if ln.startswith("event loop unblocked after")]
        check("one stall line", len(blocked) == 1, cap.lines)
        print("    " + blocked[0][:500])
        check("a busy worker thread is listed by what it was running",
              re.search(r"threads=\[[^]]*spinner: [^]]*spin_python", blocked[0]) is not None,
              blocked[0])
        check("a collection on another thread is attributed to it",
              "on gc-maker)" in unblocked[0], unblocked)
        print("    " + unblocked[0])
    finally:
        await wd.stop()
        mon.uninstall()


asyncio.run(thread_scenario())


_CONCRETE = "/api/projects/ACME/targets/www.acme.example"


async def route_scenario():
    import httpx
    from fastapi import FastAPI

    api = FastAPI()

    @api.get("/api/projects/{code}/targets/{host}")
    async def target(code: str, host: str):
        deliberately_blocking_function(0.6)
        return {"ok": True}

    class CopyScope:
        """Like ApiSlash: hands the app a COPY of the scope."""

        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            await self.app(dict(scope), receive, send)

    api.add_middleware(SW.RouteTag)            # innermost, as in app.main
    api.add_middleware(CopyScope)

    cap.lines.clear()
    wd = SW.StallWatchdog(threshold_s=0.3, stack_every_s=30.0, tick_s=0.05)
    wd.start()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api),
                                     base_url="http://portal.acme.example") as c:
            # A variable, so the SOURCE LINE on the stack does not itself
            # carry the hostname the assertion below looks for.
            r = await c.get(_CONCRETE)
        await asyncio.sleep(0.3)
        check("the request still answered", r.status_code == 200, r.status_code)
        blocked = [ln for ln in cap.lines if ln.startswith("event loop blocked for")]
        check("one stall line for the request", len(blocked) == 1, cap.lines)
        line = blocked[0]
        print("    " + line[:400])
        check("it names the method and route template",
              "route=GET /api/projects/{code}/targets/{host}" in line, line)
        check("...and never the concrete path or a hostname",
              "acme.example" not in line and "ACME" not in line, line)
        check("...and the endpoint as an app frame",
              "tests.stallwatchtest.route_scenario.<locals>.target" in line, line)
    finally:
        await wd.stop()
    check("the contextvar is cleared once the request is done",
          SW._request_scope.get() is None)


asyncio.run(route_scenario())

# --- #559: a real worker's loop is named by module -------------------------
# Importing a worker imports app.db, which needs a URL to build its engine;
# nothing here connects. Under runtests the suite's own database is set.
import os as _os  # noqa: E402

_os.environ.setdefault("ODDJOB_DATABASE_URL", "postgresql://acme:acme@127.0.0.1:1/acme")
from app.automation import Worker as _AutoWorker  # noqa: E402
from app.secretautoverify import Worker as _SecretWorker  # noqa: E402

for _w, _want in ((_AutoWorker(), "app.automation.Worker._loop"),
                  (_SecretWorker(), "app.secretautoverify.Worker._loop")):
    _c = _w._loop()
    try:
        check(f"a Worker's coroutine reads {_want}", SW._coro_name(_c) == _want,
              SW._coro_name(_c))
    finally:
        _c.close()

# --- the GC tuning switches (app/gctune.py) --------------------------------
import gc as _gc  # noqa: E402

from app import gctune  # noqa: E402

check("thresholds: unset leaves the interpreter alone",
      gctune.parse_threshold(None) is None and gctune.parse_threshold("") is None)
check("thresholds: three integers parse", gctune.parse_threshold("50000, 20,20") == (50000, 20, 20))
check("thresholds: one integer parses", gctune.parse_threshold("10000") == (10000,))
for _bad in ("abc", "1,2,3,4", "0,10,10", "-5", "1.5"):
    check(f"thresholds: {_bad!r} is refused, not half-applied",
          gctune.parse_threshold(_bad) is None)
_before = _gc.get_threshold()
try:
    check("apply_threshold() is a no-op by default",
          gctune.apply_threshold({}) is None and _gc.get_threshold() == _before)
    # Compared on the first two: 3.14's incremental collector has no third
    # generation threshold and reports 0 there whatever is set.
    _got = gctune.apply_threshold({"ODDJOB_GC_THRESHOLD": "50000,20,20"})
    check("apply_threshold() sets what it was asked",
          _got == _gc.get_threshold() and _got[:2] == (50000, 20), _got)
finally:
    _gc.set_threshold(*_before)
check("freeze is off by default", gctune.freeze_after_startup({}) is None
      and _gc.get_freeze_count() == 0, _gc.get_freeze_count())
try:
    _n = gctune.freeze_after_startup({"ODDJOB_GC_FREEZE": "1"})
    # Not compared for equality with a later read: 3.14 decrements the
    # count as frozen objects are freed, which a test's own temporaries are.
    check("ODDJOB_GC_FREEZE=1 freezes what is alive",
          bool(_n) and _gc.get_freeze_count() > 0, _n)
finally:
    _gc.unfreeze()

# --- disabled: 0 turns it off entirely --------------------------------


async def disabled():
    wd = SW.StallWatchdog(threshold_s=0)
    wd.start()
    check("threshold 0 starts nothing", wd._thread is None and wd._task is None)
    await wd.stop()


asyncio.run(disabled())


async def never_started():
    await SW.StallWatchdog().stop()


asyncio.run(never_started())
check("stop() without start() is safe", True)

# --- the lifespan's instance reads the env default ---------------------
check("the default threshold is 2s", SW.StallWatchdog().threshold == 2.0)
check("the watchdog uses the process GC monitor by default",
      SW.StallWatchdog().gc is SW.gc_monitor)


# --- one PHYSICAL line under the app's real logging config (#518) -------
# Production's root logger carries a Rich console handler (the MCP server
# installs it when `oddjob_mcp` is imported by app.main), and Rich wraps at
# 80 columns without a TTY: a stall record reached the container log as
# ~25 events. Import the real app in a fresh interpreter, emit a record of
# the real shape, and require the whole thing on ONE line of output.
import os  # noqa: E402
import subprocess  # noqa: E402

_probe = r'''
import logging, sys
import app.main  # noqa: F401  -- installs the production root handlers
import app.stallwatch as SW
root = logging.getLogger()
# #534: app.main swaps the Rich handler the MCP server installs for a
# plain one, because Rich rendering a large record held the loop 6.4 s.
assert root.handlers, "no root handler at all: records would vanish"
assert not any(type(h).__module__.split(".")[0] == "rich"
               for h in root.handlers), root.handlers
import time
big = ("worker output \x1b[31mred\x1b[0m \x07 " * 60000)
t0 = time.perf_counter()
logging.getLogger("app.agent.remediate").warning("BIGRECORD %s", big)
print(f"BIGTIME={time.perf_counter() - t0:.4f}", file=sys.stderr)
stack = " | ".join(f"app/assetwork.py:{800 + i} in scan_batch_frame_{i}: "
                   f"for f in assetscan.scan_detect_secrets(fpath, fbody)"
                   for i in range(12))
SW.log.warning("event loop blocked for %.1fs %s at: %s", 19.2,
               "task=Task-11 coro=AssetWorker._loop", stack)
print("STACK=" + stack, file=sys.stderr)
'''
_env = {**os.environ, "COLUMNS": "80", "TERM": "dumb",
        "ODDJOB_DATABASE_URL": "postgresql://acme:acme@127.0.0.1:1/acme"}
_r = subprocess.run([sys.executable, "-c", _probe], capture_output=True,
                    text=True, timeout=120, env=_env,
                    cwd=str(pathlib.Path(__file__).resolve().parents[1]))
check("the app imports and its root logger is plain, not Rich (#534)",
      _r.returncode == 0, _r.returncode if _r.returncode == 0 else _r.stderr[-800:])
_lines = (_r.stdout + _r.stderr).splitlines()
_stack = next(ln for ln in _lines if ln.startswith("STACK="))[len("STACK="):]
_hits = [ln for ln in _lines if "event loop blocked for" in ln]
check("exactly one output line carries the stall record", len(_hits) == 1,
      len(_hits))
check("...and that one line holds the whole stack, unwrapped",
      _stack in _hits[0] and "task=Task-11" in _hits[0], _hits[0][:200])
check("no stack fragment leaked onto another line",
      not any("scan_batch_frame_" in ln for ln in _lines
              if ln not in _hits and not ln.startswith("STACK=")))
_big = [ln for ln in _lines if "BIGRECORD" in ln]
check("a ~2 MB record through the root logger stays one line (#534)",
      len(_big) == 1, len(_big))
_bt = next((float(ln.split("=", 1)[1]) for ln in _lines
            if ln.startswith("BIGTIME=")), 99.0)
check("...and is written in well under a second, not rendered by Rich",
      _bt < 0.5, f"{_bt:.4f}s")
print(f"\n{passed} passed, 0 failed")
