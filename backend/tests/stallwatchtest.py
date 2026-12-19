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
assert any(type(h).__name__ == "RichHandler" for h in root.handlers), root.handlers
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
check("the app imports and its root logger is Rich (the case being tested)",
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
print(f"\n{passed} passed, 0 failed")
