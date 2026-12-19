"""Event-loop stall watchdog: when the loop stops, say WHERE it stopped.

Oddjob is one uvicorn worker on one event loop. Any coroutine that does
CPU-bound work between two awaits freezes every request, every Ghost
heartbeat and every MCP call for as long as it runs. The lag gauge in
`app/metrics.py` says THAT the loop was blocked (and only when OTel is
on); production saw ~28 s of it every minute for hours and nothing said
which code was holding it. This module is the half that names it.

How it works, and why each part is shaped the way it is:

  * A coroutine on the loop stamps a heartbeat (`time.monotonic()`) every
    `tick` seconds. That is the only thing the loop does for us, and it is
    one float store per wakeup -- four a second by default.
  * A daemon THREAD wakes on the same cadence and compares the heartbeat
    with the clock. It is a thread because the thing it watches for is the
    loop not running: anything scheduled on the loop would be stuck behind
    the very stall it is meant to report.
  * Once a stall passes `ODDJOB_STALL_LOG_S` (default 2 s, `0` disables),
    the thread reads the loop thread's current frame from
    `sys._current_frames()` and logs ONE line naming the stack and the
    asyncio task that is running. Then, when the heartbeat moves again, a
    second line gives the total. One stack per stall, and at most one per
    `ODDJOB_STALL_STACK_EVERY_S` (default 30 s); a suppressed stall still
    gets its "unblocked after" line so the durations stay countable.

What is logged is code, never data: each frame is `file:line in function`
plus that source line as it reads in the shipped file. Frame LOCALS are
never touched, so a request body, a credential or a client hostname that
happens to be in a variable cannot reach the log through this.

Each record is a single line (frames joined with ` | `, outermost first)
because the container log driver splits on newlines and a stack spread
over thirty log events is not greppable. The lines always start with
`event loop blocked for` / `event loop unblocked after`, which is what to
grep for.

The thread holds the GIL only to read one frame chain and format a few
dozen short strings; it allocates nothing between stalls. A stall inside
a single C call that never releases the GIL (one enormous regex, one
`sorted()` of millions of items) delays the thread too -- the stack is
then captured as soon as the GIL comes back, which is still inside the
stalled coroutine whenever the Python code around that call is.
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
import threading
import time
import traceback

log = logging.getLogger("oddjob.stallwatch")


class _OneLine(logging.Formatter):
    """Never more than one physical line, whatever the record carries."""

    def format(self, record: logging.LogRecord) -> str:
        return " | ".join(
            p for p in super().format(record).splitlines() if p.strip())


def _plain_handler() -> None:
    """Give this logger a plain, NON-WRAPPING handler of its own (#518).

    The records are one line on purpose (see the module docstring), but
    in production the root logger carries a Rich console handler -- the
    MCP server's constructor installs one via `logging.basicConfig` when
    `oddjob_mcp` is imported -- and Rich wraps a long message at the
    console width. With no TTY that is 80 columns, so one stall record
    reached the container log as ~25 lines, each its own log event, and
    the stack had to be reassembled from neighbours. A plain
    StreamHandler writes the record as one line however long it is.

    `propagate = False`, or the root's Rich handler would ALSO print it,
    wrapped, beside the good copy. Idempotent: a re-import adds nothing.
    """
    if any(getattr(h, "_oddjob_stallwatch", False) for h in log.handlers):
        return
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(_OneLine(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"))
    h._oddjob_stallwatch = True              # type: ignore[attr-defined]
    log.addHandler(h)
    log.propagate = False
    if log.level == logging.NOTSET:
        log.setLevel(logging.INFO)


_plain_handler()

# The backend directory: frames under it are Oddjob's own and are always
# kept; everything else is "library" and only the innermost few are kept,
# which is what says WHICH library call the app was stuck in.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_LIB_FRAMES_KEPT = 4
# A hard cap on app frames, innermost kept, so one pathological recursion
# cannot turn a log line into a megabyte.
_APP_FRAMES_KEPT = 40
_SRC_MAX = 160


def _env_float(name: str, default: float) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        log.warning("%s=%r is not a number; using %s", name, raw, default)
        return default


def _is_app(filename: str) -> bool:
    return (filename.startswith(_BACKEND_DIR + os.sep)
            and os.sep + ".venv" + os.sep not in filename
            and os.sep + "site-packages" + os.sep not in filename)


def format_stack(frame) -> str:
    """One line: the app's frames plus the innermost library frames.

    `traceback.extract_stack` without `capture_locals` reads code objects
    and (cached) source lines only -- never a variable's value.
    """
    summary = traceback.extract_stack(frame)
    last_app = -1
    for i, fs in enumerate(summary):
        if _is_app(fs.filename):
            last_app = i
    # The innermost library frames after the last app frame: the call the
    # app was stuck inside. Without any app frame at all (a stall entirely
    # in a library) the tail is still the most useful part.
    app_part = [fs for fs in summary if _is_app(fs.filename)][-_APP_FRAMES_KEPT:]
    lib_tail = list(summary[last_app + 1:])[-_LIB_FRAMES_KEPT:]
    out = []
    for fs in app_part + lib_tail:
        fn = fs.filename
        if _is_app(fn):
            fn = os.path.relpath(fn, _BACKEND_DIR)
        else:
            # The site-packages prefix is noise; keep from the package down.
            marker = os.sep + "site-packages" + os.sep
            if marker in fn:
                fn = fn.split(marker, 1)[1]
        src = (fs.line or "").strip()
        if len(src) > _SRC_MAX:
            src = src[:_SRC_MAX] + "..."
        out.append(f"{fn}:{fs.lineno} in {fs.name}" + (f": {src}" if src else ""))
    return " | ".join(out) if out else "<no frames>"


def _describe_task(loop) -> str:
    """`task=<name> coro=<qualname>` for the task holding the loop, if any.

    `asyncio.current_task(loop)` reads the per-loop current-task record;
    called from this thread it is a read, nothing more. Any failure here
    must cost the description, never the stack.
    """
    try:
        task = asyncio.current_task(loop)
    except Exception:                                   # noqa: BLE001
        return "task=?"
    if task is None:
        # A callback, not a task (e.g. a transport's data_received), or a
        # stall between tasks.
        return "task=<none: callback>"
    try:
        coro = task.get_coro()
        qual = getattr(coro, "__qualname__", None) or type(coro).__name__
    except Exception:                                   # noqa: BLE001
        qual = "?"
    return f"task={task.get_name()} coro={qual}"


class StallWatchdog:
    def __init__(self, threshold_s: float | None = None,
                 stack_every_s: float | None = None,
                 tick_s: float | None = None) -> None:
        self.threshold = (threshold_s if threshold_s is not None
                          else _env_float("ODDJOB_STALL_LOG_S", 2.0))
        self.stack_every = (stack_every_s if stack_every_s is not None
                            else _env_float("ODDJOB_STALL_STACK_EVERY_S", 30.0))
        # The heartbeat cadence bounds how precisely a stall is measured;
        # a quarter of the threshold, capped at 250 ms, keeps the error
        # well under the threshold and the wakeups at four a second.
        self.tick = tick_s if tick_s is not None else min(0.25, max(0.01, self.threshold / 4))
        self._beat = 0.0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_ident: int | None = None
        self._task: asyncio.Task | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._last_stack_at = -1e18
        # Counters, for tests and for anyone poking at a live process.
        self.stalls = 0
        self.stacks_logged = 0

    @property
    def enabled(self) -> bool:
        return self.threshold > 0

    async def _heartbeat(self) -> None:
        while True:
            self._beat = time.monotonic()
            await asyncio.sleep(self.tick)

    def _watch(self) -> None:
        in_stall = False
        stall_from = 0.0
        logged_stack = False
        desc = ""
        while not self._stop.wait(self.tick):
            beat = self._beat
            now = time.monotonic()
            # The heartbeat is stamped every `tick`, so a healthy loop never
            # reads older than about one tick plus jitter. Measure the stall
            # from the moment the next beat was DUE, not from the last one,
            # so a 2 s threshold means 2 s of real blockage.
            blocked = now - beat - self.tick
            if not in_stall:
                if blocked < self.threshold:
                    continue
                in_stall = True
                stall_from = beat + self.tick
                self.stalls += 1
                logged_stack = False
                desc = _describe_task(self._loop)
                if now - self._last_stack_at >= self.stack_every:
                    try:
                        frame = sys._current_frames().get(self._loop_ident)
                        stack = format_stack(frame) if frame is not None else "<loop thread gone>"
                    except Exception as e:              # noqa: BLE001
                        stack = f"<stack unavailable: {type(e).__name__}>"
                    self._last_stack_at = now
                    logged_stack = True
                    self.stacks_logged += 1
                    log.warning("event loop blocked for %.1fs %s at: %s",
                                now - stall_from, desc, stack)
                continue
            # In a stall: it ends when the loop has stamped a new beat.
            if beat + self.tick > stall_from:
                # The new beat is stamped as soon as the loop runs again,
                # so the stall is from when a beat was due until this one.
                total = beat - stall_from
                log.warning("event loop unblocked after %.1fs %s%s",
                            total, desc,
                            "" if logged_stack
                            else " (stack not logged: rate limit)")
                in_stall = False

    def start(self) -> None:
        """Begin watching the running loop. Idempotent; a no-op when disabled."""
        if not self.enabled:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._loop = asyncio.get_running_loop()
        self._loop_ident = threading.get_ident()
        self._beat = time.monotonic()
        self._stop.clear()
        self._task = self._loop.create_task(self._heartbeat(), name="stallwatch-heartbeat")
        self._thread = threading.Thread(target=self._watch, name="oddjob-stallwatch",
                                        daemon=True)
        self._thread.start()

    async def stop(self) -> None:
        """Stop the thread and the heartbeat. Safe whether or not started."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=2)
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


# One for the process, started and stopped by the lifespan. Always on in
# production (no OTel needed): its cost is a float store four times a
# second and a thread that sleeps.
watchdog = StallWatchdog()
