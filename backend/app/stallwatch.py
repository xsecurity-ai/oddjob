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

What a stall line names (#559). Production's stacks ended in SQLAlchemy,
asyncio or ssl every time, and with several classes called `Worker` the
coroutine name alone did not say whose loop it was. So each line carries:

  * `coro=` the task's coroutine, MODULE-qualified
    (`app.automation.Worker._loop`, not `Worker._loop`);
  * `route=` for a request, the method and the matched route TEMPLATE
    (`GET /api/projects/{code}/targets/{host}`), read from the ASGI scope
    `RouteTag` (below) parks in a contextvar -- never the concrete path,
    which carries target hostnames;
  * `app=` the app's own frames, outermost first, as `module.function`,
    so the line names the code path even when the innermost frames are a
    library's;
  * `gc=` the cyclic-GC collections that overlapped the stall, from
    `gc.callbacks` timing (`GcMonitor`). A full collection holds the GIL,
    so it stops the loop AND this thread: the stack captured afterwards
    shows wherever the allocation that triggered it happened to be --
    which is how a GC pause reads as "stuck in `weakref.ref`" or "stuck
    compiling an IN list". The `gc=` field is what tells the two apart.
"""
from __future__ import annotations

import asyncio
import collections
import contextvars
import gc
import linecache
import logging
import os
import sys
import threading
import time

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


def _is_app_file(filename: str) -> bool:
    return (filename.startswith(_BACKEND_DIR + os.sep)
            and os.sep + ".venv" + os.sep not in filename
            and os.sep + "site-packages" + os.sep not in filename)


def _is_app(filename: str, module: str | None = None) -> bool:
    """Oddjob's own code: by module name first, by file path second.

    The module name is what is reliable in an image (whatever path the
    package is installed at, `app.automation` is `app.automation`); the
    path test keeps a script run from the backend directory -- a test, a
    one-off -- counted as app code, since its module is `__main__`.
    """
    if module and (module == "app" or module.startswith("app.")
                   or module == "oddjob_mcp"):
        return True
    return _is_app_file(filename)


def _module_of(filename: str, module: str | None) -> str:
    """A dotted name for the frame's module, for the compact app path.

    `__main__` (a script) and a missing name are derived from the file's
    path under the backend directory, so a test reads `tests.stallwatchtest`.
    """
    if module and module != "__main__":
        return module
    if _is_app_file(filename):
        rel = os.path.relpath(filename, _BACKEND_DIR)
        return rel.removesuffix(".py").replace(os.sep, ".")
    return os.path.basename(filename).removesuffix(".py") or "?"


#: The most app frames named in the compact `app=` path, innermost kept.
_APP_PATH_KEPT = 12


def _walk(frame) -> list[tuple[str, int, str, str | None]]:
    """(filename, lineno, qualname, module) per frame, OUTERMOST first.

    Reads code objects, line numbers and each frame's `__name__` global --
    the module's own name, never a variable's value. Frame locals are not
    touched.
    """
    out = []
    f = frame
    while f is not None:
        code = f.f_code
        try:
            module = f.f_globals.get("__name__")
        except Exception:                                   # noqa: BLE001
            module = None
        out.append((code.co_filename, f.f_lineno,
                    getattr(code, "co_qualname", code.co_name),
                    module if isinstance(module, str) else None))
        f = f.f_back
    out.reverse()
    return out


def app_path(frame) -> str:
    """`app.a.f > app.b.g > ...`: the app's frames, outermost first.

    Consecutive repeats are collapsed (a recursion is one hop), and only
    the innermost `_APP_PATH_KEPT` are kept, behind a leading `...`.
    """
    hops: list[str] = []
    for fn, _ln, qual, mod in _walk(frame):
        if not _is_app(fn, mod):
            continue
        hop = f"{_module_of(fn, mod)}.{qual}"
        if not hops or hops[-1] != hop:
            hops.append(hop)
    if not hops:
        return "<none>"
    if len(hops) > _APP_PATH_KEPT:
        return "... > " + " > ".join(hops[-_APP_PATH_KEPT:])
    return " > ".join(hops)


def format_stack(frame) -> str:
    """One line: the app's frames plus the innermost library frames.

    Code objects and (cached) source lines only -- never a variable's value.
    """
    summary = _walk(frame)
    last_app = -1
    for i, (fn, _ln, _q, mod) in enumerate(summary):
        if _is_app(fn, mod):
            last_app = i
    # The innermost library frames after the last app frame: the call the
    # app was stuck inside. Without any app frame at all (a stall entirely
    # in a library) the tail is still the most useful part.
    app_part = [fs for fs in summary if _is_app(fs[0], fs[3])][-_APP_FRAMES_KEPT:]
    lib_tail = list(summary[last_app + 1:])[-_LIB_FRAMES_KEPT:]
    out = []
    for fn, lineno, qual, _mod in app_part + lib_tail:
        src = linecache.getline(fn, lineno).strip()
        if _is_app_file(fn):
            fn = os.path.relpath(fn, _BACKEND_DIR)
        else:
            # The site-packages prefix is noise; keep from the package down.
            marker = os.sep + "site-packages" + os.sep
            if marker in fn:
                fn = fn.split(marker, 1)[1]
        if len(src) > _SRC_MAX:
            src = src[:_SRC_MAX] + "..."
        out.append(f"{fn}:{lineno} in {qual}" + (f": {src}" if src else ""))
    return " | ".join(out) if out else "<no frames>"


# --- the route of a request task -------------------------------------------
#
# The ASGI scope of the request the current task is serving, parked by
# `RouteTag`. The scope itself, not a string: the router writes the matched
# route INTO this dict (`scope["route"]`) after the middleware has run, so
# holding the reference is what lets the watchdog read the template later.
_request_scope: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "oddjob_request_scope", default=None)


class RouteTag:
    """Pure ASGI middleware: remember which request this task is serving.

    INNERMOST, so the scope it parks is the very dict the router mutates
    (an outer middleware may copy it -- `ApiSlash` does). One contextvar
    set and reset per request; nothing is read until a stall is logged.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        token = _request_scope.set(scope)
        try:
            await self.app(scope, receive, send)
        finally:
            _request_scope.reset(token)


def _describe_route(task) -> str:
    """` route=GET /api/x/{id}` for a request task, else empty.

    The TEMPLATE only. Before routing (or for a 404) there is no template,
    and the concrete path is NOT a fallback: the UI's own URLs carry target
    hostnames, and this line goes to the container log.
    """
    try:
        scope = task.get_context().get(_request_scope)
    except Exception:                                   # noqa: BLE001
        return ""
    if not isinstance(scope, dict):
        return ""
    try:
        method = scope.get("method") or str(scope.get("type") or "?").upper()
        tmpl = getattr(scope.get("route"), "path", None)
        return f" route={method} {tmpl if isinstance(tmpl, str) else '<unrouted>'}"
    except Exception:                                   # noqa: BLE001
        return " route=?"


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
        qual = _coro_name(task.get_coro())
    except Exception:                                   # noqa: BLE001
        qual = "?"
    return f"task={task.get_name()} coro={qual}{_describe_route(task)}"


def _coro_name(coro) -> str:
    """`app.automation.Worker._loop`: module-qualified, so the several
    classes called `Worker` are told apart."""
    qual = getattr(coro, "__qualname__", None) or type(coro).__name__
    code = getattr(coro, "cr_code", None) or getattr(coro, "gi_code", None)
    if code is None:
        return qual
    frame = getattr(coro, "cr_frame", None) or getattr(coro, "gi_frame", None)
    module = None
    if frame is not None:
        try:
            module = frame.f_globals.get("__name__")
        except Exception:                               # noqa: BLE001
            module = None
    return f"{_module_of(code.co_filename, module if isinstance(module, str) else None)}.{qual}"


class GcMonitor:
    """Times every cyclic-GC collection through `gc.callbacks` (#559).

    Two consumers. The stall watchdog asks which collections overlapped a
    stall (`overlapping`), so a log line can say "this was GC" instead of
    leaving a reader to guess from where the stack happened to land. The
    OTel gauge `oddjob.gc.pause.max` reads the worst single pause since its
    previous read (`take_max`), one series.

    Cost, because the callback runs on EVERY collection -- gen0 ones come
    thousands of times a minute under load: `start` is one clock read and
    two stores; `stop` is one clock read, a little arithmetic and, only for
    a pause of at least `NOTE_S`, one tuple appended to a bounded deque.
    Nothing allocates per collection otherwise.

    Must never raise: an exception from a gc callback is reported through
    `sys.unraisablehook` on every collection, and that would be the loudest
    thing in the log. Both phases are wrapped.
    """

    #: Collections at least this long are kept for stall attribution. A
    #: gen0 pass is tens of microseconds; anything that matters to a 1 s
    #: stall is far above this, and the cut keeps the deque for those.
    NOTE_S = 0.005
    #: How many noted collections are remembered. A stall is attributed
    #: from these, so it only needs to reach back one stall's length.
    KEPT = 256

    def __init__(self) -> None:
        self._t0 = 0.0
        self._gen = -1
        self._tid = 0
        self.collections = 0
        self.total_s = 0.0
        self.max_s = 0.0                       # worst ever, for a person
        self._max_since_read = 0.0             # worst since the gauge read
        self.recent: collections.deque = collections.deque(maxlen=self.KEPT)
        self._installed = False

    def _callback(self, phase: str, info: dict) -> None:
        try:
            if phase == "start":
                self._t0 = time.monotonic()
                self._gen = info["generation"]
                # WHICH thread triggered it: a collection runs on whatever
                # thread's allocation tipped the threshold -- often an
                # `asyncio.to_thread` parse, not the loop -- and holds the
                # GIL throughout, so the loop stops either way. One C call.
                self._tid = threading.get_ident()
                return
            t0 = self._t0
            if not t0:
                return                          # installed mid-collection
            end = time.monotonic()
            self._t0 = 0.0
            d = end - t0
            self.collections += 1
            self.total_s += d
            if d > self._max_since_read:
                self._max_since_read = d
                if d > self.max_s:
                    self.max_s = d
            if d >= self.NOTE_S:
                # The NAME now, only for a noted pause (rare): a pool
                # thread may have exited by the time a stall is logged.
                self.recent.append((t0, end, self._gen, self._tid,
                                    threading.current_thread().name))
        except Exception:                               # noqa: BLE001
            pass

    def install(self) -> None:
        """Start timing collections. Idempotent."""
        if not self._installed:
            gc.callbacks.append(self._callback)
            self._installed = True

    def uninstall(self) -> None:
        if self._installed:
            try:
                gc.callbacks.remove(self._callback)
            except ValueError:
                pass
            self._installed = False

    @property
    def installed(self) -> bool:
        return self._installed

    def take_max(self) -> float:
        """The worst single pause since the previous call, then reset."""
        m, self._max_since_read = self._max_since_read, 0.0
        return m

    def overlapping(self, t0: float, t1: float) -> tuple[int, float, float, int, tuple]:
        """(collections, seconds of GC, longest, its generation, (ident, name)
        of the thread that triggered it) for the noted collections in [t0, t1].

        Only noted collections (>= NOTE_S) are counted; the small ones are
        noise next to a stall. `list()` of a deque is one C call under the
        GIL, so it cannot interleave with an append from the loop thread.
        """
        n, total, worst, wgen, wtid = 0, 0.0, 0.0, -1, (0, "?")
        try:
            events = list(self.recent)
        except Exception:                               # noqa: BLE001
            return 0, 0.0, 0.0, -1, (0, "?")
        for a, b, gen, tid, tname in events:
            ov = min(b, t1) - max(a, t0)
            if ov <= 0:
                continue
            n += 1
            total += ov
            if b - a > worst:
                worst, wgen, wtid = b - a, gen, (tid, tname)
        return n, total, worst, wgen, wtid


def _thread_name(ident: int, loop_ident: int | None = None) -> str:
    """A thread's name for the log; `loop` for the event loop's own."""
    if loop_ident is not None and ident == loop_ident:
        return "loop"
    t = threading._active.get(ident)                   # noqa: SLF001
    return t.name if t is not None else f"thread-{ident}"


def describe_gc(mon: GcMonitor, t0: float, t1: float,
                loop_ident: int | None = None) -> str:
    """` gc=none` or
    ` gc=2 collection(s) 1.05s (longest gen2 1.02s on asyncio_0)`."""
    if not mon.installed:
        return " gc=?"
    n, total, worst, gen, (tid, tname) = mon.overlapping(t0, t1)
    if not n:
        return " gc=none"
    who = "loop" if loop_ident is not None and tid == loop_ident else tname
    return (f" gc={n} collection(s) {total:.2f}s"
            f" (longest gen{gen} {worst:.2f}s on {who})")


# Where an idle thread parks: its innermost Python frame is one of these.
# A pool worker waiting for work sits in `_worker` (the queue get is C), an
# exporter or a timer in `Event.wait`/`Condition.wait`. Such a thread is
# counted, not listed: what matters is the one that was RUNNING.
_IDLE_FRAMES = frozenset({
    ("thread.py", "_worker"), ("threading.py", "wait"),
    ("threading.py", "_wait_for_tstate_lock"), ("queue.py", "get"),
    ("selectors.py", "select"), ("threading.py", "_bootstrap_inner"),
})
_THREAD_FRAMES_KEPT = 3


def describe_threads(frames: dict, skip: set[int], loop_ident: int | None) -> str:
    """` threads=[name: a > b > c; ...] +N idle` for the OTHER threads.

    When the loop's own frame is parked at an arbitrary point -- a callback,
    an `ssl` read, `run_until_complete` -- the GIL was most likely held
    elsewhere: a C call or a GC collection on a worker thread. This names
    what each busy thread was running at the moment the stall was seen.
    Code locations only, like the stack.
    """
    busy, idle = [], 0
    for ident, f in frames.items():
        if ident in skip or ident == loop_ident:
            continue
        try:
            walk = _walk(f)
        except Exception:                               # noqa: BLE001
            continue
        if not walk:
            continue
        fn, _ln, qual, _m = walk[-1]
        if (os.path.basename(fn), qual.rsplit(".", 1)[-1]) in _IDLE_FRAMES:
            idle += 1
            continue
        hops = []
        for fn, ln, qual, _mod in walk[-_THREAD_FRAMES_KEPT:]:
            short = (os.path.relpath(fn, _BACKEND_DIR) if _is_app_file(fn)
                     else os.path.basename(fn))
            hops.append(f"{short}:{ln} in {qual}")
        busy.append(f"{_thread_name(ident)}: {' > '.join(hops)}")
    if not busy and not idle:
        return ""
    return f" threads=[{'; '.join(busy)}]" + (f" +{idle} idle" if idle else "")


#: One for the process: its callback is installed by the watchdog's start()
#: and read by the stall lines and by the OTel gauge in app/metrics.py.
gc_monitor = GcMonitor()


class StallWatchdog:
    def __init__(self, threshold_s: float | None = None,
                 stack_every_s: float | None = None,
                 tick_s: float | None = None,
                 gc_mon: GcMonitor | None = None) -> None:
        self.gc = gc_mon if gc_mon is not None else gc_monitor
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
        self.last_stall_at: float | None = None      # time.time()
        #: The worst lateness seen in each of the last 60 minutes.
        self._minutes: collections.deque[tuple[int, float]] = (
            collections.deque(maxlen=60))
        self.stacks_logged = 0

    @property
    def enabled(self) -> bool:
        return self.threshold > 0

    async def _heartbeat(self) -> None:
        while True:
            asked = self._beat = time.monotonic()
            await asyncio.sleep(self.tick)
            self._late(time.monotonic() - asked - self.tick)

    def _late(self, seconds: float) -> None:
        minute, late = int(time.monotonic() // 60), max(0.0, seconds)
        if self._minutes and self._minutes[-1][0] == minute:
            late = max(late, self._minutes.pop()[1])
        self._minutes.append((minute, late))

    def lag(self) -> dict:
        """How late the loop has been waking, worst first. For the health page."""
        now = int(time.monotonic() // 60)

        def worst(minutes: int) -> float | None:
            seen = [v for m, v in self._minutes if m > now - minutes]
            return round(max(seen) * 1000, 1) if seen else None
        return {"max_5m_ms": worst(5), "max_1h_ms": worst(60),
                "stalls": self.stalls, "stall_seconds": self.threshold,
                "last_stall_at": self.last_stall_at}

    def _watch(self) -> None:
        in_stall = False
        stall_from = 0.0
        gc_from = 0.0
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
                # GC is attributed from the last beat, not from when the
                # next was due: a collection that started in that first
                # tick is part of the same stop.
                gc_from = beat
                self.stalls += 1
                self.last_stall_at = time.time()
                logged_stack = False
                desc = _describe_task(self._loop)
                if now - self._last_stack_at >= self.stack_every:
                    frame = None
                    others = ""
                    try:
                        frames = sys._current_frames()
                        frame = frames.get(self._loop_ident)
                        others = describe_threads(
                            frames, {threading.get_ident()}, self._loop_ident)
                        frames = None
                        stack = format_stack(frame) if frame is not None else "<loop thread gone>"
                    except Exception as e:              # noqa: BLE001
                        stack = f"<stack unavailable: {type(e).__name__}>"
                    try:
                        where = app_path(frame) if frame is not None else "<none>"
                    except Exception as e:              # noqa: BLE001
                        where = f"<unavailable: {type(e).__name__}>"
                    # Not held past the log line: a frame keeps its whole
                    # chain (and every local in it) alive.
                    frame = None
                    self._last_stack_at = now
                    logged_stack = True
                    self.stacks_logged += 1
                    log.warning("event loop blocked for %.1fs %s app=%s%s%s at: %s",
                                now - stall_from, desc, where,
                                describe_gc(self.gc, gc_from, now, self._loop_ident),
                                others, stack)
                continue
            # In a stall: it ends when the loop has stamped a new beat.
            if beat + self.tick > stall_from:
                # The new beat is stamped as soon as the loop runs again,
                # so the stall is from when a beat was due until this one.
                total = beat - stall_from
                log.warning("event loop unblocked after %.1fs %s%s%s",
                            total, desc, describe_gc(self.gc, gc_from, beat, self._loop_ident),
                            "" if logged_stack
                            else " (stack not logged: rate limit)")
                in_stall = False

    def start(self) -> None:
        """Begin watching the running loop. Idempotent; a no-op when disabled."""
        # GC timing first and regardless of the threshold: the OTel gauge
        # reads it too, and it costs nothing between collections.
        self.gc.install()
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
