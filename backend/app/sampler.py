"""A stack sampler for the running server, for finding what is slow.

Oddjob runs as ONE process: the API and every background loop share an
event loop, so anything that holds the CPU slows every request. The
audit trail times requests but sees nothing of the loops, and the
production image can neither be ptraced nor have a profiler installed
in it. So the process samples itself.

A thread wakes every `interval` seconds, reads `sys._current_frames()`
and counts each thread's stack, keeping the frames under `app/` (and
the innermost frame, wherever it is). Read-only: it changes nothing and
holds the GIL only for the instant of each read. One at a time, and
bounded to 120 seconds.
"""
from __future__ import annotations

import collections
import sys
import threading
import time
import traceback

_lock = threading.Lock()
MAX_SECONDS = 120


def _key(frame) -> tuple[str, str]:
    st = traceback.extract_stack(frame)
    app = [f"{f.filename.rsplit('/app/', 1)[-1]}:{f.name}:{f.lineno}"
           for f in st if "/app/" in f.filename and "site-packages" not in f.filename]
    leaf = st[-1] if st else None
    where = f"{leaf.filename.rsplit('/', 1)[-1]}:{leaf.name}" if leaf else "?"
    return " < ".join(reversed(app[-6:])) or "(no app frame)", where


def sample(seconds: float, interval: float = 0.01, top: int = 40) -> dict:
    """Blocking; run it in a thread. -> counts of the hottest stacks."""
    if not _lock.acquire(blocking=False):
        raise RuntimeError("a profile is already running")
    try:
        seconds = max(1.0, min(float(seconds), MAX_SECONDS))
        me = threading.get_ident()
        names = {t.ident: t.name for t in threading.enumerate()}
        stacks: collections.Counter = collections.Counter()
        funcs: collections.Counter = collections.Counter()
        n = busy = 0
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for tid, frame in sys._current_frames().items():
                if tid == me:
                    continue
                path, leaf = _key(frame)
                # The loop thread parked in select/epoll is idle, not work.
                idle = leaf.endswith(("select", "poll", "_run_once")) and path == "(no app frame)"
                if not idle:
                    stacks[(names.get(tid, str(tid)), path, leaf)] += 1
                    for part in set(path.split(" < ")):
                        funcs[part.rsplit(":", 1)[0]] += 1
                    busy += 1
            n += 1
            time.sleep(interval)
        return {
            "seconds": seconds, "samples": n, "busy_samples": busy,
            "note": "counts are samples; samples/seconds*interval ~ share of time",
            "functions": [{"n": c, "function": f} for f, c in funcs.most_common(top)],
            "stacks": [{"n": c, "thread": t, "stack": p, "leaf": lf}
                       for (t, p, lf), c in stacks.most_common(top)],
        }
    finally:
        _lock.release()
