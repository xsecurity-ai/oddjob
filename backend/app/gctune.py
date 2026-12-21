"""Cyclic-GC tuning for the one-process server, off unless asked for (#559).

Oddjob is one uvicorn worker on one event loop, and a full (generation 2)
collection holds the GIL for as long as it walks every tracked container
in the process. On a production heap -- the ORM's metadata, every route
and pydantic model, and the long-lived caches (dossiers, exposure, web
observations) -- that walk is the remaining event-loop stall once the big
parses were sliced: the loop simply stops, for every request at once.

Two knobs, each behind its own environment switch, both defaulting to the
interpreter's own behaviour so an upgrade changes nothing until somebody
turns one on:

  ODDJOB_GC_FREEZE=1
      At the end of startup (imports done, routes built, workers started):
      `gc.collect()` then `gc.freeze()`. Everything alive then moves to the
      permanent generation and is never walked again by a collection. The
      collect first is deliberate: freezing garbage would keep it for the
      life of the process. Objects frozen and later released are still
      freed by reference counting; only a frozen REFERENCE CYCLE that later
      becomes garbage stays until exit, which is why this freezes once, at
      startup, and not periodically over live work.

  ODDJOB_GC_FREEZE_AFTER_S=600
      With ODDJOB_GC_FREEZE=1 only: ONE more collect-and-freeze this many
      seconds after startup, once the long-lived caches (web observations,
      dossiers, the exposure ranking) have been built by the first worker
      cycles. Measured on the production interpreter (3.14.8) it bought
      nothing beyond the startup freeze, because the caches are rebuilt
      continuously; on 3.13 it halved the worst pause. The cost is the
      caveat above, once: a reference cycle alive at that moment that later
      becomes garbage is kept until exit. Unset or 0: no second freeze.

  ODDJOB_GC_THRESHOLD=50000,20,20
      `gc.set_threshold(...)`: one to three integers, as the call takes
      them. A larger first threshold means far fewer young collections and
      therefore fewer chances for a full one to be due; it also means more
      garbage held between collections. Empty (the default) leaves the
      interpreter's thresholds alone. Measured, this made the worst pause
      WORSE (fewer but larger collections). On a 3.14 build with the
      incremental collector (e.g. 3.14.4) the third value is ignored and
      reads back as 0; the pinned production image (3.14.8) has the classic
      three-generation collector, where all three apply.

How much either buys is measured, not assumed: `tests/gcbench.py` builds a
synthetic heap of the production shape and reports the worst GC pause and
the worst event-loop lag with each setting. The numbers are in
`docs/observability.md`.
"""
from __future__ import annotations

import gc
import logging
import os

log = logging.getLogger("oddjob.gctune")


def _truthy(raw: str | None) -> bool:
    return (raw or "").strip().lower() in ("1", "true", "yes", "on")


def parse_threshold(raw: str | None) -> tuple[int, ...] | None:
    """`"50000,20,20"` -> (50000, 20, 20); empty or invalid -> None.

    Invalid is warned about and ignored: a typo in a tuning knob must not
    stop the server, and must not half-apply either.
    """
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        vals = tuple(int(p) for p in raw.replace(" ", "").split(",") if p != "")
    except ValueError:
        vals = ()
    if not 1 <= len(vals) <= 3 or any(v < 0 for v in vals) or vals[0] == 0:
        # A first threshold of 0 DISABLES automatic collection outright,
        # which is a different decision from tuning it; not taken here.
        log.warning("ODDJOB_GC_THRESHOLD=%r is not 1-3 positive integers; "
                    "leaving the interpreter's thresholds %s", raw, gc.get_threshold())
        return None
    return vals


def apply_threshold(env=os.environ) -> tuple[int, ...] | None:
    """Set the thresholds if `ODDJOB_GC_THRESHOLD` asks; return what was set."""
    vals = parse_threshold(env.get("ODDJOB_GC_THRESHOLD"))
    if vals is None:
        return None
    gc.set_threshold(*vals)
    return gc.get_threshold()


def warm_freeze_delay(env=os.environ) -> float | None:
    """Seconds until the warm-up freeze, or None when there is none."""
    if not _truthy(env.get("ODDJOB_GC_FREEZE")):
        return None
    raw = (env.get("ODDJOB_GC_FREEZE_AFTER_S") or "").strip()
    try:
        delay = float(raw) if raw else 0.0
    except ValueError:
        log.warning("ODDJOB_GC_FREEZE_AFTER_S=%r is not a number; no warm-up freeze", raw)
        return None
    return delay if delay > 0 else None


async def freeze_after(delay: float) -> None:
    """Sleep `delay`, then collect once and freeze what is alive (warm-up)."""
    import asyncio

    await asyncio.sleep(delay)
    gc.collect()
    gc.freeze()
    print(f"gc.freeze() after warm-up: {gc.get_freeze_count()} objects now in the "
          f"permanent generation (ODDJOB_GC_FREEZE_AFTER_S={delay:g})")


def freeze_after_startup(env=os.environ) -> int | None:
    """Collect, then freeze, if `ODDJOB_GC_FREEZE` asks; return the count frozen."""
    if not _truthy(env.get("ODDJOB_GC_FREEZE")):
        return None
    gc.collect()
    gc.freeze()
    return gc.get_freeze_count()
