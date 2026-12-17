"""The metrics layer: inert by default, a graceful degrade when the tracing
extra is absent, and an event-loop lag probe that actually catches a stalled
loop.

No server and no collector. `setup_metrics` is driven directly, and the lag
monitor is driven against a loop we deliberately block with a blocking
`time.sleep` -- which is the only honest way to assert it reports the stall
rather than averaging it away. The block is the whole reason the gauge
exists: a single-worker uvicorn freezes for every client when one coroutine
holds the loop, and nothing else in the stack would name that.

The tracing extra (the OTel SDK and exporters) is optional and usually not
installed in the test environment, so the "enabled" case is gated on whether
it imports -- present, an endpoint enables metrics; absent, an endpoint must
degrade to disabled rather than raising.
"""
import asyncio
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import app.metrics as M  # noqa: E402

passed = 0


def check(label, cond, got=None):
    global passed
    if not cond:
        raise AssertionError(f"{label}: {got!r}")
    passed += 1
    print(f"  PASS  {label}" + (f"  {got}" if got is not None else ""), flush=True)


# --- inert by default -------------------------------------------------
# The suite runs with no OTEL_EXPORTER_OTLP_ENDPOINT, so the gate is shut and
# an install that wants none of this pays nothing.
check("ENDPOINT gate is empty in a plain install", M.ENDPOINT == "", M.ENDPOINT)
check("setup_metrics returns False with no endpoint", M.setup_metrics(None) is False)
check("nothing is marked enabled", M._enabled is False)

# The lifespan calls these unconditionally, possibly before a loop exists and
# whether or not metrics are on; neither may raise.
M.start_runtime_monitors()
asyncio.run(M.stop_runtime_monitors())
check("start/stop_runtime_monitors are safe while disabled", True)


# --- endpoint set: enable if the extra is present, degrade if not -----
# ENDPOINT is read at import; flip the module global to stand in for an
# operator having set it, then drive setup_metrics directly.
M.ENDPOINT = "http://127.0.0.1:4318"
try:
    import opentelemetry.sdk.metrics  # noqa: F401

    _extra = True
except ImportError:
    _extra = False

_enabled = M.setup_metrics(None)
if _extra:
    check("with the extra and an endpoint, metrics enable", _enabled is True)
    check("...and the provider is marked enabled", M._enabled is True)
else:
    # The point of the import guard: a missing optional dependency is a
    # warning and a False return, never an exception that fails the boot.
    check("without the extra, an endpoint degrades to disabled, not a crash",
          _enabled is False)

# Leave the module as a plain install found it, so the monitor cases below
# read against clean globals.
M.ENDPOINT = ""
M._enabled = False


# --- the event-loop lag monitor, the bespoke signal -------------------
async def _monitor_cases():
    mon = M.EventLoopLagMonitor(interval_s=0.02)
    mon.start()
    await asyncio.sleep(0.12)                      # a healthy stretch
    healthy = mon.take_max()
    check("a healthy loop reports small lag", healthy < 0.2, f"{healthy * 1000:.1f}ms")
    check("take_max resets its window", mon.take_max() < healthy + 0.05)

    time.sleep(0.5)                                # BLOCK the loop, 500 ms
    await asyncio.sleep(0.03)
    stalled = mon.take_max()
    check("a 500ms block is reported as lag", stalled > 0.35, f"{stalled * 1000:.1f}ms")
    check("...and dwarfs the healthy window", stalled > healthy * 3,
          f"{stalled * 1000:.1f}ms vs {healthy * 1000:.1f}ms")
    check("last() carries a sample", mon.last() >= 0.0)

    await mon.stop()
    await mon.stop()                               # idempotent
    check("stop() is idempotent", True)

    mon.start()                                    # restart after stop
    await asyncio.sleep(0.03)
    await mon.stop()
    check("the monitor restarts cleanly after a stop", True)


asyncio.run(_monitor_cases())

print(f"\n{passed} passed, 0 failed")
