"""OpenTelemetry metrics, off unless an OTLP endpoint is configured.

The sibling of `app/tracing.py`. Tracing answers "what did this one slow
request do"; metrics answer "how is the service doing right now" -- the
rates, latencies and saturation you put on a dashboard and alert on. Both
are gated on the same OTEL_EXPORTER_OTLP_ENDPOINT and share the tracing
extra, so an install that wants neither pays for neither and one that sets
the endpoint gets both at once.

What this exports when enabled:

  http.server.*      Request duration, active requests and sizes, emitted
                     by the same FastAPIInstrumentor that tracing attaches
                     -- so the RED metrics (rate, errors, duration) need no
                     code here beyond setting a meter provider before that
                     instrumentor runs. setup_metrics MUST therefore be
                     called before setup_tracing.
  system.* /         Process and host CPU, memory, GC and disk/network IO,
  process.runtime.*  from SystemMetricsInstrumentor (psutil). The host
                     `system.*` figures read through /proc and so describe
                     the box, not the cgroup; the `process.runtime.*` ones
                     are this process and are the honest ones under a
                     container limit. Both are exported; a dashboard picks.
  oddjob.event_loop  The lag gauge below. This is the one that is bespoke
  .lag[.max]         and the one that matters most here: a single-worker
                     uvicorn freezes the WHOLE app when any coroutine blocks
                     the loop (a heavy import throwing per-row exceptions
                     did exactly that, at 100% CPU, and nothing but this
                     gauge would have named it), so the time the loop spends
                     unable to run ready callbacks is the saturation signal
                     for this architecture.

Same failure rule as tracing: an unreachable collector costs metrics, not
requests. The reader's export errors are swallowed and a missing optional
dependency downgrades to a warning rather than refusing to boot.
"""
from __future__ import annotations

import asyncio
import logging
import os

log = logging.getLogger(__name__)

# The same standard variable tracing gates on -- one switch turns on both,
# because an operator who wants traces and not metrics (or the reverse) is
# the rare case and splitting the switch is a second thing to get wrong.
ENDPOINT = (os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()

# How often the lag monitor probes the loop. 250 ms is frequent enough to
# catch a stall that would make the UI feel laggy, and 4 wakeups a second is
# nothing. Overridable for a test that wants it fast.
_LAG_INTERVAL_S = float(os.environ.get("ODDJOB_EVENT_LOOP_LAG_INTERVAL_S", "0.25"))


class EventLoopLagMonitor:
    """Measures how far behind schedule the event loop is running.

    The method is the standard one: note the time, ask the loop to wake us
    after a known delay, and on waking see how much longer than that delay
    actually passed. That excess is time the loop could not get to this
    callback -- because something else was holding it -- and it is exactly
    the stall a blocked coroutine inflicts on every other request.

    Nil-safe and self-contained: with no running loop (a unit test that
    never starts the monitor) the gauge reads zero rather than raising.
    """

    def __init__(self, interval_s: float = _LAG_INTERVAL_S) -> None:
        self._interval = interval_s
        self._task: asyncio.Task | None = None
        self._last_s = 0.0
        # The worst lag seen since the gauge was last read. Reset on read so
        # each export reports the worst stall in that window, not an average
        # that would hide a brief total freeze among healthy samples.
        self._max_since_read = 0.0

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            start = loop.time()
            try:
                await asyncio.sleep(self._interval)
            except asyncio.CancelledError:
                raise
            # Elapsed beyond the sleep we asked for is the lag. A tiny always-
            # positive scheduling jitter is normal; a large value is a stall.
            lag = max(0.0, (loop.time() - start) - self._interval)
            self._last_s = lag
            if lag > self._max_since_read:
                self._max_since_read = lag

    def start(self) -> None:
        """Begin probing. Idempotent; needs a running loop."""
        if self._task is not None and not self._task.done():
            return
        self._task = asyncio.get_running_loop().create_task(self._run())

    async def stop(self) -> None:
        """Stop probing and wait for the task to unwind. Idempotent."""
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    def last(self) -> float:
        return self._last_s

    def take_max(self) -> float:
        """The worst lag since the previous call, then reset the window."""
        m, self._max_since_read = self._max_since_read, 0.0
        return m


# One monitor for the process. The gauge callbacks below read it, and the
# lifespan starts and stops it -- but only when metrics are enabled, so an
# untraced install does not even run the probe.
lag_monitor = EventLoopLagMonitor()

_enabled = False


def setup_metrics(app) -> bool:
    """Install the meter provider and instrumentors; return whether enabled.

    Call BEFORE setup_tracing: FastAPIInstrumentor reads the global meter
    provider when it attaches, so the provider has to exist first for the
    http.server.* metrics to flow.
    """
    global _enabled
    if not ENDPOINT:
        return False

    try:
        from opentelemetry import metrics
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import (
            OTLPMetricExporter,
        )
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.sdk.resources import Resource
    except ImportError:
        log.warning(
            "OTEL_EXPORTER_OTLP_ENDPOINT is set but the tracing extra is not "
            "installed; run `uv sync --extra tracing`. Continuing without metrics."
        )
        return False

    # Resource.create() merges OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES
    # from the environment; the default here only names a service for the
    # deployment that sets neither, matching tracing.py exactly so traces and
    # metrics land under the same service.
    resource = Resource.create(
        {"service.name": os.environ.get("OTEL_SERVICE_NAME", "oddjob")}
    )
    reader = PeriodicExportingMetricReader(OTLPMetricExporter())
    provider = MeterProvider(resource=resource, metric_readers=[reader])
    metrics.set_meter_provider(provider)

    # Process/host CPU, memory, GC and IO. Optional: a deployment can leave
    # the system-metrics package out and keep the HTTP and loop metrics.
    try:
        from opentelemetry.instrumentation.system_metrics import (
            SystemMetricsInstrumentor,
        )

        SystemMetricsInstrumentor().instrument()
    except ImportError:
        log.info(
            "system-metrics instrumentation not installed; CPU/memory/IO "
            "metrics are off. HTTP and event-loop metrics are unaffected."
        )
    except Exception as e:                                       # noqa: BLE001
        # Instrumenting twice (a test that re-runs setup) raises rather than
        # no-ops; that is not a reason to fail startup.
        log.info("system metrics not instrumented: %s", e)

    meter = metrics.get_meter("oddjob.runtime")

    def _observe_last(_options):
        from opentelemetry.metrics import Observation

        return [Observation(lag_monitor.last())]

    def _observe_max(_options):
        from opentelemetry.metrics import Observation

        return [Observation(lag_monitor.take_max())]

    # Two gauges, deliberately. `.lag` is the instantaneous read -- fine for a
    # graph. `.lag.max` is the worst value since the last export and is the
    # one to alert on, because a loop that freezes for two seconds once a
    # minute averages out to healthy while making the app feel broken.
    meter.create_observable_gauge(
        "oddjob.event_loop.lag",
        callbacks=[_observe_last],
        unit="s",
        description="Event-loop scheduling lag, last sample.",
    )
    meter.create_observable_gauge(
        "oddjob.event_loop.lag.max",
        callbacks=[_observe_max],
        unit="s",
        description="Worst event-loop lag since the previous export.",
    )

    _enabled = True
    log.info("metrics enabled, exporting to %s", ENDPOINT)
    return True


def start_runtime_monitors() -> None:
    """Start the event-loop lag probe, if metrics are enabled. Needs a loop."""
    if _enabled:
        lag_monitor.start()


async def stop_runtime_monitors() -> None:
    """Stop the event-loop lag probe. Safe whether or not it was started."""
    await lag_monitor.stop()
