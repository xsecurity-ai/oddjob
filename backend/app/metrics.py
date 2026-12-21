"""OpenTelemetry metrics, off unless an OTLP endpoint is configured.

The sibling of `app/tracing.py`. Tracing answers "what did this one slow
request do"; metrics answer "how is the service doing right now" -- the
rates, latencies and saturation you put on a dashboard and alert on. Both
are gated on the same OTEL_EXPORTER_OTLP_ENDPOINT and share the tracing
extra, so an install that wants neither pays for neither and one that sets
the endpoint gets both at once -- unless it turns one back off with the
standard OTEL_TRACES_EXPORTER=none / OTEL_METRICS_EXPORTER=none.

ODDJOB_OTEL_METRICS_PROFILE picks how much: `full` (default) exports every
instrument at the SDK's default aggregation; `lean` is an allowlist sized
for a backend with an active-series cap and no collector in front of it to
relabel -- see build_views().

What this exports when enabled:

  http.server.*      Request duration, active requests and sizes, emitted
                     by the FastAPIInstrumentor that tracing.setup_tracing
                     attaches whenever EITHER signal is on -- so the RED
                     metrics (rate, errors, duration) need no code here
                     beyond setting a meter provider before that
                     instrumentor runs. setup_metrics MUST therefore be
                     called before setup_tracing, and its result passed in.
  system.* /         Process and host CPU, memory, GC and disk/network IO,
  process.runtime.*  from SystemMetricsInstrumentor (psutil). The host
                     `system.*` figures read through /proc and so describe
                     the box, not the cgroup; the `process.runtime.*` ones
                     are this process and are the honest ones under a
                     container limit. Both are exported; a dashboard picks.
                     The lean profile keeps only a fixed process set.
  oddjob.db.pool.*   SQLAlchemy pool: checked out, size, overflow.
  oddjob.ghost_tasks Ghost tasks queued / claimed / running, sampled once
                     per export interval by an indexed COUNT.
  oddjob.gc.pause    The longest single cyclic-GC collection since the
  .max               previous export, timed by app/stallwatch.GcMonitor
                     through gc.callbacks (#559). Read beside lag.max: a
                     lag spike with a matching pause is the collector.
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

# The same standard variable tracing gates on: the endpoint is the master
# switch, and setting it turns on both signals. Each signal can then be
# turned back OFF on its own with the standard OTel variable for it --
# OTEL_METRICS_EXPORTER=none here, OTEL_TRACES_EXPORTER=none in tracing.py --
# which is the spelling every OTel SDK and operator already knows. The case
# that needs it is real: a deployment shipping to a backend that should see
# service health but not per-request spans (span attributes describe what
# was asked of the app, which is engagement-shaped data).
ENDPOINT = (os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()


def exporter_disabled(var: str) -> bool:
    """True when the standard OTEL_<SIGNAL>_EXPORTER variable says `none`.

    Read at call time, not import, so a test can flip it. Any other value
    (`otlp`, unset) leaves the signal on: this module only ever exports
    OTLP, so there is no second exporter for the variable to select.
    """
    return (os.environ.get(var) or "").strip().lower() == "none"


# Which metric set to export. `full` (the default, and what a test box
# wants) is every instrument at the SDK's default aggregation. `lean` bounds
# cardinality AT THE SOURCE for a backend with an active-series budget,
# where nothing sits between the app and the backend to relabel or drop:
# an allowlist of instruments, a four-bucket latency histogram, no size
# histograms, and a small fixed process-metrics set. See build_views().
PROFILES = ("full", "lean")


def profile() -> str:
    raw = (os.environ.get("ODDJOB_OTEL_METRICS_PROFILE") or "full").strip().lower()
    if raw not in PROFILES:
        # Unknown is treated as full, loudly: a typo must not silently pick
        # the profile that ships MORE series than the operator asked for --
        # but it also must not refuse to boot over a telemetry setting.
        log.warning("ODDJOB_OTEL_METRICS_PROFILE=%r is not one of %s; using full",
                    raw, "/".join(PROFILES))
        return "full"
    return raw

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

# --- views: what each profile exports, and the labels it may carry ------
#
# Labels an http.server.* / http.client.* data point may keep. An allowlist,
# not a blocklist, because the instrumentors' attribute sets change between
# releases and semantic-convention modes, and a new attribute should arrive
# DROPPED rather than exported. Two things in particular never become a
# label:
#
#   raw host      http.host / server.address / net.host.name are whatever
#                 Host header (or, client-side, whatever upstream) the
#                 request named. Unbounded, and client-side it is an
#                 engagement target's hostname.
#   raw path      http.target on a METRIC is set by the ASGI instrumentor
#                 only from the matched route's TEMPLATE
#                 (/api/projects/{code}/...), never the concrete path, and an
#                 unmatched path (a 404) gets no http.target at all. The
#                 concrete path would carry hostnames -- the UI's own URLs
#                 are /projects/<code>/targets/<host>. The allowlist keeps
#                 http.target/http.route only because of that guarantee, and
#                 the lean-profile test asserts it with a hostname in the path.
_HTTP_SERVER_LABELS = frozenset({
    # old (default) semantic conventions
    "http.method", "http.status_code", "http.target",
    # new (OTEL_SEMCONV_STABILITY_OPT_IN=http) semantic conventions
    "http.request.method", "http.response.status_code", "http.route", "error.type",
})
# The active-requests up/down counter: method only. Its default label set is
# host/scheme/flavor/server-name, every one of which is either constant or
# the raw Host header.
_HTTP_ACTIVE_LABELS = frozenset({"http.method", "http.request.method"})
# Outbound calls: never the upstream's address (that is a target's name).
_HTTP_CLIENT_LABELS = frozenset({
    "http.method", "http.status_code",
    "http.request.method", "http.response.status_code", "error.type",
})

_HTTP_SERVER_DURATIONS = ("http.server.duration", "http.server.request.duration")
_HTTP_SERVER_SIZES = (
    "http.server.request.size", "http.server.response.size",
    "http.server.request.body.size", "http.server.response.body.size",
)
_HTTP_CLIENT_DURATIONS = ("http.client.duration", "http.client.request.duration")

# Lean latency buckets: three boundaries = four buckets, plus _count and _sum
# -> six series per (route, method, status). Chosen to answer the questions
# a dashboard and an alert actually ask -- "fast", "noticeable", "slow",
# "broken" -- not to draw a smooth percentile curve. The old-convention
# duration is in milliseconds and the new one in seconds, hence two sets.
LEAN_BUCKETS_MS = (250.0, 1000.0, 5000.0)
LEAN_BUCKETS_S = (0.25, 1.0, 5.0)

# The lean process-metrics set handed to SystemMetricsInstrumentor: memory,
# CPU, GC, fds and threads for THIS process. No system.* at all -- per-CPU,
# per-disk and per-interface host series are most of the instrumentor's
# output and describe the box, not the app (and under a container limit,
# the wrong box).
LEAN_SYSTEM_CONFIG: dict[str, list[str] | None] = {
    "process.memory.usage": None,                # RSS
    "process.cpu.time": ["user", "system"],
    "cpython.gc.collections": None,              # one series per generation
    "process.open_file_descriptor.count": None,
    "process.thread.count": None,
}

# Instruments this module creates itself, kept in lean.
_ODDJOB_GAUGES = (
    "oddjob.event_loop.lag",
    "oddjob.event_loop.lag.max",
    "oddjob.gc.pause.max",
    "oddjob.db.pool.checked_out",
    "oddjob.db.pool.size",
    "oddjob.db.pool.overflow",
    "oddjob.ghost_tasks",
)


def build_views(which: str) -> list:
    """The SDK Views for a profile. Imports the SDK, so call only when enabled."""
    from opentelemetry.sdk.metrics.view import (
        DropAggregation,
        ExplicitBucketHistogramAggregation,
        View,
    )

    # Label hygiene, in BOTH profiles: the host/path rules above are about
    # what may leave the process at all, not about series budget.
    # In lean the in-flight count is one unlabelled series: concurrency is
    # the question, and per-method splits of it are not worth the budget.
    views = [View(instrument_name="http.server.active_requests",
                  attribute_keys=set() if which == "lean" else set(_HTTP_ACTIVE_LABELS))]
    if which != "lean":
        views += [View(instrument_name=n, attribute_keys=set(_HTTP_SERVER_LABELS))
                  for n in (*_HTTP_SERVER_DURATIONS, *_HTTP_SERVER_SIZES)]
        views += [View(instrument_name=n, attribute_keys=set(_HTTP_CLIENT_LABELS))
                  for n in _HTTP_CLIENT_DURATIONS]
        return views

    # LEAN. First, drop EVERYTHING. A View that matches an instrument
    # replaces the SDK's default stream for it, and every matching View
    # makes its own stream -- so "*" with DropAggregation, plus the explicit
    # Views below, exports exactly the instruments named below and nothing
    # else. A new instrumentation (or a new release of an existing one)
    # therefore costs zero series until someone adds it here on purpose,
    # which is the property a capped backend needs.
    views.insert(0, View(instrument_name="*", aggregation=DropAggregation()))
    views += [
        View(instrument_name="http.server.duration", attribute_keys=set(_HTTP_SERVER_LABELS),
             aggregation=ExplicitBucketHistogramAggregation(boundaries=LEAN_BUCKETS_MS)),
        View(instrument_name="http.server.request.duration",
             attribute_keys=set(_HTTP_SERVER_LABELS),
             aggregation=ExplicitBucketHistogramAggregation(boundaries=LEAN_BUCKETS_S)),
    ]
    # Size histograms and http.client.* are simply not listed: dropped.
    views += [View(instrument_name=n) for n in (*LEAN_SYSTEM_CONFIG, *_ODDJOB_GAUGES)]
    return views


# --- the bespoke gauges: DB pool, and the ghost task queue ------------------

# The task states reported. `claimed` is its own state (handed to a ghost,
# not yet started) and a pile-up there means ghosts are taking work they
# never begin, which is a different fault from a deep `queued`.
GHOST_TASK_STATES = ("queued", "claimed", "running")


async def _count_ghost_tasks() -> dict[str, int]:
    """Live task counts by state: one indexed GROUP BY, bounded by a timeout.

    agent_tasks is the biggest table in a busy deployment (multi-GB, the
    rows carry scan output), so this must never be a sequential scan. The
    WHERE is on `status` alone, which `ix_agent_tasks_status` covers, and
    only the three live states are counted -- a small slice next to the
    done/failed history, which is where the table's bulk is. The statement
    timeout is the backstop: a stalled count costs one missing sample, not
    a connection held for minutes.
    """
    from sqlalchemy import func, select, text

    from .db import SessionLocal
    from .models import AgentTask

    async with SessionLocal() as s:
        # SET LOCAL scopes to this transaction, which the session opens on
        # first execute and rolls back on exit; the pooled connection goes
        # back with its normal timeout.
        await s.execute(text("SET LOCAL statement_timeout = 5000"))
        rows = await s.execute(
            select(AgentTask.status, func.count())
            .where(AgentTask.status.in_(GHOST_TASK_STATES))
            .group_by(AgentTask.status))
        out = dict.fromkeys(GHOST_TASK_STATES, 0)
        out.update({status: int(n) for status, n in rows.all()})
        return out


def _export_interval_s() -> float:
    """The reader's export interval, from the standard variable (ms)."""
    try:
        return max(5.0, float(os.environ.get("OTEL_METRIC_EXPORT_INTERVAL", "60000")) / 1000)
    except ValueError:
        return 60.0


class QueueDepthSampler:
    """Refreshes the ghost-task counts on the event loop, once an interval.

    Gauge callbacks run on the metric reader's own thread and are
    synchronous, so they cannot await the async engine. This samples on the
    loop instead -- an awaited query, so it never blocks the loop -- once
    per export interval, and the gauge reads the cached result.

    A failed or not-yet-run sample leaves the cache EMPTY and the gauge
    reports nothing, rather than a zero: "no tasks queued" and "could not
    count" are different answers and a 0 would claim the first.
    """

    def __init__(self, interval_s: float | None = None, query=_count_ghost_tasks) -> None:
        self._interval = interval_s if interval_s is not None else _export_interval_s()
        self._query = query
        self._task: asyncio.Task | None = None
        self.counts: dict[str, int] | None = None
        self._warned = False

    async def sample_once(self) -> None:
        try:
            self.counts = await self._query()
        except Exception as e:                                   # noqa: BLE001
            self.counts = None
            if not self._warned:
                # Once, not every minute: a permanently failing count (a
                # schema the query does not match) must not flood the log.
                log.warning("ghost task queue depth not sampled: %s", e)
                self._warned = True

    async def _run(self) -> None:
        while True:
            await self.sample_once()
            await asyncio.sleep(self._interval)

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._task = asyncio.get_running_loop().create_task(self._run())

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


queue_sampler = QueueDepthSampler()


def _default_pool():
    from .db import engine
    return engine.sync_engine.pool


def register_gauges(meter, pool_source=_default_pool, sampler=None,
                    gc_mon=None) -> None:
    """Create Oddjob's own observable gauges on `meter`.

    Every callback swallows its own errors: an exception in a callback
    would cost that export's whole batch, not just its own point.
    `pool_source` returns the SQLAlchemy pool; a NullPool (tests, one-off
    scripts) has no size/checkedout/overflow and reports nothing.
    """
    from opentelemetry.metrics import Observation

    sampler = sampler if sampler is not None else queue_sampler
    if gc_mon is None:
        from .stallwatch import gc_monitor as gc_mon

    def _observe_last(_options):
        return [Observation(lag_monitor.last())]

    def _observe_max(_options):
        return [Observation(lag_monitor.take_max())]

    # Two lag gauges, deliberately. `.lag` is the instantaneous read -- fine
    # for a graph. `.lag.max` is the worst value since the last export and is
    # the one to alert on, because a loop that freezes for two seconds once a
    # minute averages out to healthy while making the app feel broken.
    meter.create_observable_gauge(
        "oddjob.event_loop.lag", callbacks=[_observe_last], unit="s",
        description="Event-loop scheduling lag, last sample.")
    meter.create_observable_gauge(
        "oddjob.event_loop.lag.max", callbacks=[_observe_max], unit="s",
        description="Worst event-loop lag since the previous export.")

    def _observe_gc(_options):
        # Nothing rather than a zero while the callback is not installed:
        # "no pause" and "not measured" are different answers.
        try:
            return [Observation(gc_mon.take_max())] if gc_mon.installed else []
        except Exception:                                        # noqa: BLE001
            return []

    # ONE gauge, not a histogram (#559): the series budget of a lean
    # deployment is the reason, and the question it answers is the lag
    # gauge's -- "was the worst stall in this window a GC pause?" -- so it is
    # the same shape: the longest single collection since the last export.
    # `cpython.gc.collections` (in lean already) says how MANY; this says
    # how LONG, which is the half that freezes the loop.
    meter.create_observable_gauge(
        "oddjob.gc.pause.max", callbacks=[_observe_gc], unit="s",
        description="Longest single cyclic-GC collection since the previous export.")

    def _pool_gauge(method: str):
        def cb(_options):
            try:
                fn = getattr(pool_source(), method, None)
                return [Observation(int(fn()))] if callable(fn) else []
            except Exception:                                    # noqa: BLE001
                return []
        return cb

    # checked_out near size + max_overflow is pool exhaustion: requests are
    # about to queue on a connection rather than on the loop, which the lag
    # gauge will not show.
    meter.create_observable_gauge(
        "oddjob.db.pool.checked_out", callbacks=[_pool_gauge("checkedout")],
        description="Database connections currently checked out of the pool.")
    meter.create_observable_gauge(
        "oddjob.db.pool.size", callbacks=[_pool_gauge("size")],
        description="Configured database pool size (persistent connections).")
    meter.create_observable_gauge(
        "oddjob.db.pool.overflow", callbacks=[_pool_gauge("overflow")],
        description="Connections open beyond the pool size (negative = idle slots).")

    def _observe_tasks(_options):
        counts = sampler.counts
        if not counts:
            return []
        return [Observation(n, {"state": state}) for state, n in counts.items()]

    meter.create_observable_gauge(
        "oddjob.ghost_tasks", callbacks=[_observe_tasks],
        description="Ghost tasks by live state (queued, claimed, running).")


def build_meter_provider(readers, which: str, resource=None):
    """A MeterProvider with the profile's Views. Separate so a test can hand
    it an InMemoryMetricReader and measure exactly what would be exported."""
    from opentelemetry.sdk.metrics import MeterProvider

    kwargs = {"metric_readers": list(readers), "views": build_views(which)}
    if resource is not None:
        kwargs["resource"] = resource
    return MeterProvider(**kwargs)


def instrument_system(provider, which: str) -> None:
    """Process/host metrics onto `provider`; a lean profile gets the small set.

    Optional: a deployment can leave the system-metrics package out and keep
    the HTTP and Oddjob gauges.
    """
    try:
        from opentelemetry.instrumentation.system_metrics import (
            SystemMetricsInstrumentor,
        )

        config = LEAN_SYSTEM_CONFIG if which == "lean" else None
        SystemMetricsInstrumentor(config=config).instrument(meter_provider=provider)
    except ImportError:
        log.info(
            "system-metrics instrumentation not installed; CPU/memory/IO "
            "metrics are off. HTTP and event-loop metrics are unaffected."
        )
    except Exception as e:                                       # noqa: BLE001
        # Instrumenting twice (a test that re-runs setup) raises rather than
        # no-ops; that is not a reason to fail startup.
        log.info("system metrics not instrumented: %s", e)


_enabled = False


def setup_metrics(app) -> bool:
    """Install the meter provider and instrumentors; return whether enabled.

    Call BEFORE setup_tracing, and pass it the result: FastAPIInstrumentor
    (attached there whenever either signal is on) reads the global meter
    provider when it attaches, so the provider has to exist first for the
    http.server.* metrics to flow.
    """
    global _enabled
    if not ENDPOINT:
        return False
    if exporter_disabled("OTEL_METRICS_EXPORTER"):
        log.info("OTEL_METRICS_EXPORTER=none; metrics are off")
        return False

    try:
        from opentelemetry import metrics
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import (
            OTLPMetricExporter,
        )
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.sdk.resources import Resource
    except ImportError:
        log.warning(
            "OTEL_EXPORTER_OTLP_ENDPOINT is set but the tracing extra is not "
            "installed; run `uv sync --extra tracing`. Continuing without metrics."
        )
        return False

    which = profile()
    # Resource.create() merges OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES
    # from the environment; the default here only names a service for the
    # deployment that sets neither, matching tracing.py exactly so traces and
    # metrics land under the same service.
    resource = Resource.create(
        {"service.name": os.environ.get("OTEL_SERVICE_NAME", "oddjob")}
    )
    reader = PeriodicExportingMetricReader(OTLPMetricExporter())
    provider = build_meter_provider([reader], which, resource)
    metrics.set_meter_provider(provider)

    instrument_system(provider, which)
    register_gauges(provider.get_meter("oddjob.runtime"))

    _enabled = True
    log.info("metrics enabled (%s profile), exporting to %s", which, ENDPOINT)
    return True


def start_runtime_monitors() -> None:
    """Start the lag probe and queue sampler, if metrics are on. Needs a loop."""
    if _enabled:
        # Idempotent: the stall watchdog normally installed it already.
        from .stallwatch import gc_monitor
        gc_monitor.install()
        lag_monitor.start()
        queue_sampler.start()


async def stop_runtime_monitors() -> None:
    """Stop the lag probe and queue sampler. Safe whether or not started."""
    await lag_monitor.stop()
    await queue_sampler.stop()
