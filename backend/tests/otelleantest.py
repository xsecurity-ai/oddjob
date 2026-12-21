"""The production-shaped telemetry settings: lean metrics, traces switchable
off on their own, label hygiene, and the new pool / ghost-queue gauges.

No collector. Metrics are read back through the SDK's InMemoryMetricReader
from a MeterProvider built by the SAME function setup_metrics uses
(`build_meter_provider`), so what is measured here is what would be
exported. The series count is computed the way a Prometheus-compatible
backend bills it -- one series per (metric, label set), and a histogram
costs one per bucket plus _count and _sum -- and asserted against an upper
bound, so a change that quietly widens the lean profile fails here rather
than on a capped backend.

The request labels are checked with a hostname in the path AND the Host
header (`*.acme.example`): a metric label must carry the route TEMPLATE,
never a concrete path or a raw host, because the UI's own URLs are
/projects/<code>/targets/<host>.

Needs the tracing extra. CI installs it for the backend suites; without it,
outside CI, the SDK-dependent half is skipped loudly. In CI a missing extra
is a FAILURE: a silent skip there would make every assertion below
decorative.
"""
import asyncio
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
# One asyncio.run() per section; a pooled asyncpg connection cannot cross loops.
os.environ.setdefault("ODDJOB_DB_NULLPOOL", "1")

import app.metrics as M  # noqa: E402
import app.tracing as T  # noqa: E402

passed = 0


def check(label, cond, got=None):
    global passed
    if not cond:
        raise AssertionError(f"{label}: {got!r}")
    passed += 1
    print(f"  PASS  {label}" + (f"  {got}" if got is not None else ""), flush=True)


try:
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.metrics.export import (
        HistogramDataPoint,
        InMemoryMetricReader,
    )
except ImportError as e:
    if os.environ.get("CI"):
        raise SystemExit(f"tracing extra missing in CI ({e}); install it with "
                         "`uv sync --extra tracing` -- a skip here proves nothing") from None
    print(f"  SKIP  tracing extra not installed ({e}); nothing below ran")
    print(f"\n{passed} passed, 0 failed")
    raise SystemExit(0) from None

# A lean deployment's budget for everything EXCEPT the per-route latency
# histogram, which grows with the routes actually served (six series each:
# four buckets + _count + _sum). Measured at 17 when this was written (18
# with the GC pause gauge, #559); the
# headroom is for an extra GC generation or state, not for a new family.
LEAN_FIXED_BUDGET = 25
# Per (route, method, status) combination served.
LEAN_PER_ROUTE = 6


# --- helpers ---------------------------------------------------------------
def _metrics(reader):
    data = reader.get_metrics_data()
    out = []
    for rm in (data.resource_metrics if data else []):
        for sm in rm.scope_metrics:
            out.extend(sm.metrics)
    return out


def _series(metric) -> int:
    n = 0
    for dp in metric.data.data_points:
        n += (len(dp.bucket_counts) + 2) if isinstance(dp, HistogramDataPoint) else 1
    return n


def _all_label_values(metrics):
    for m in metrics:
        for dp in m.data.data_points:
            for k, v in (dp.attributes or {}).items():
                yield m.name, k, str(v)


class _FakePool:
    def checkedout(self):
        return 3

    def size(self):
        return 10

    def overflow(self):
        return -7


class _FakeSampler:
    counts = {"queued": 41, "claimed": 2, "running": 5}


class _FakeGc:
    installed = True

    def take_max(self):
        return 0.25


def _app(provider):
    app = FastAPI()

    @app.get("/api/projects/{code}/targets/{host}")
    async def target(code: str, host: str):
        return {"code": code, "host": host}

    @app.post("/api/projects/{code}/notes")
    async def note(code: str, request: Request):
        return {"len": len(await request.body())}

    @app.get("/api/ghosts/heartbeat")
    async def heartbeat():
        return {}

    FastAPIInstrumentor.instrument_app(
        app, meter_provider=provider, excluded_urls="api/ghosts/heartbeat")
    return app


def _drive(app):
    c = TestClient(app)
    host = {"Host": "portal.acme.example"}
    c.get("/api/projects/ACME/targets/www.acme.example", headers=host)
    c.get("/api/projects/ACME/targets/db.acme.example", headers=host)
    c.post("/api/projects/ACME/notes", content=b"x" * 300, headers=host)
    # Unmatched: a 404 for a concrete path naming a host. No route, so no
    # template -- this is the case that must NOT fall back to the raw path.
    c.get("/projects/ACME/targets/mail.acme.example", headers=host)
    c.get("/api/ghosts/heartbeat", headers=host)          # excluded


# --- lean ------------------------------------------------------------------
lean_reader = InMemoryMetricReader()
lean = M.build_meter_provider([lean_reader], "lean")
M.instrument_system(lean, "lean")
M.register_gauges(lean.get_meter("oddjob.runtime"),
                  pool_source=_FakePool, sampler=_FakeSampler(), gc_mon=_FakeGc())
_drive(_app(lean))
got = _metrics(lean_reader)
names = {m.name for m in got}
print("  lean metrics:", ", ".join(sorted(names)))

allowed = {"http.server.duration", "http.server.request.duration",
           "http.server.active_requests",
           *M.LEAN_SYSTEM_CONFIG, *M._ODDJOB_GAUGES}
check("lean exports only allowlisted instruments", names <= allowed, names - allowed)
check("no system.* host series in lean", not any(n.startswith("system.") for n in names))
check("no size histograms in lean",
      not names & set(M._HTTP_SERVER_SIZES), names & set(M._HTTP_SERVER_SIZES))
act = next(m for m in got if m.name == "http.server.active_requests")
check("in-flight requests are one unlabelled series in lean",
      [dict(dp.attributes) for dp in act.data.data_points] == [{}],
      [dict(dp.attributes) for dp in act.data.data_points])
check("request duration is exported", "http.server.duration" in names)
check("process RSS is exported", "process.memory.usage" in names)
check("process CPU is exported", "process.cpu.time" in names)

dur = next(m for m in got if m.name == "http.server.duration")
buckets = {len(dp.bucket_counts) for dp in dur.data.data_points}
check("lean latency histogram has 4 buckets", buckets == {4}, buckets)
routes = {dp.attributes.get("http.target") for dp in dur.data.data_points}
check("http.target is the route TEMPLATE",
      routes == {"/api/projects/{code}/targets/{host}", "/api/projects/{code}/notes", None},
      routes)
check("the unmatched 404 is recorded without a target",
      any("http.target" not in dp.attributes and dp.attributes.get("http.status_code") == 404
          for dp in dur.data.data_points))
check("the excluded heartbeat is not recorded",
      not any("heartbeat" in str(r) for r in routes))
keys = {k for dp in dur.data.data_points for k in dp.attributes}
check("duration labels are within the allowlist", keys <= M._HTTP_SERVER_LABELS, keys)

leaks = [(n, k, v) for n, k, v in _all_label_values(got) if "acme.example" in v]
check("no label carries a raw host or concrete path (lean)", not leaks, leaks)

pool = {m.name: m.data.data_points[0].value for m in got if m.name.startswith("oddjob.db.pool.")}
check("pool gauges read the pool",
      pool == {"oddjob.db.pool.checked_out": 3, "oddjob.db.pool.size": 10,
               "oddjob.db.pool.overflow": -7}, pool)
tasks = next(m for m in got if m.name == "oddjob.ghost_tasks")
by_state = {dp.attributes["state"]: dp.value for dp in tasks.data.data_points}
check("ghost task gauge reports each live state",
      by_state == {"queued": 41, "claimed": 2, "running": 5}, by_state)

gcp = [m for m in got if m.name == "oddjob.gc.pause.max"]
check("the GC pause gauge is exported in lean, as ONE series (#559)",
      len(gcp) == 1 and _series(gcp[0]) == 1
      and gcp[0].data.data_points[0].value == 0.25,
      [(_series(m), m.data.data_points[0].value) for m in gcp])

total = sum(_series(m) for m in got)
http = _series(dur)
combos = len(dur.data.data_points)
fixed = total - http
print(f"  lean series: {total} total = {fixed} fixed + {http} http "
      f"({combos} route/method/status combos x {LEAN_PER_ROUTE})")
check("each served route combo costs 6 series", http == combos * LEAN_PER_ROUTE, http)
check(f"lean fixed series within budget ({LEAN_FIXED_BUDGET})",
      fixed <= LEAN_FIXED_BUDGET, fixed)


# --- full: the default stays wide, but the label hygiene holds ---------------
full_reader = InMemoryMetricReader()
full = M.build_meter_provider([full_reader], "full")
M.register_gauges(full.get_meter("oddjob.runtime"),
                  pool_source=_FakePool, sampler=_FakeSampler())
_drive(_app(full))
fgot = _metrics(full_reader)
fnames = {m.name for m in fgot}
check("full still exports the size histograms",
      "http.server.response.size" in fnames)
fdur = next(m for m in fgot if m.name == "http.server.duration")
check("full keeps the SDK default buckets",
      {len(dp.bucket_counts) for dp in fdur.data.data_points} != {4})
leaks = [(n, k, v) for n, k, v in _all_label_values(fgot) if "acme.example" in v]
check("no label carries a raw host or concrete path (full)", not leaks, leaks)


# --- the switches ---------------------------------------------------------
os.environ.pop("ODDJOB_OTEL_METRICS_PROFILE", None)
check("profile defaults to full", M.profile() == "full")
os.environ["ODDJOB_OTEL_METRICS_PROFILE"] = "LEAN"
check("profile reads lean", M.profile() == "lean")
os.environ["ODDJOB_OTEL_METRICS_PROFILE"] = "skinny"
check("an unknown profile falls back to full", M.profile() == "full")
os.environ.pop("ODDJOB_OTEL_METRICS_PROFILE")

M.ENDPOINT = T.ENDPOINT = "http://127.0.0.1:4318"
os.environ["OTEL_METRICS_EXPORTER"] = "none"
check("OTEL_METRICS_EXPORTER=none keeps metrics off", M.setup_metrics(None) is False)
os.environ.pop("OTEL_METRICS_EXPORTER")

os.environ["OTEL_TRACES_EXPORTER"] = "none"
off_app = FastAPI()
check("traces off and metrics off: nothing attached",
      T.setup_tracing(off_app, metrics_enabled=False) is False
      and not getattr(off_app, "_is_instrumented_by_opentelemetry", False))
metrics_app = FastAPI()
check("OTEL_TRACES_EXPORTER=none reports tracing off",
      T.setup_tracing(metrics_app, metrics_enabled=True) is False)
check("...but the HTTP instrumentor is still attached for metrics",
      getattr(metrics_app, "_is_instrumented_by_opentelemetry", False) is True)
from opentelemetry import trace  # noqa: E402

check("...and no SDK tracer provider was installed",
      type(trace.get_tracer_provider()).__module__.startswith("opentelemetry.trace"),
      type(trace.get_tracer_provider()))
os.environ.pop("OTEL_TRACES_EXPORTER")
M.ENDPOINT = T.ENDPOINT = ""


# --- the queue sampler: failure is silence, not zero ----------------------
async def _sampler_cases():
    async def boom():
        raise RuntimeError("database away")

    s = M.QueueDepthSampler(interval_s=60, query=boom)
    await s.sample_once()
    check("a failed sample leaves no counts", s.counts is None)

    reader = InMemoryMetricReader()
    p = M.build_meter_provider([reader], "lean")
    M.register_gauges(p.get_meter("oddjob.runtime"), pool_source=lambda: object(), sampler=s)
    names = {m.name for m in _metrics(reader)}
    check("...so the gauge reports nothing rather than a zero",
          "oddjob.ghost_tasks" not in names, names)
    check("a pool without stats (NullPool) reports nothing",
          not any(n.startswith("oddjob.db.pool.") for n in names), names)

    # The real query, against this suite's migrated database.
    real = M.QueueDepthSampler(interval_s=60)
    await real.sample_once()
    check("the real count runs against the schema",
          real.counts == {"queued": 0, "claimed": 0, "running": 0}, real.counts)

    # And it can be served by an index. With seqscan disabled the planner
    # still falls back to one if no index fits, so "Index" in the plan is a
    # real statement about the schema -- the table is multi-GB in a busy
    # deployment and this runs every export interval.
    from sqlalchemy import func, select, text

    from app.db import SessionLocal
    from app.models import AgentTask

    q = (select(AgentTask.status, func.count())
         .where(AgentTask.status.in_(M.GHOST_TASK_STATES)).group_by(AgentTask.status))
    async with SessionLocal() as sess:
        await sess.execute(text("SET LOCAL enable_seqscan = off"))
        sql = str(q.compile(compile_kwargs={"literal_binds": True}))
        plan = "\n".join(r[0] for r in (await sess.execute(text("EXPLAIN " + sql))).all())
    check("the queue count uses an index", "Index" in plan and "Seq Scan" not in plan, plan)


if os.environ.get("ODDJOB_DATABASE_URL"):
    asyncio.run(_sampler_cases())
else:
    print("  SKIP  sampler cases need the suite database (run via runtests.py)")

print(f"\n{passed} passed, 0 failed")
