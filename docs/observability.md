# Observability: traces and metrics to Grafana (or any OTLP backend)

Oddjob can export OpenTelemetry **traces** and **metrics** over OTLP. Both are
**off by default** and gated on one environment variable: set an OTLP endpoint
and they turn on together; leave it unset and the app behaves exactly as before
and pays nothing. There is no code switch and no site-config field for this —
it is an operational setting, and a telemetry token is a secret that should live
in the environment, not in the database the UI reads.

The endpoint is the master switch. To keep one signal and turn the other off,
use the **standard** OTel variables: `OTEL_TRACES_EXPORTER=none` (metrics stay
on, request metrics included) or `OTEL_METRICS_EXPORTER=none` (traces stay on).
How *many* metrics is a second knob, `ODDJOB_OTEL_METRICS_PROFILE` — see
[Production to a shared Grafana Cloud tenant](#production-to-a-shared-grafana-cloud-tenant).

## Turn it on

Two steps: install the optional dependencies, then point the app at a collector.

```bash
# 1. the exporters and instrumentation are an optional extra, so an install
#    that never exports does not carry them:
uv sync --extra tracing          # SDK, OTLP exporter, FastAPI/asyncpg/httpx,
                                 # and the system-metrics instrumentation

# 2. the one switch, plus the usual OTel identity variables:
export OTEL_EXPORTER_OTLP_ENDPOINT="https://otlp-gateway-<region>.grafana.net/otlp"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Basic <base64(instanceID:token)>"
export OTEL_SERVICE_NAME="oddjob"
export OTEL_RESOURCE_ATTRIBUTES="deployment.environment=prod"
```

These are the **standard** OTel variable names, not `ODDJOB_` synonyms — every
SDK, collector and piece of documentation already uses them, so the one thing
an operator already knows works here too.

In Docker, put the same variables in the app service's environment (compose
`environment:` or an `env_file`). The image already contains the extra when it
is built with it; if yours was not, the app logs one warning and runs untraced
rather than refusing to boot.

### Grafana Cloud specifically

Grafana Cloud exposes a single **OTLP gateway** that fans traces to Tempo,
metrics to Mimir and (if you send them) logs to Loki — no collector of your own
to run. From your stack's **OTLP** / "OpenTelemetry" connection page, copy the
endpoint and generate a token; the `Authorization` header is
`Basic base64("<instanceID>:<token>")`. Build that base64 **once, off the
machine's shell history**, and set it as `OTEL_EXPORTER_OTLP_HEADERS`. Do not
put the token in site config, a logbook entry or a commit.

A self-hosted Grafana stack (Tempo + Prometheus/Mimir) works the same way — set
the endpoint to your OTel Collector or Tempo's OTLP ingest; drop the auth header
if it is on a private network.

## What you get

### Traces (→ Tempo / Jaeger-style)

`app/tracing.py`. Every HTTP request is a span, with child spans for each
**database query** (asyncpg) and **outbound HTTP** call (httpx). A slow request
becomes a flame graph that shows whether the time went to Postgres, to an
upstream, or to the app itself. With `enable_commenter`, the trace id is written
into the SQL as a comment, so a slow statement in `pg_stat_statements` points
back to the request that issued it.

Two things it deliberately does **not** do:

- **No request/response bodies.** Agent traffic is sealed by `AgentSeal`; a span
  attribute holding a decrypted scan result would undo that. Nothing captures
  bodies.
- **Noisy endpoints are excluded** — the ghost heartbeat, the healthcheck, the
  SSE stream and `/metrics` — so the spans that matter are not buried under
  thousands of identical polls a day. Override with
  `OTEL_PYTHON_FASTAPI_EXCLUDED_URLS`.

### Metrics (→ Mimir / Prometheus)

`app/metrics.py`. When enabled it registers a meter provider (so the FastAPI
instrumentation emits HTTP metrics) and these series:

| Metric | What it tells you |
| --- | --- |
| `oddjob.db.pool.*`, `oddjob.ghost_tasks` | DB pool saturation and the ghost task queue by state. |
| `http.server.*` (duration, active requests, sizes) | **RED** — request rate, error rate, latency per route. The dashboard backbone. |
| `system.*`, `process.runtime.cpython.*` | CPU, memory, GC, and disk/network IO. `process.runtime.*` is this process (honest under a container limit); `system.*` is the box. |
| `oddjob.event_loop.lag` | Event-loop scheduling lag, last sample. |
| `oddjob.event_loop.lag.max` | **Worst lag since the last export** — the one to alert on. |
| `oddjob.gc.pause.max` | Longest single cyclic-GC collection since the last export. A `lag.max` spike with a matching pause is the collector, not a coroutine. |

The **event-loop lag** gauges are the ones to watch, and the reason this exists.
Oddjob runs a single-worker uvicorn, so when any coroutine blocks the loop —
a heavy import throwing an exception per row was the real case — the *whole* app
freezes for every client at once, at 100% CPU, while looking "up". Request
latency alone reads that as a few slow requests; the lag gauge names it
directly: the time the loop spent unable to run a ready callback. Alert on
`oddjob.event_loop.lag.max` crossing, say, 0.5s.

### The stall watchdog: which code held the loop

The lag gauge says THAT the loop stopped; `app/stallwatch.py` says WHERE. It
needs no OTel and is always on: a thread compares a heartbeat the loop stamps
four times a second, and once a stall passes `ODDJOB_STALL_LOG_S` (default
2 s) it logs one line, then an `unblocked after` line with the total.

```
event loop blocked for 1.1s task=Task-12 coro=app.automation.Worker._loop
  app=app.automation.Worker._loop > app.automation.Worker._cycle > app.automation.run_once
      > app.automation.snapshot > app.vulnfeed.suspected_cves
  gc=1 collection(s) 0.92s (longest gen2 0.92s on loop)
  threads=[asyncio_0: webobscache.py:198 in parse_rows > ...] +3 idle
  at: <app frames, then the innermost library frames>
event loop unblocked after 1.1s task=Task-12 coro=app.automation.Worker._loop gc=1 collection(s) 0.92s (longest gen2 0.92s on loop)
```

(One physical line each in the log; wrapped here.) The fields:

- `coro=` the task's coroutine, **module-qualified** — several classes are
  called `Worker`. `task=<none: callback>` means no task was running: a
  transport callback, or the loop parked while something else held the GIL.
- `route=` for a request: the method and the matched **route template**
  (`GET /api/projects/{code}/targets/{host}`), parked by the innermost
  `RouteTag` middleware. Never the concrete path, which carries hostnames;
  before routing it reads `<unrouted>`.
- `app=` Oddjob's own frames, outermost first, as `module.function`.
- `gc=` the collections (≥ 5 ms) that overlapped the stall, timed through
  `gc.callbacks`, with the generation and the **thread that triggered** the
  longest. A collection holds the GIL for its whole walk, so it stops the
  loop whichever thread's allocation set it off — an `asyncio.to_thread`
  parse as easily as the loop. When `gc=` covers most of the stall, the
  stack shows only where the triggering allocation happened to be.
- `threads=` what every OTHER busy thread was running when the stall was
  seen (idle pool workers and waiting timers are only counted). When the
  loop's own frame is somewhere arbitrary — an `ssl` read,
  `run_until_complete` — the GIL was most likely held here: a long C call
  (one huge `json.loads`, a pydantic-core validation, a regex over a big
  blob) or a collection on that thread. The watchdog cannot run while the
  GIL is held either, so this is a sample taken just after it came back.

Code locations only: frame locals are never read.

### Cyclic GC: measured, and tuning behind switches

A full (generation 2) collection walks every tracked container in the
process and holds the GIL throughout. With the large parses sliced (#511,
#545) it is what is left: the issue that added this (#559) saw 1–2 s lag
maxima with stacks ending in `weakref` callbacks and `ssl` reads.

`tests/gcbench.py` measures it on a synthetic heap of production's shape —
`import app.main`, then ~2.1 M tracked objects of web-observation rows,
dossier documents and ORM rows, a request-shaped churn on the loop, and a
fifth of the web cache rebuilt every 2 s — for each setting, each in a
fresh interpreter, 60 s per mode. Run on **the production interpreter**:
CPython 3.14.8 from the pinned Chainguard base image, in a Linux container
(`docker run` of that image with the backend's locked dependencies):

| Mode | Frozen | Still tracked | Collections | GC total | **Worst pause** | Full (gen2) ≥5 ms | **Lag max** | Lag p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| default (thresholds 2000,10,10) | 0 | 2.22 M | 27,250 | 8.2 s | **0.255 s** | 10 | **0.247 s** | 9 ms |
| `ODDJOB_GC_FREEZE=1` (startup) | 421 k | 1.80 M | 28,841 | 7.8 s | **0.176 s** | 14 | **0.167 s** | 9 ms |
| freeze + warm-up freeze (`ODDJOB_GC_FREEZE_AFTER_S`) | 2.22 M | 0 | 26,671 | 8.6 s | 0.181 s | 20 | 0.179 s | 13 ms |
| `ODDJOB_GC_THRESHOLD=50000,20,20` | 0 | 2.22 M | 961 | 11.8 s | 0.494 s | 1 | 0.488 s | 24 ms |
| freeze + threshold | 421 k | 1.80 M | 993 | 11.2 s | 0.225 s | 1 | 0.217 s | 21 ms |

"Still tracked" is what a full collection walks when the churn starts; the
cache rebuilds then add survivors, so every mode still has full
collections to do. One run per mode: treat differences under ~10% as noise.

Read it as:

- **Freezing at startup cut the worst pause by about 30%** (0.255 s to
  0.176 s, lag max 0.247 s to 0.167 s) with no rise in total GC time: the
  modules, routes, models and ORM metadata are never walked again.
- **The warm-up freeze bought nothing further on 3.14.8** in this run
  (0.181 s), although on CPython 3.13 the same bench halved the pause
  (0.288 s to 0.125 s). The caches are rebuilt continuously, so what it
  freezes is soon replaced by unfrozen survivors. It stays available, off.
- **Raising the thresholds made it worse.** Far fewer collections, but
  each walks a much larger young generation; total GC time rose ~45% and
  the one full collection that still came due was the longest pause
  measured (0.49 s). Not recommended on the evidence.
- None of this changes what a coroutine that never yields does. Read the
  stall line first.

**Which collector you have depends on the 3.14 patch release.** The
pinned production image (3.14.8) has the classic three-generation
collector: `gc.get_threshold()` is `(2000, 10, 10)`, a set reads back as
set, and `gc.callbacks` report generations 0, 1 and 2 (2 = full). Some
earlier 3.14 builds (3.14.4, which CI happens to use) carry the
incremental collector instead: the third threshold is ignored and reads
back as `0`, automatic collections report generation 1 (young plus one
increment of the old generation), and only an explicit `gc.collect()`
reports 2. `gc=` and `oddjob.gc.pause.max` time whatever runs, so they
are right on both; `ODDJOB_GC_THRESHOLD` means less on the incremental
one. Check `python -c "import gc; print(gc.get_threshold())"` in the
image before tuning.

**What a full collection walks is the lever that needed no setting
(#565).** Once the exposure web-pass cache held the largest project
(~840 k exchanges, #563), production's full collections grew to ~3 s,
each set off by whichever thread allocated next — usually a dossier
parse. A collection walks every *tracked* object, and CPython stops
tracking an exact `tuple` whose items are all atomic (str, int, float,
None, datetime) the first time a collection sees it; dataclass and class
instances, NamedTuples, lists and dicts stay tracked for as long as they
are held. So `webobscache` holds each exchange as a tuple of atoms, and
the ranking cache's per-endpoint `sources` / `conflicting_versions` are
tuples. `tests/gcheapbench.py` holds 1 M exchanges, production-shaped,
and times an explicit full collection (CPython 3.14.8, Linux container):

| Held as | Tracked objects | Per exchange | Full collection |
| --- | ---: | ---: | ---: |
| `Row`/`WebObs` dataclasses (before) | 4.47 M | 4.47 | 290 ms |
| atom tuples (#565) | 0.13 M | ~0 | 33 ms |

What is left (~0.13 M) is the imported application itself, which
`ODDJOB_GC_FREEZE=1` takes out of every full collection. **Keep the
rows atomic:** one list, object or `Normalized` inside a held row makes
every row tracked again.

**Recommended:** `ODDJOB_GC_FREEZE=1`. `ODDJOB_GC_FREEZE_AFTER_S` is now
optional: with the caches untracked, a warm-up freeze has little left to
take out of the walk (the same bench, frozen once warm: 0 tracked,
0 ms). If you set it, `900` is the value to use, after the first
exposure pass and software refresh have warmed the caches. It costs
little: a frozen object is still freed by reference counting when it is
dropped, and only a reference *cycle* that becomes garbage after the
freeze is kept until exit. Watch the RSS gauge after you turn it on.

The switches, all defaulting to the interpreter's own behaviour:

| Variable | Default | Meaning |
| --- | --- | --- |
| `ODDJOB_GC_FREEZE` | `0` | `1` = `gc.collect()` then `gc.freeze()` at the end of startup. Frozen objects are never walked again; a frozen reference cycle that later becomes garbage is kept until exit, which is why it is done at fixed points and not periodically. |
| `ODDJOB_GC_FREEZE_AFTER_S` | *(unset)* | With `ODDJOB_GC_FREEZE=1`: one more collect-and-freeze this many seconds after startup, once the first worker cycles have built the caches (e.g. `600`). |
| `ODDJOB_GC_THRESHOLD` | *(unset)* | `a[,b[,c]]` for `gc.set_threshold` (e.g. `50000,20,20`). Unset = the interpreter's. Invalid (or a first value of 0, which would disable collection) is warned about and ignored. |

### Labels never carry a host or a concrete path

In both profiles the HTTP metrics keep an **allowlist** of labels: method,
status code and the matched route's **template** (`http.target` /
`http.route`, e.g. `/api/projects/{code}/targets/{host}`). The raw Host
header (`http.host`, `net.host.name`, `server.address`) is dropped, and an
unmatched path (a 404) carries no target at all rather than the concrete path
— the UI's own URLs put target hostnames in the path, and a metrics backend
is not where engagement data goes. `tests/otelleantest.py` asserts this with
a hostname in both the path and the Host header.

## Production to a shared Grafana Cloud tenant

The case this is built for: production exports OTLP **directly** to a Grafana
Cloud OTLP gateway — no Alloy or collector in between to relabel or drop
series — into a tenant that is (a) close to its free-tier active-series cap
and (b) a **third party** relative to engagement data. Set:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT="https://otlp-gateway-<region>.grafana.net/otlp"
OTEL_EXPORTER_OTLP_HEADERS="Authorization=Basic <base64(instanceID:token)>"   # secret: env only
OTEL_TRACES_EXPORTER=none                 # no spans leave the box
ODDJOB_OTEL_METRICS_PROFILE=lean          # bounded series, set at the source
OTEL_SERVICE_NAME=oddjob
OTEL_RESOURCE_ATTRIBUTES=deployment.environment=prod
```

**Why traces off:** a span describes one request — its route, timing, the
queries it ran — which is engagement-shaped activity, and the backend is not
yours. Metrics are aggregates over routes and the process. With traces off the
asyncpg/httpx/SQLAlchemy instrumentors are not installed at all; the FastAPI
instrumentor still is, because it is what produces the request metrics.

**What `lean` exports** (an allowlist: anything not named here is dropped by
an SDK View, so a new instrumentation costs zero series until it is added on
purpose):

| Metric | Series |
| --- | --- |
| `http.server.duration` — 3 boundaries (250 ms / 1 s / 5 s) = 4 buckets | 6 (4 buckets + `_count` + `_sum`) **per (route template, method, status)** served |
| `http.server.active_requests` — unlabelled | 1 |
| `process.memory.usage` (RSS), `process.cpu.time` (user/system), `cpython.gc.collections` (per generation), `process.open_file_descriptor.count`, `process.thread.count` | 8 |
| `oddjob.event_loop.lag`, `oddjob.event_loop.lag.max` | 2 |
| `oddjob.gc.pause.max` — one gauge, not a histogram | 1 |
| `oddjob.db.pool.checked_out` / `.size` / `.overflow` | 3 |
| `oddjob.ghost_tasks{state=queued\|claimed\|running}` | 3 |

No `system.*` (per-CPU, per-disk, per-interface host series), no request/response
size histograms, no `http.client.*`.

**Expected series count:** 18 fixed (measured by `tests/otelleantest.py`, which
fails if it grows past 25), plus Grafana's one `target_info`, plus **6 per
route/method/status combination actually served** in the backend's active
window. That last term is the one that moves: a day where the UI and the
ghosts touch 50 distinct combinations is ~300 series; 150 is ~900. Budget for
the high end, and watch the tenant's active-series panel the first day.

**What the new gauges are for:**

- `oddjob.db.pool.checked_out` approaching `size + max overflow`
  (`ODDJOB_POOL_SIZE` + `ODDJOB_POOL_OVERFLOW`, default 10 + 20) is pool
  exhaustion — requests queueing for a connection, which the lag gauge does
  not show.
- A connection left `idle in transaction` is ended by Postgres after
  `ODDJOB_IDLE_IN_TX_TIMEOUT_S` (default 300 s; `0` disables), logged as
  "terminating connection due to idle-in-transaction timeout". That line in
  the database log is a leak in the app — a transaction held across
  something slow — not a database fault: find the code path, do not raise
  the timeout.
- `oddjob.ghost_tasks` is sampled **once per export interval**
  (`OTEL_METRIC_EXPORT_INTERVAL`, default 60 s) by one indexed `COUNT … GROUP BY
  status` over the three live states, awaited on the loop with a 5 s statement
  timeout. A failed sample reports **nothing** for that interval rather than a
  zero: "nothing queued" and "could not count" are different answers.
  A climbing `claimed` with flat `running` means ghosts are taking work they
  never start.

## Exposure web-pass cache

The software exposure ranking keeps every project's detection-bearing web
exchanges parsed in memory (`app/webobscache.py`), so a rebuild reads only
what changed. The budget is `ODDJOB_WEBOBS_CACHE_ROWS` exchanges across all
projects, least recently read project evicted first.

**What it costs, measured:** about **734 bytes per held exchange** (tracemalloc
around the real parse path on production-shaped synthetic rows, CPython 3.14;
`tests/webobscachetest.py` re-measures it and fails if it drifts more than 50%
above that). So 1M rows is about 0.73 GB, and the default of 1.25M rows is
about 0.92 GB at worst. Raise it for a bigger estate at roughly 0.75 KB a row.

**A project larger than the whole budget is not cached** -- it would evict
everything else and still not fit -- so its exposure web pass is a full read
on every rebuild, which on a large project is tens of seconds of database time
up to once a minute while scanners write. That is never silent:

- one WARNING per project per process: `webobscache: project <id> has <n>
  detection-bearing web exchanges, more than the whole cache budget of <b>
  (ODDJOB_WEBOBS_CACHE_ROWS); its exposure web pass is read in full on every
  rebuild. Holding it would take about <m> MB: raise ODDJOB_WEBOBS_CACHE_ROWS
  above <n> to cache it.`
- `web_cache.over_budget` / `web_cache.rows` in the project's exposure response
  (`GET /api/software/exposure`);
- `exposure_web_cache` in site health (`budget_rows`, `held_rows`,
  `projects_held`, `over_budget_projects`).

## Failure mode: telemetry never takes the app down

An unreachable collector costs **spans and metrics, not requests**. The span
processor drops to the floor when its queue fills, the metric reader's export
errors are swallowed, and a missing optional dependency downgrades to a single
warning. A dead Grafana endpoint makes the dashboards go blank; it does not make
Oddjob go down.

## Tuning knobs

| Variable | Default | Meaning |
| --- | --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | *(unset)* | **The switch.** Unset = everything off. |
| `OTEL_TRACES_EXPORTER` | *(unset)* | `none` = no traces; metrics (and the request metrics) stay on. |
| `OTEL_METRICS_EXPORTER` | *(unset)* | `none` = no metrics; traces stay on. |
| `ODDJOB_OTEL_METRICS_PROFILE` | `full` | `lean` = the bounded allowlist above; anything unrecognised is `full`, with a warning. |
| `OTEL_METRIC_EXPORT_INTERVAL` | `60000` | Export interval, ms; also the ghost-task sampling interval. |
| `OTEL_EXPORTER_OTLP_HEADERS` | *(unset)* | Auth header(s) for the backend, e.g. Grafana Cloud Basic auth. |
| `OTEL_SERVICE_NAME` | `oddjob` | Service name on every span and metric. |
| `OTEL_RESOURCE_ATTRIBUTES` | *(unset)* | Extra resource tags, e.g. `deployment.environment=prod`. |
| `OTEL_PYTHON_FASTAPI_EXCLUDED_URLS` | heartbeat, healthcheck, events, metrics | Request paths not to trace. |
| `ODDJOB_EVENT_LOOP_LAG_INTERVAL_S` | `0.25` | How often the lag probe samples the loop. |
| `ODDJOB_STALL_LOG_S` | `2` | Stall watchdog: log a stall at least this long (seconds); `0` = off. Needs no OTel. |
| `ODDJOB_STALL_STACK_EVERY_S` | `30` | At most one stack per this many seconds; suppressed stalls still get their `unblocked after` line. |
| `ODDJOB_GC_FREEZE`, `ODDJOB_GC_FREEZE_AFTER_S`, `ODDJOB_GC_THRESHOLD` | off | GC tuning; see "Cyclic GC" above. |
| `ODDJOB_WEBOBS_CACHE_ROWS` | `1250000` | Parsed web exchanges the exposure ranking keeps in memory, across projects; see "Exposure web-pass cache" below. Needs no OTel. |
