# Observability

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · **Observability** · [Performance](performance.md) |

<!-- /toc -->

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

To find **which code** blocked the loop, read
[the stall watchdog's log lines](performance.md#the-stall-watchdog-which-code-held-the-loop).
It is always on and needs no telemetry.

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
| `ODDJOB_OTEL_METRICS_PROFILE` | `full` | `lean` = the bounded allowlist above; anything unrecognized is `full`, with a warning. |
| `OTEL_METRIC_EXPORT_INTERVAL` | `60000` | Export interval, ms; also the ghost-task sampling interval. |
| `OTEL_EXPORTER_OTLP_HEADERS` | *(unset)* | Auth header(s) for the backend, e.g. Grafana Cloud Basic auth. |
| `OTEL_SERVICE_NAME` | `oddjob` | Service name on every span and metric. |
| `OTEL_RESOURCE_ATTRIBUTES` | *(unset)* | Extra resource tags, e.g. `deployment.environment=prod`. |
| `OTEL_PYTHON_FASTAPI_EXCLUDED_URLS` | heartbeat, healthcheck, events, metrics | Request paths not to trace. |
| `ODDJOB_EVENT_LOOP_LAG_INTERVAL_S` | `0.25` | How often the lag probe samples the loop. |
| `ODDJOB_STALL_LOG_S` | `2` | Stall watchdog: log a stall at least this long (seconds); `0` = off. Needs no OTel. |
| `ODDJOB_STALL_STACK_EVERY_S` | `30` | At most one stack per this many seconds; suppressed stalls still get their `unblocked after` line. |
| `ODDJOB_GC_FREEZE`, `ODDJOB_GC_FREEZE_AFTER_S`, `ODDJOB_GC_THRESHOLD` | off | GC tuning: see [Performance](performance.md#cyclic-gc-measured-and-tuning-behind-switches). |
| `ODDJOB_WEBOBS_CACHE_ROWS` | `1250000` | Parsed web exchanges the exposure ranking keeps in memory, across projects; see [Performance](performance.md#exposure-web-pass-cache). Needs no OTel. |
