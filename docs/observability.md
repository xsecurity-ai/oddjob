# Observability: traces and metrics to Grafana (or any OTLP backend)

Oddjob can export OpenTelemetry **traces** and **metrics** over OTLP. Both are
**off by default** and gated on one environment variable: set an OTLP endpoint
and they turn on together; leave it unset and the app behaves exactly as before
and pays nothing. There is no code switch and no site-config field for this —
it is an operational setting, and a telemetry token is a secret that should live
in the environment, not in the database the UI reads.

If you only ever want one of the two, you still set the one endpoint; splitting
the switch would be a second thing to misconfigure. The cost of the half you do
not look at is a few spans and counters the backend drops on the floor.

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
| `http.server.*` (duration, active requests, sizes) | **RED** — request rate, error rate, latency per route. The dashboard backbone. |
| `system.*`, `process.runtime.cpython.*` | CPU, memory, GC, and disk/network IO. `process.runtime.*` is this process (honest under a container limit); `system.*` is the box. |
| `oddjob.event_loop.lag` | Event-loop scheduling lag, last sample. |
| `oddjob.event_loop.lag.max` | **Worst lag since the last export** — the one to alert on. |

The **event-loop lag** gauges are the ones to watch, and the reason this exists.
Oddjob runs a single-worker uvicorn, so when any coroutine blocks the loop —
a heavy import throwing an exception per row was the real case — the *whole* app
freezes for every client at once, at 100% CPU, while looking "up". Request
latency alone reads that as a few slow requests; the lag gauge names it
directly: the time the loop spent unable to run a ready callback. Alert on
`oddjob.event_loop.lag.max` crossing, say, 0.5s.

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
| `OTEL_EXPORTER_OTLP_HEADERS` | *(unset)* | Auth header(s) for the backend, e.g. Grafana Cloud Basic auth. |
| `OTEL_SERVICE_NAME` | `oddjob` | Service name on every span and metric. |
| `OTEL_RESOURCE_ATTRIBUTES` | *(unset)* | Extra resource tags, e.g. `deployment.environment=prod`. |
| `OTEL_PYTHON_FASTAPI_EXCLUDED_URLS` | heartbeat, healthcheck, events, metrics | Request paths not to trace. |
| `ODDJOB_EVENT_LOOP_LAG_INTERVAL_S` | `0.25` | How often the lag probe samples the loop. |
