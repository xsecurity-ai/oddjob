# Environment variables

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · **Environment variables** · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Every variable the server reads. Compose passes only three of them by itself:
see [how to set the others](configuration.md#set-a-variable-compose-does-not-pass).
A Ghost's variables are in
[Advanced Ghost configuration](ghosts.md#flags-and-variables).

## Core

| Variable | Default | |
|---|---|---|
| `ODDJOB_DATABASE_URL` | none, required | `postgresql://user:password@host:port/name` |
| `ODDJOB_SECRET` | generated | Signs sessions and seals cloud credentials. |
| `ODDJOB_GHIDRA_SECRET` | none | What the [Ghidra worker](binaries.md) signs in with, 32 characters or more. Unset is off. |
| `ODDJOB_SECRET_FILE` | `backend/.secret` | Where a generated secret is kept. In the image, `/app/backend/data/.secret`. |
| `ODDJOB_REPORT_KEY` | none | [Encryption key](configuration.md#encryption-keys). `ODDJOB_REPORT_KEY_VERSION` (`1`) numbers it. |
| `ODDJOB_MCP_NETWORKS` | none | Internal networks, as CIDRs separated by commas, where an [external MCP server](reference-agent.md#external-mcp-servers) may be. |
| `ODDJOB_SECRET_ENC_KEY` | none | [Encryption key](configuration.md#encryption-keys). |
| `ODDJOB_TOKEN_TTL_HOURS` | `12` | How long a sign-in lasts. |
| `ODDJOB_CORS` | the Vite dev server | Allowed browser origins, comma-separated. |
| `ODDJOB_MAX_RESULT_BYTES` | `268435456` | Largest result a Ghost may send. Keep nginx's `client_max_body_size` above it. |
| `ODDJOB_GOOGLE_CLIENT_ID`, `_CLIENT_SECRET`, `_REDIRECT_URI` | none | Fallback for the Google settings in Site Config. |
| `ODDJOB_PROXY_TLS_PUBLIC_PORT` | `proxy.tls_port` | The port browsers use for the [Ghost proxy](ghost-proxy.md), written into its PAC file. Compose sets it from `PROXY_TLS_PORT`. |
| `ODDJOB_GEOIP_DIR` | `/var/lib/oddjob/geoip` | Where GeoLite2 files are kept. |
| `ODDJOB_VERSION` | the `VERSION` file | The version to report. |

The image's entrypoint also reads `HOST`, `PORT`, `LOG_LEVEL` and
`FORWARDED_ALLOW_IPS` (`127.0.0.1`): the proxies whose forwarded client address
is believed.

## Database

| Variable | Default | |
|---|---|---|
| `ODDJOB_AUTO_MIGRATE` | `1` | From source only: `0` stops the app migrating at startup, so it refuses to start if a migration is pending. The Docker image always migrates. |
| `ODDJOB_POOL_SIZE`, `ODDJOB_POOL_OVERFLOW` | `10`, `20` | Connections kept, and extra ones allowed. |
| `ODDJOB_IDLE_IN_TX_TIMEOUT_S` | `300` | PostgreSQL ends a transaction left idle this long. `0` disables it. |

## Background workers

`0` turns one off.

| Variable | Default | |
|---|---|---|
| `ODDJOB_STANDING_ORDERS` | `1` | [Standing orders](configuration.md#standing-orders). |
| `ODDJOB_IMPORT_WORKER` | `1` | Imports of Ghost results. |
| `ODDJOB_MISSION_WORKER` | `1` | Missions and agentic sessions. |
| `ODDJOB_SOFTWARE_REFRESH` | `20` | Seconds of quiet before the software inventory is rebuilt. |
| `ODDJOB_VERSION_MATCH` | `1` | Matches versions to CVEs, every `ODDJOB_VERSION_MATCH_EVERY` (`300`) seconds. |
| `ODDJOB_VENDOR_LOOKUP` | on | Vendor lookups by the agent. |
| `ODDJOB_SECRET_AUTOVERIFY` | `1` | Checks whether found secrets work, every `ODDJOB_SECRET_AUTOVERIFY_STEP` (`15`) seconds. |
| `ODDJOB_SLACK_DIGEST` | `1` | Slack digests. |
| `ODDJOB_REAP_EVERY` | `20` | Seconds between checks for tasks held by a lost Ghost. |
| `ODDJOB_CANCEL_ACK_GRACE` | `90` | Seconds a Ghost has to confirm a cancellation. |

## Agent

| Variable | Default | |
|---|---|---|
| `ODDJOB_TASK_TOKEN_BUDGET`, `ODDJOB_TASK_TURN_BUDGET` | `0` | Limits for one task. `0` is no limit. Site Config wins over these. |
| `ODDJOB_RUN_TOKEN_BUDGET`, `ODDJOB_RUN_TURN_BUDGET` | `0` | The same, for one run. |
| `ODDJOB_FRAME_UNTRUSTED_OUTPUT` | on | Marks tool output as untrusted data for the model. Leave it on. |
| `ODDJOB_ALLOW_ACTIVE_PROBES` | off | Allows [service actions](reference-ui.md#service-actions), which are still a stub. |
| `ODDJOB_DECEPTICON_TOKEN` | none | Token for the Decepticon import client. |
| `ODDJOB_SLACK_API` | Slack | Another Slack API base URL, for tests. |

The [MCP client](mcp.md#stdio-variables) has its own.

## Secret and code scanning

| Variable | Default | |
|---|---|---|
| `ODDJOB_OPENGREP` | `/usr/local/bin/opengrep` | The scanner run over captured scripts. `ODDJOB_OPENGREP_HOME` and `ODDJOB_OPENGREP_RULES` go with it. |
| `ODDJOB_TRUFFLEHOG` | found on `PATH` | The secret scanner. |
| `ODDJOB_DS_FILE_TIMEOUT_S` | `120` | Longest scan of one file. |
| `ODDJOB_DS_MAX_FILES_PER_WORKER` | `256` | Files before a scan process is replaced. |

## Observability and performance

| Variable | Default | |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | Turns on [telemetry](observability.md). |
| `ODDJOB_OTEL_METRICS_PROFILE` | `full` | `lean` exports a short allowlist. |
| `ODDJOB_EVENT_LOOP_LAG_INTERVAL_S` | `0.25` | How often lag is sampled. |
| `ODDJOB_STALL_LOG_S`, `ODDJOB_STALL_STACK_EVERY_S` | `2`, `30` | [The stall watchdog](performance.md#the-stall-watchdog-which-code-held-the-loop). |
| `ODDJOB_GC_FREEZE`, `ODDJOB_GC_FREEZE_AFTER_S`, `ODDJOB_GC_THRESHOLD` | off | [Garbage collection](performance.md#cyclic-gc-measured-and-tuning-behind-switches). |
| `ODDJOB_WEBOBS_CACHE_ROWS` | `1250000` | [The exposure cache](performance.md#exposure-web-pass-cache). |

## Tests only

| Variable | Default | |
|---|---|---|
| `ODDJOB_TEST_PG` | none | An admin URL. Unset, the runner starts a throwaway container. |
| `ODDJOB_TEST_PG_IMAGE` | `postgres:18-alpine` | That container's image. |
| `ODDJOB_SUITE_TIMEOUT` | `420` | Seconds a suite may take. |
| `ODDJOB_ALLOW_LOOPBACK_TARGETS` | off | `1` accepts `127.0.0.1` as a target. |
| `ODDJOB_DB_NULLPOOL` | off | No connection pool. |
