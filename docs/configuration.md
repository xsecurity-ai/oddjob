# Configuration

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · **Configuration** · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Oddjob is configured in three places:

| Where | For | Who |
|---|---|---|
| `.env` and the environment | what is needed before the database opens: ports, the database, keys | whoever runs the server |
| **Site Config** in the UI | everything for the whole install: sign-in, email, the model provider, Slack | site admins |
| **Project settings** in the UI | one engagement: scope, rules, standing orders, overrides | project admins |

## The .env file

Compose reads `.env` next to `docker-compose.yml`. Only `POSTGRES_PASSWORD` is
required.

| Variable | Default | |
|---|---|---|
| `POSTGRES_PASSWORD` | none | Required. A long random value. |
| `BIND_ADDRESS`, `APP_PORT` | `127.0.0.1`, `8000` | Where the app listens on the host. |
| `POSTGRES_PORT` | `5433` | Where the database listens, on `127.0.0.1`. |
| `ODDJOB_IMAGE` | `oddjob:local` | [Which image](upgrading.md#choose-an-image) to run. |
| `ODDJOB_SECRET` | generated | Signs sessions. See [Encryption keys](#encryption-keys). |
| `LOG_LEVEL` | `info` | |
| `PROXY_BIND_ADDRESS`, `PROXY_PORT` | `127.0.0.1`, `8443` | The [Ghost proxy](ghost-proxy.md), plain. |
| `PROXY_TLS_BIND_ADDRESS`, `PROXY_TLS_PORT` | `0.0.0.0`, `8444` | The Ghost proxy, inside TLS. |
| `POSTGRES_*` | | [Database tuning](postgresql.md#tune-it). |

### Set a variable Compose does not pass

Compose gives the app only `ODDJOB_DATABASE_URL`, `ODDJOB_SECRET` and
`LOG_LEVEL`. Putting any other `ODDJOB_*` variable in `.env` has no effect. Add
it in `docker-compose.override.yml`, which Compose loads by itself:

```yaml
services:
  app:
    environment:
      ODDJOB_REPORT_KEY: ${ODDJOB_REPORT_KEY}
      ODDJOB_MAX_RESULT_BYTES: "536870912"
```

Every variable is listed in [Environment variables](environment.md).

## Site Config

The page is built from `backend/app/settings_spec.py`, and each field explains
itself. These are the ones to know about:

| Group | Set this |
|---|---|
| **Site** | **Base URL**, as soon as the server has a name: [why](setup.md#4-set-the-base-url). Exploit and CVE feeds (`vulnfeed.enabled`), geolocation, web search and certificate transparency lookups are all off until you turn them on. Retention is set here too. |
| **Identity** | Google sign-in, its allowed domains and self-registration. |
| **Email (SMTP)** | Needed for invitations and magic-link sign-in. |
| **Database** | Tests a connection string. It [does not switch databases](postgresql.md#use-your-own-server). |
| **Agent** | The model provider and its budgets: [Agentic usage](agentic.md#choose-a-model-provider). |
| **Slack** | The bot token, channel naming, and whether the bot answers questions: [Slack](reference-agent.md#slack-routing). |
| **Amass data sources** | API keys for passive subdomain sources. |
| **Cloud accounts** | Credentials to launch Ghosts: [Cloud permissions](cloud-permissions.md). |

SMTP, Google and database settings must pass **Test** before you can save them.
Secrets are write-only: an empty box means "unchanged".

### Retention

| Setting | Default | |
|---|---|---|
| `audit.retain_days` | 7 | Audit log |
| `tasks.output_retain_days` | 14 | Raw output of finished tasks. Imported data stays. |
| `llm_call_contents.retain_days` | 30 | Text of model calls. `0` records none. |
| `trash.retention_days` | 30 | Deleted targets, findings and reports: [Trash](trash.md). `0` keeps none. A project can set its own. |
| `events.retain_days`, `agent_debug_logs.retain_days`, `task_resource_samples.retain_days` | 0 | `0` keeps them forever. |

## Project settings

- **Scope.** Names, addresses, ranges and cloud identifiers, in or out. The
  server checks every task against it.
- **Rules of engagement.** An engagement window, and the highest impact allowed:
  read-only, state-changing or destructive. A noise profile paces requests per
  host: `quiet` 0.5 a second, `balanced` 2, `aggressive` 10.
- **Overrides.** A project can use its own model provider, Slack workspace and
  cloud account.

### Standing orders

Standing orders queue work by themselves when a target appears. All are off by
default. Each runs once per subject and passes the same scope check as a manual
task. A site that [could not be tested](ghost-tools.md#gobuster-and-virtual-hosts)
may be tried again after 7 days.

| Field | Does |
|---|---|
| `auto_amass` | Enumerates subdomains of scope domains. |
| `auto_resolve_ips`, `auto_reverse_dns` | Looks up addresses and names. |
| `auto_nmap` | Port-scans new hosts: `top100` or `full`. |
| `nmap_aggressive` | Adds `-O -A` to those TCP scans. On by default, once `auto_nmap` is. |
| `auto_httpx`, `auto_vhost` | Fingerprints web services, finds virtual hosts. |
| `auto_web` | `crawl`, `gobuster` or `both`. |
| `auto_nuclei` | `vuln`, `tech`, `both`, `confirm` or `both+confirm`. |
| `auto_version_confirm` | Runs a nuclei check when a version matches a CVE. |
| `auto_poc` | Has the agent write and run a script proof for findings at or above a severity. |
| `auto_triage` | Has the model triage new findings. On by default, once a model is set. |
| `agentic_testing` | Has the agent test each host once its scans finish: [sessions](agentic.md#agentic-testing-sessions). |
| `kitchen_sink` | The scanning ones at their fullest. Not `auto_poc` or `agentic_testing`. |

Nothing reviews what `auto_poc` writes before it is sent. Turn it on only where
that is acceptable.

## Encryption keys

Generate each with `openssl rand -hex 32`. Set it in the environment, and back it
up apart from the database.

| Variable | Protects | If you lose or change it |
|---|---|---|
| `ODDJOB_SECRET` | Sessions and stored cloud credentials. It also names the resources Oddjob creates at DigitalOcean, Google Cloud and Azure. | Everyone is signed out, cloud credentials must be entered again, and those resources are orphaned. |
| `ODDJOB_REPORT_KEY` | Report attachments, and test accounts and recordings, which are refused without it. | They cannot be read. |
| `ODDJOB_SECRET_ENC_KEY` | Secrets attached to findings, and captured web bodies. | They cannot be read. |

`ODDJOB_SECRET` is generated into the `secret` volume when unset. The other two
are off until you set them. Without them, attachments, finding secrets and
captured bodies are stored in plain text.

`ODDJOB_SECRET_ENC_KEY` seals new rows only. To seal what is already there, run
these from `backend/`. Each is a dry run until you add `--apply`:

```bash
PYTHONPATH=. uv run python ../scripts/encrypt-finding-secrets.py
PYTHONPATH=. uv run python ../scripts/encrypt-web-bodies.py
```

Entries on the Credentials page are always stored in plain text. Treat the
database and its backups as secret.
