# Deployment files

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](../docs/setup.md) · [Configuration](../docs/configuration.md) · [Environment variables](../docs/environment.md) · [PostgreSQL setup](../docs/postgresql.md) · [Upgrading and releases](../docs/upgrading.md) · **Deployment files** · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](../docs/ghosts.md) · [Scanners and tools](../docs/ghost-tools.md) · [Browse through a Ghost](../docs/ghost-proxy.md) · [Ghost traffic](../docs/ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](../docs/cloud-permissions.md) · [Cloud Ghosts](../docs/cloud-ghosts.md) |
| **AI** | [Agentic usage](../docs/agentic.md) · [MCP setup and usage](../docs/mcp.md) |
| **Develop** | [Local development](../docs/development.md) · [Unit tests](../docs/testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](../docs/CONTRIBUTING.md) |
| **Reference** | [Reference](../docs/reference.md) · [Importing](../docs/reference-importing.md) · [Software and CVEs](../docs/reference-software.md) · [Repositories](../docs/repositories.md) · [Agent and Slack](../docs/reference-agent.md) · [Web UI](../docs/reference-ui.md) · [Test accounts](../docs/credentials-recorder.md) · [Recorder contract](../docs/credentials-desktop-contract.md) · [Observability](../docs/observability.md) · [Performance](../docs/performance.md) |

<!-- /toc -->

What is in this directory, and which page explains it.

| File | What it does | Guide |
|---|---|---|
| [`install.sh`](install.sh) | Starts the stack behind nginx on a named host | [Full setup](../docs/setup.md) |
| [`nginx/oddjob.conf`](nginx/oddjob.conf), [`nginx/oddjob-proxy.conf`](nginx/oddjob-proxy.conf) | TLS, headers and the login rate limit | [Full setup](../docs/setup.md#3-add-tls-and-the-proxy) |
| [`nginx/oddjob-connect.conf`](nginx/oddjob-connect.conf) | TLS for the Ghost proxy | [Browse through a Ghost](../docs/ghost-proxy.md#straight-at-the-server) |
| [`docker-compose.autoupdate.yaml`](docker-compose.autoupdate.yaml) | Follows a published image tag | [Upgrading](../docs/upgrading.md#update-automatically) |
| [`pg17-to-18.sh`](pg17-to-18.sh) | Moves a PostgreSQL 17 volume to 18 | [PostgreSQL setup](../docs/postgresql.md#upgrade-from-postgresql-17) |

nginx's `client_max_body_size` (512 MB in the supplied config) must stay above
`ODDJOB_MAX_RESULT_BYTES` (256 MB). Otherwise nginx refuses a large Ghost result
before Oddjob can fail the task with a reason.
