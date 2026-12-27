# Security

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](README.md) · [Full setup](docs/setup.md) · [Configuration](docs/configuration.md) · [Environment variables](docs/environment.md) · [PostgreSQL setup](docs/postgresql.md) · [Upgrading and releases](docs/upgrading.md) · [Deployment files](deploy/README.md) · **Security** |
| **Ghosts** | [What a Ghost is](ghost/README.md) · [Advanced Ghost configuration](docs/ghosts.md) · [Scanners and tools](docs/ghost-tools.md) · [Browse through a Ghost](docs/ghost-proxy.md) · [Ghost traffic](docs/ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](docs/cloud-permissions.md) · [Cloud Ghosts](docs/cloud-ghosts.md) |
| **AI** | [Agentic usage](docs/agentic.md) · [AI work queue](docs/ai-queue.md) · [MCP setup and usage](docs/mcp.md) |
| **Develop** | [Local development](docs/development.md) · [Unit tests](docs/testing.md) · [Agent evals](backend/evals/README.md) · [Bugs and feature requests](docs/CONTRIBUTING.md) |
| **Reference** | [Reference](docs/reference.md) · [Importing](docs/reference-importing.md) · [Software and CVEs](docs/reference-software.md) · [Repositories](docs/repositories.md) · [Binaries](docs/binaries.md) · [Agent and Slack](docs/reference-agent.md) · [Web UI](docs/reference-ui.md) · [Trash](docs/trash.md) · [Test accounts](docs/credentials-recorder.md) · [Recorder contract](docs/credentials-desktop-contract.md) · [Observability](docs/observability.md) · [Performance](docs/performance.md) |

<!-- /toc -->

## Reporting a vulnerability

[Report it privately on GitHub](https://github.com/xsecurity-ai/oddjob/security/advisories/new),
with enough detail to reproduce it. You can also get there from the
repository's **Security** tab with **Report a vulnerability**. Only you and
the maintainers can see the report.

Please do not open a public issue for anything exploitable, and do not put
client data in a report: use placeholder hosts such as `app.acme.example`.

You can expect an acknowledgement within three working days and an
assessment within ten. If you want to disclose publicly, tell us when —
we would rather coordinate than be surprised, and we will not ask you to
wait indefinitely.

## What this software holds

Oddjob is an engagement data store. A deployment in use contains:

- findings, including unfixed ones, for systems belonging to a client
- credentials recovered during testing
- captured HTTP requests and responses, **including session cookies and
  authorization headers**
- scope documents and client contact details

Treat an Oddjob instance as being as sensitive as the engagements inside
it. A compromise is a client-notification event, not an internal
inconvenience.

## Deploying it safely

**Do not expose it to the internet by itself.** Oddjob has no rate
limiting, no brute-force lockout and no WAF. Prefer a host reachable only
over a VPN or a private network. If it must have a public name, put nginx
in front as in [Full setup](docs/setup.md), which adds TLS and a login
rate limit. Slack uses Socket Mode by default, so answering questions
there does not require an inbound port.

**Set `site.base_url` to an `https://` URL.** HSTS, `upgrade-insecure-
requests` and the `Secure` flag on the session cookie are all derived
from it. Left on plain http they are deliberately switched off, because
sending HSTS from a dev server teaches the browser to refuse the thing
you are developing.

**Keep the signing secret secret.** `ODDJOB_SECRET`, or the generated
`.secret` file, signs session tokens and seals stored cloud credentials;
anyone holding it can mint a session for any user.

**Some data is stored in plain text** unless you set
[encryption keys](docs/configuration.md#encryption-keys). Entries on the
Credentials page always are.

**Back up the database, and treat the backup the same way.** It is the
engagement.

## What is deliberately dangerous

Some of this tool's behavior would be a vulnerability in other software
and is the point here. It is bounded, and the bounds matter:

- **Request replay** sends an arbitrary HTTP request you have edited.
  The destination host must already be a target in the same engagement.
  Without that restriction the endpoint is an authenticated open proxy
  for anyone with an account.
- **The agent** can read everything in an engagement and, when
  `agent.allow_writes` is on, create notes, targets and findings. A
  reader cannot gain write access through it whatever the site setting
  says. From Slack it can change data only on projects listed in
  `slack.chat_write_projects`, which is empty by default.
- **Imported files are untrusted.** XML is parsed with `defusedxml`:
  external entities are refused and internal entity expansion is blocked
  — a 331-byte document expands to 1 MB without it.
- **Uploaded programs are hostile**, and never run. Only the optional Ghidra
  container opens one: [how it is contained](docs/binaries.md#how-it-is-contained).

## Secrets in this repository

There are none, and there should never be. `.gitignore` excludes the
database, `.secret`, `pg.env`, `.env`, keys and scanner output. Tokens
appearing in source are documentation placeholders such as
`xoxb-project-override`.

Hostnames in tests and examples use `*.acme.example` and similar. **Do
not commit a real client's hostnames, IP ranges or findings**, including
in a test fixture or a code comment. This repository is public; a client
name in it discloses who the engagement was with.

## Supported versions

This is pre-1.0 and moves quickly. Fixes land on `main`; there are no
maintained release branches yet.
