# Oddjob

**For authorized penetration testing and red teaming only.** See
[Authorized use](#authorized-use).

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | **Overview** · [Full setup](docs/setup.md) · [Configuration](docs/configuration.md) · [Environment variables](docs/environment.md) · [PostgreSQL setup](docs/postgresql.md) · [Upgrading and releases](docs/upgrading.md) · [Deployment files](deploy/README.md) · [Security](SECURITY.md) |
| **Ghosts** | [What a Ghost is](ghost/README.md) · [Advanced Ghost configuration](docs/ghosts.md) · [Scanners and tools](docs/ghost-tools.md) · [Browse through a Ghost](docs/ghost-proxy.md) · [Ghost traffic](docs/ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](docs/cloud-permissions.md) · [Cloud Ghosts](docs/cloud-ghosts.md) |
| **AI** | [Agentic usage](docs/agentic.md) · [AI work queue](docs/ai-queue.md) · [MCP setup and usage](docs/mcp.md) |
| **Develop** | [Local development](docs/development.md) · [Unit tests](docs/testing.md) · [Agent evals](backend/evals/README.md) · [Bugs and feature requests](docs/CONTRIBUTING.md) |
| **Reference** | [Reference](docs/reference.md) · [Importing](docs/reference-importing.md) · [Software and CVEs](docs/reference-software.md) · [Repositories](docs/repositories.md) · [Binaries](docs/binaries.md) · [Agent and Slack](docs/reference-agent.md) · [Web UI](docs/reference-ui.md) · [Trash](docs/trash.md) · [Test accounts](docs/credentials-recorder.md) · [Recorder contract](docs/credentials-desktop-contract.md) · [Observability](docs/observability.md) · [Performance](docs/performance.md) |

<!-- /toc -->

## Authorized use

Oddjob is offensive tooling. It scans, enumerates, captures traffic and stores
credentials.

- **Permitted:** authorized penetration tests, red team engagements, security
  research on systems you own or have written permission to test, and CTFs.
- **Not permitted:** use by nation-state actors or criminal hacking groups, as
  US law defines them, and anything that violates the Computer Fraud and Abuse
  Act or the equivalent law where you are.

Testing infrastructure without written authorization is a crime in most
countries. A project's scope lists are enforced: a task against a host outside
them is refused, and the refusal is recorded.

## What it is

Oddjob is where an engagement's data lives: targets, services, findings,
credentials, captured web traffic, notes and reports. "What do we know about
this host" has one answer, for the whole team.

You can use it in two ways:

| | You run | You get |
|---|---|---|
| **Reporting** | Oddjob | Import what your tools produced, triage it, write findings, export the report. Nothing of yours touches the target. |
| **Active engagement** | Oddjob and one or more **Ghosts** | All of that, plus scanning you drive from the UI. The results import themselves. |

Ghosts are optional, and so is the AI. Configure a model provider and an
[agent](docs/agentic.md) can answer questions about the engagement, draft
remediation and, if you allow it, test. An [MCP server](docs/mcp.md) gives the
same data to Claude Code or any other MCP client.

Oddjob owes its shape to
[lair-framework](https://github.com/lair-framework/lair), which established that
a team needs a shared datastore rather than a folder of scan output.

## How the pieces fit

```mermaid
flowchart LR
    you[Your browser] --> oddjob
    mcp[MCP client] --> oddjob
    subgraph server [Your server]
        oddjob[Oddjob: UI, API, task queue, agent] --> db[(PostgreSQL)]
    end
    oddjob -. optional .-> llm[Model provider]
    ghost1[Ghost, us-east] -- asks for work, sends results --> oddjob
    ghost2[Ghost, eu] -- asks for work, sends results --> oddjob
    ghost1 --> estate[Targets in scope]
    ghost2 --> estate
```

- **Oddjob** holds the data and the task queue.
- A **Ghost** is one static binary on infrastructure you control. It dials out
  to Oddjob, runs the scanners and sends the results back. It needs no inbound
  port and belongs to one project. Read
  [where a Ghost may be installed](ghost/README.md#where-a-ghost-may-be-installed)
  before you deploy one.
- **PostgreSQL** is the only database, and is in the Compose file.

## Quick setup

You need Git and Docker with the Compose plugin.

```bash
git clone https://github.com/xsecurity-ai/oddjob && cd oddjob
cp .env.example .env            # then set POSTGRES_PASSWORD in it
docker compose up -d            # builds the image, starts the app and database
```

The first build takes several minutes. Then open <http://127.0.0.1:8000> and
create the first account, which becomes the site administrator. Do this at
once: until that account exists, anyone who can reach the page can claim it.

Next:

1. [Full setup](docs/setup.md), to put it on a server your team can reach.
2. [Configuration](docs/configuration.md), to add a model provider, Slack or
   email.
3. [Advanced Ghost configuration](docs/ghosts.md), to start scanning.

## Security

Oddjob holds findings, credentials and captured traffic, including session
cookies. It binds to loopback by default and has no login rate limit of its own,
so do not publish it without a reverse proxy or a VPN in front. Read
[SECURITY.md](SECURITY.md) before you deploy it. To report a vulnerability,
[use GitHub's private form](https://github.com/xsecurity-ai/oddjob/security/advisories/new)
instead of opening an issue.

## License

Apache 2.0. See [LICENSE](LICENSE) and
[LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
