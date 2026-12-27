# The AI work queue

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · **AI work queue** · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Every chat turn, task, session, proof draft, validation and triage is a job.
**AI → Tasks** lists them with what each waits for; `GET /api/jobs` and the
`list_ai_jobs` tool give the same list.

| Status | Meaning |
|---|---|
| Queued | Waiting for a slot, a Ghost, or a limit to free up. |
| Running | Holds a slot: a model is being asked or its tools are running. |
| Sleeping | Waiting on a Ghost task, a set time or another job's target. No slot, no model calls. |
| Waiting approval | A held call waits for a person. No slot. |
| Waiting for an answer | It [asked a person](agentic.md#when-a-task-asks-you) something. No slot, and the wait is not charged to its deadline. |
| Paused | A person paused it. |
| Completed, Failed, Cancelled | Ended. |

## Where things run

The model is always called by the server. A Ghost talks only to Oddjob and is
never given a model address or key. What the agent sends to a target goes
through a Ghost: queued tasks, request replay and proof scripts, under the same
scope, rules of engagement and approval rules as before. A job stays on one
Ghost; if that Ghost goes away, its queued tasks go to any other. Work whose
targets are only on IPv6 is not pinned to a Ghost without working IPv6.

A chat turn, an AI task and an agentic session run under the same approval rules.
A session also has holds of its own: see [Agentic testing](agentic.md).

The server still makes these connections itself. None is a tool a model can
call, or goes to a third party or your own infrastructure:

| Connection | Why |
|---|---|
| Model providers, web search, CT logs, vulnerability feeds, GeoIP, Slack, email, cloud APIs | Third-party services. |
| Fetching recorded web assets (standing upkeep) | Done by the server, not the agent; skipped for hosts only a Ghost may reach. |
| Takeover decoy check and listener reach test | Connect to your own Ghosts. |

## Limits

**Site Config → Agent** holds them for the site, the project's configuration for
one project. Only a signed-in person changes them: not an API key, not a model.

| Limit | Default |
|---|---|
| Maximum parallel agent tasks (site) | 6. One is kept for chat. |
| Parallel jobs (project) | none |
| Tokens and cost per 30 days (site, project) | none. Cost uses the prices on named connections. |

While other projects wait, a project gets no more than its share. Higher
severity goes first, then age. A Ghost carries AI jobs in half its slots and
keeps at least one slot free of scans.

## Sleep and wake

A task or session that waits gives its slot back. It is woken once, told what
happened: the task finished or failed, a call was approved or denied, or the
time passed. After 24 hours on one thing it stops waiting: held calls are
**denied**, never approved, and queued tasks are cancelled. Time asleep does not
count toward the minutes limit; nothing lives longer than 7 days.

## Control a job

A person can cancel any job; pause, resume, steer (a note for its next turn)
and retry a task or session; and set goals. The agent sets and closes goals
too, each with the evidence that it was met. Stopping a job cancels its queued
tasks.

Two jobs do not test one target at once. A job takes a lease on each target it
queues work against; the lease is shown on the job, renewed while it runs, freed
when it ends and expires on its own after 10 minutes.

## Model connections

The model in Site Config is one connection, called `site`. **Site Config →
Agent → More model connections** adds others; a stored key is never shown again.

* A project that chose no model of its own uses them in turn, least recently
  used first, and falls over to the next when one fails. When the `site` model
  is local, only local connections join in.
* A project with its own provider, model, server, key or profiles keeps them.
* A project pinned to one connection uses it and no other. If it is switched
  off, the project's AI work does not run.

Keep a project on a local model by pinning it or giving it its own provider.
Usage records which connection served each call; Health checks each one.
