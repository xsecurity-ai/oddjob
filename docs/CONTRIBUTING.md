# Bugs and feature requests

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · **Bugs and feature requests** |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Open an issue at
[github.com/xsecurity-ai/oddjob/issues](https://github.com/xsecurity-ai/oddjob/issues).
Search first, and use one issue for each problem.

**Found a vulnerability in Oddjob?** Do not open an issue.
[Report it privately on GitHub](https://github.com/xsecurity-ai/oddjob/security/advisories/new):
see [Security](../SECURITY.md#reporting-a-vulnerability).

## Never include client data

This repository is public, and so is everything in an issue: text, logs,
screenshots and attachments. Deleting it later does not undo that. Leave out:

- customer and engagement names, project codes and codenames;
- host names, domains, IP addresses and URLs of targets, or of your own Oddjob;
- findings, credentials, tokens, captured traffic and scan output;
- names, email addresses and Slack channels.

Replace them with invented values: `ACME`, `web01.acme.example`, `192.0.2.10`,
`2001:db8::10`. Invent them from scratch, because a lightly edited capture still
identifies its source. The same applies to code, tests, commit messages and pull
requests.

Before you post, read it once more as if you were the client.

## Report a bug

```markdown
**What happened:** the exact error, with hosts and names replaced
**What I expected:**
**Steps to reproduce:** from an empty project, with invented data
**Version:** from Site health (Oddjob, and the Ghost if one is involved)
**Setup:** Docker or source, browser, Ghost OS
**Logs:** only the lines that matter, cleaned
```

Useful places to look:

```bash
docker compose logs --since 10m app      # the server
docker logs --since 10m ghost            # a Ghost
```

Logs contain host names and request paths. Clean them line by line.

If you cannot reproduce it with invented data, describe the shape of the data
instead: "an nmap file with 40,000 closed UDP ports".

## Request a feature

Say what you are trying to do, what you do today, and what would be better. The
problem helps more than a proposed design. Say whether it affects what is sent to
a target, because that needs scope and rules-of-engagement checks.

## Send a change

For anything larger than a fix, open an issue first. Then follow
[Local development](development.md#open-a-pull-request).
