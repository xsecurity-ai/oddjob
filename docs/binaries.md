# Binaries

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · **Binaries** · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Compiled programs collected in a project, read by Ghidra: under
**Services > Repositories > Binaries**. Add a file, choose **Analyze**, and its
functions can be searched and read as C, by people and by AI tasks. **The file
is never run.**

Oddjob does not open such a file itself. An optional container does, and it is
off until an administrator turns it on.

## Turn it on

It needs 4 GB of memory while it reads a file, and about 1.3 GB of disk.

```bash
grep -q '^ODDJOB_GHIDRA_SECRET=.' .env || echo "ODDJOB_GHIDRA_SECRET=$(openssl rand -hex 32)" >> .env
echo "GHIDRA_IMAGE=cr0n1cx/oddjob:ghidra-develop" >> .env    # leave out to build it here
docker compose --profile ghidra up -d
```

This restarts the app, which has to learn the secret. The Binaries page says
when the worker is connected; `docker compose logs ghidra` says why it is not.
To turn it off, empty the secret and run
`docker compose --profile ghidra rm -sf ghidra && docker compose up -d`.

The worker is not updated with the app. Pull it now and then with
`docker compose --profile ghidra pull ghidra`, then `up -d` again.

| Setting | Default | |
|---|---|---|
| Site Config, Binaries | 100 MB, 5 GB, 30 minutes | Largest file, all files together, longest analysis. |
| `GHIDRA_MEMORY` | `4g` | The container's limit. Its working disk counts toward it. |
| `GHIDRA_HEAP` | `2G` | Ghidra's own share. |
| `GHIDRA_CPUS` | `2` | |
| `GHIDRA_GATEWAY_MODE` | `nat` | Set `isolated` on Docker 28 or later. See below. |

Memory is the usual reason a large file fails, and time the usual reason one is
incomplete. Measured with the defaults: a 70 KB program took 6 seconds; a 4.5 MB
library with 12,000 functions took under 2 minutes and 1.9 GB; a 35 MB compiler
with 46,000 functions used all 4 GB, and most of its functions were not reached
in 15 minutes. For files that size set `GHIDRA_MEMORY=8g`, `GHIDRA_HEAP=5G` and
a longer analysis.

## What is kept

One analysis for each file, by SHA-256, in each project. Adding the same bytes
again opens the one that is there. **Analyze again** replaces it.

Format, architecture, compiler, hashes, sections, imports, exports, up to 50,000
strings, and up to 20,000 functions with their callers, callees and C. What
Ghidra did not reach in time is counted on the page. C++ names stay mangled,
because the tool Ghidra uses for them is under the GPL and is left out. Raw
firmware without a header is not recognized.

The file and everything read from it are sealed in the database with
`ODDJOB_SECRET`: keep that key with the backup, or they cannot be opened.
Deleting a program is final, not a move to the trash. Deleting its project
deletes it too.

## Who may do what

| | |
|---|---|
| See that a file is there | read access |
| Read its code and strings, start an analysis | write access |
| Add, download or delete one | write access, signed in: not an API key or the assistant |
| AI tasks and MCP clients | the tools below, if `agent.source_code` allows models to read source |

`list_binaries`, `analyze_binary`, `binary_overview`, `binary_functions`,
`read_function` and `binary_strings` have the same names in the assistant and
over [MCP](mcp.md). Text from a program reaches a model marked as untrusted data.

## How it is contained

The file is hostile, and Ghidra reading it may be taken over.

- The container is on a network of its own with the app and nothing else, and
  no way out. It has a read-only root, no capabilities, a user that is not root,
  and limits on memory, processors and processes. Its working disk is in memory,
  cannot execute, and is emptied after each file.
- Its secret opens three calls: take the next file, fetch that file, send that
  answer. It is not told the file's name or project, and each run has a ticket
  that works for that file only, once.
- Ghidra runs as a separate process that is not given the secret and cannot read
  it from the one that has it. It is killed before its answer is opened.
- The server treats the answer as hostile: known fields only, each checked and
  capped, 64 MB in all. One wrong line refuses the whole of it. A wrong answer
  about its own file is still possible, so check what matters another way.

On that network the Docker host itself may still answer, on ports it listens on
for every address. Docker 28 and later can take that away: set
`GHIDRA_GATEWAY_MODE=isolated` before the first start, or run
`docker compose --profile ghidra down` first, because a network cannot be changed
in place.
