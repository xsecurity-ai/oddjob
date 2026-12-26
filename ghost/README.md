# Ghost

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](../docs/setup.md) · [Configuration](../docs/configuration.md) · [Environment variables](../docs/environment.md) · [PostgreSQL setup](../docs/postgresql.md) · [Upgrading and releases](../docs/upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | **What a Ghost is** · [Advanced Ghost configuration](../docs/ghosts.md) · [Scanners and tools](../docs/ghost-tools.md) · [Browse through a Ghost](../docs/ghost-proxy.md) · [Ghost traffic](../docs/ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](../docs/cloud-permissions.md) · [Cloud Ghosts](../docs/cloud-ghosts.md) |
| **AI** | [Agentic usage](../docs/agentic.md) · [MCP setup and usage](../docs/mcp.md) |
| **Develop** | [Local development](../docs/development.md) · [Unit tests](../docs/testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](../docs/CONTRIBUTING.md) |
| **Reference** | [Reference](../docs/reference.md) · [Importing](../docs/reference-importing.md) · [Software and CVEs](../docs/reference-software.md) · [Agent and Slack](../docs/reference-agent.md) · [Web UI](../docs/reference-ui.md) · [Test accounts](../docs/credentials-recorder.md) · [Recorder contract](../docs/credentials-desktop-contract.md) · [Observability](../docs/observability.md) · [Performance](../docs/performance.md) |

<!-- /toc -->

A Ghost is a single static binary that you put where scanning has to happen
from. It takes tasks from Oddjob, runs the scanners and sends the results back,
where they import themselves. It has no database and needs no inbound port.

```mermaid
flowchart LR
    oddjob[Oddjob] -- tasks --> ghost[Ghost] --> tools[nmap, masscan, nuclei, amass, httpx, katana ...]
    ghost -- results --> oddjob
```

**A Ghost belongs to one project.** It takes tasks only from that project, and
everything it finds goes there. A second engagement needs a second Ghost.

## Where a Ghost may be installed

**On attack infrastructure you own or control, and nowhere else.** Use a server
you rent, a VM in your own cloud account, a laptop on the engagement, or a host
the client gave you *for this purpose, in writing*. If you are unsure whether a
host counts, it does not.

**Never install one on a host you have compromised**, whether a target or a
pivot:

- It is a persistent, privileged process with a key to your Oddjob. Left on a
  client's machine, it is a backdoor with your name on it.
- It sends what it finds out of the client's network, by itself.
- Permission to test a host is not permission to install software on it.
- Engagements end, and `--restart unless-stopped` survives a reboot. You will
  not get it back.

### What it does to its host

| | |
|---|---|
| Runs as | root, or unprivileged with `CAP_NET_RAW` for SYN scans |
| Installs | missing scanners from a fixed list, with the system package manager |
| Listens on | nothing, unless you choose call-in mode or start a callback listener |
| Writes to | one working directory: identity, unsent results, scan output |
| Sends to | the Oddjob it enrolled with. It also asks `ifconfig.me` for its public address, which you can [turn off](../docs/ghosts.md#flags-and-variables). |

## Deploy one

In Oddjob, choose **Ghosts → Deploy a Ghost** and copy the enrollment token.
Then, on a Linux host with Docker:

```bash
docker run -d --name ghost --restart unless-stopped \
  --network host \
  --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN \
  --cap-add=NET_BIND_SERVICE --cap-add=SETUID --cap-add=SETGID \
  -e GHOST_SERVER=https://oddjob.example.com \
  -e GHOST_ENROLL_TOKEN=ghost_... \
  -v ghost-state:/var/lib/ghost/work \
  cr0n1cx/ghost:nightly run --name edge-01 --workdir /var/lib/ghost/work
```

The image contains the scanners. [`docker-compose.yml`](docker-compose.yml) in
this directory does much the same with Compose, without `SETUID` and `SETGID`.
To build the image yourself, run `docker build -t ghost-agent .` here.

**Proof scripts** need the same `SETUID`/`SETGID` (each runs as its own
throwaway uid) and `NET_ADMIN` (an unattended one is confined to its target by
iptables). Without them the Ghost does not report `script_sandbox`, and
findings are published without validation.

### Binary

The deploy dialog also offers a binary for Linux, macOS and Windows. Check the
host first, then run it:

```bash
./ghost check       # what this host can do, as JSON; exits 1 if something is missing
sudo GHOST_ENROLL_TOKEN=ghost_... ./ghost run --server https://oddjob.example.com
```

Prefer the environment to `--enroll` for the token: every user on a host can read
process arguments.

**Next:** [Advanced Ghost configuration](../docs/ghosts.md) covers routing,
regions, networking, parallelism and updates.
[Scanners and tools](../docs/ghost-tools.md) covers what each task runs.

## Remove it when you are done

Kill it from the Ghosts page, or stop the container and delete its volume. A
Ghost that cannot reach Oddjob for 12 hours removes what it installed and stops
for good: see `--max-silence`. To use that host again, run `ghost revive` and
enroll it with a new token.
