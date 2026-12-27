# Advanced Ghost configuration

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · **Advanced Ghost configuration** · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Read [What a Ghost is](../ghost/README.md) first. It covers where one may be
installed and how to deploy it.

## Flags and variables

`ghost run` takes these. Use the environment for anything secret.

| Flag | Environment | |
|---|---|---|
| `--server` | `GHOST_SERVER` | Oddjob's URL. |
| `--enroll` | `GHOST_ENROLL_TOKEN` | One-time token, exchanged for an identity. |
| `--name` | | The name in the UI. Default: host name and OS. |
| `--workdir` | `GHOST_WORKDIR` | Holds the identity and unsent results. Keep it across restarts. |
| `--parallel` | `GHOST_PARALLEL` | Tasks at once. `0`, the default, sizes it from the host. |
| `--heartbeat` | | How often to ask for work. Default `15s`, at least `1s`. |
| `--max-silence` | `GHOST_MAX_SILENCE` | After this long without reaching Oddjob, uninstall and stop. Default `12h`; `0` never does. |
| `--proxy` | `GHOST_PROXY=1` | Agree to carry [proxy traffic](ghost-proxy.md). Off by default. |
| `--public-ip-url` | `GHOST_PUBLIC_IP_URL` | Who to ask for this host's public address. `off` asks nobody. |
| | `GHOST_IPV6` | `auto`, the default, tests [IPv6](#ipv6). `on` says it works without a test, `off` says it does not. |
| `--insecure` | `GHOST_INSECURE=1` | Skip TLS verification. |
| `--allow-plaintext` | | Allow `http://` to a server that is not this host. |
| `--listen`, `--advertise`, `--call-in-key` | `GHOST_ADVERTISE`, `GHOST_CALL_IN_KEY` | [Call-in mode](#how-it-reaches-oddjob). |
| `--key` | `GHOST_KEY` | Callback key, for a Ghost that is already enrolled. |
| | `GHOST_HOST_SHELL` | `0` stops operators opening a terminal on the Ghost's host. On by default. |
| | `GOMEMLIMIT`, `GHOST_MEM_SHARE` | [Memory](#memory). |
| | `GHOST_NUCLEI_TEMPLATES` | Where nuclei's templates are. |
| | `GHOST_BROWSER`, `GHOST_DISPLAY_PREFIX` | [The live browser](ghost-tools.md#the-live-browser). |

The other commands are `check`, `install`, `lookup`, `rdns`, `revive` and
`version`. `ghost <command> -h` lists their flags.

## How it reaches Oddjob

**Callback** is the default. The Ghost dials out over HTTPS and polls. It needs no
open port.

**Call-in** is for a host that Oddjob can reach but that should not wait for its
next poll. Oddjob calls the Ghost to say "ask now". The call carries no work:
tasks still arrive over the Ghost's own outbound connection.

```bash
ghost run --server https://oddjob.example.com --enroll ghost_... \
  --listen 0.0.0.0:7777 --advertise https://this-host:7777
```

The enrollment token works once and expires soon. The Ghost trades it for a key
pair, and each side pins the other's key. After that, message bodies are sealed
end to end, so a proxy that intercepts TLS sees nothing. If an enrollment fails
after the token was used, make a new token.

## Which Ghost gets a task

Set this per project under **Ghosts → Routing**.

| Mode | A task goes to | Use it when |
|---|---|---|
| **mesh** | any online Ghost | always, unless you have a reason |
| **primary** | the online Ghost with the lowest priority number. If it stops, the next takes over. | all traffic must come from one address |
| **geo** | a Ghost that serves the task's region | traffic must come from a certain country or network |

### Regions

You declare regions on both sides, because looking them up would send the
client's addresses to a third party.

1. **Ghosts → Edit → Regions**: comma-separated names, such as `jp`, `us-east` or
   `client-dmz`.
2. Set the project to `geo`.
3. Give each task a region when you queue it.

In `geo` mode, a task without a region is refused, and a Ghost without regions
gets no pooled work.

## How many tasks at once

A Ghost works this out from its host every minute, and takes the smaller of:

- four tasks a core, because most of a scan is waiting on the network;
- available memory, less 64 MB, at 128 MB a task.

The result is between 1 and 32. In a container, the container's own memory limit
counts. The Ghosts page shows the number and the reason for it.

- `--parallel 8` overrides it. The Ghost warns, but obeys, if memory looks short.
  On a small host that can get it killed: one amass run can use over 400 MB.
- A project can set its own ceiling for each Ghost, and one per kind of task. The
  lowest number wins. Neither is set by default.
- amass may fill at most half the slots.
- A Ghost with two or more slots keeps one free of scans, for work the
  [agent](agentic.md) queues.

## Memory

katana, httpx, gobuster, vhost, amass, dnsx and
[Oddjob's own checks](ghost-tools.md#oddjobs-own-checks) run inside the Ghost's
process. To avoid being killed by the kernel, it sets itself a soft limit at startup:

| Situation | Limit |
|---|---|
| `GOMEMLIMIT` is set | that |
| The container has a memory limit | 70% of it |
| Neither | 70% of the host's memory, divided by `GHOST_MEM_SHARE` (default `4`) |

Set `GHOST_MEM_SHARE=1` on a host that runs a single Ghost. Above 85% of its
limit, a Ghost takes no new work until it is under 75%.

If a Ghost is killed in the middle of a task, it says so when it starts again. The
task is requeued without losing an attempt, up to five times.

## Networking

Keep `--network host`. Without it the Ghost:

- **cannot catch a callback**, such as a reverse shell or an SSRF request, because
  nothing outside can reach its private address;
- **reports an address** that appears in nobody's logs;
- **cannot reach** the other networks its host is on.

Scanning, crawling and reporting still work.

The cost is that `NET_ADMIN` then applies to the host's own network stack. Use a
host dedicated to the engagement. Docker Desktop on macOS and Windows does not
give a container the machine's real network, so run Ghosts on Linux.

### IPv6

A Ghost tests its IPv6 when it starts and every 15 minutes: it needs a route and
an answered connection, to the public address service or else to Oddjob. An
address on an interface is not enough. The Ghosts page shows the result, and
the address it sends from, beside the IPv4 one.

- **A target with only an IPv6 address** goes only to a Ghost whose IPv6 works.
  With none, the task waits. The reply to queueing it says so at once, and
  **Site health → Waiting work** does after an hour.
- **A target with both** goes to any Ghost. On one without IPv6 the result says
  `NOT TESTED` for the IPv6 side.
- **A Ghost too old to test its IPv6** counts as one without it.
- On a network with IPv6 but no way to the internet, set `GHOST_IPV6=on`.

Without `--network host`, a container normally has no IPv6.

### Capabilities

| Capability | For |
|---|---|
| `NET_RAW`, `NET_ADMIN` | SYN scans, OS detection, masscan |
| `NET_BIND_SERVICE` | Callback listeners on low ports |
| `SETUID`, `SETGID` | The jailed terminal, which drops to an unprivileged user; proof scripts, which each run as a throwaway user |

Without raw sockets, nmap falls back to a connect scan without OS detection, and
the Ghost is not offered masscan. `ghost check` tells you what a host has. On
Windows, raw sockets need Npcap.

Proof scripts also need `NET_ADMIN` and a writable `/etc/hosts`: a read-only
script that runs without approval is confined by iptables to the finding's host
and port, with capped connections and bytes and no DNS. A Ghost without these
does not report `script_sandbox`, and findings are published without
validation. See [what the sandbox does and does
not do](reference.md#what-the-sandbox-does-and-does-not-do).

### Which address is which

`outbound_ip` always comes with `outbound_ip_source`. Only trust it as your
egress address when the source is `public-service` or `host-route`. A
`container-internal` address means nothing outside that host. `platform` is what
the binary was built for; `host_platform` is the machine beneath the container,
and is empty when that cannot be determined.

## Cancel a task

Cancel from the task table, `POST /api/ghosts/tasks/{id}/cancel` or the
`cancel_ghost_task` tool. A queued task is removed. A running one is stopped on
the Ghost's next heartbeat: scanners get `SIGTERM`, then `SIGKILL` after ten
seconds. Partial output is kept on the task and is not imported. If the Ghost
does not confirm within 90 seconds, Oddjob closes the task itself.

## Keep it current

An older Ghost ignores options it does not know, so check **Site health** for
stale versions before you rely on a new one. To update by hand, pull the new
image and recreate the container with the same volume.

[`docker-compose.autoupdate.yaml`](../ghost/docker-compose.autoupdate.yaml) does
it for you, from `ghost/`:

```bash
GHOST_IMAGE=cr0n1cx/ghost:nightly GHOST_SERVER=https://oddjob.example.com \
  docker compose -f docker-compose.yml -f docker-compose.autoupdate.yaml up -d
```

- `GHOST_IMAGE` must be a published tag. A local build is never updated.
- Identity and unsent results survive. A running scan starts again, so the target
  sees it twice.
- Prefer `nightly` to `develop`: this is the part that sends packets.
- It mounts the Docker socket, which amounts to root on the host. **On a host the
  client provided, put that in the rules of engagement, or update by hand.**
