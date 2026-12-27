# Browse through a Ghost

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · **Browse through a Ghost** · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

A Ghost can carry your browser's traffic, so that a request reaches the target
from the Ghost's address instead of yours. You point the browser at Oddjob, and
Oddjob passes the stream to the Ghost over a tunnel the Ghost opened.

This is a route into a client's network, so it is off until you do all three
steps.

## 1. Turn on the listener

**Site Config → Site → SOCKS5 proxy through ghosts.**

| Port | Speaks | For |
|---|---|---|
| `8443` (`proxy.port`) | SOCKS5 or plain HTTP CONNECT | an SSH tunnel, or nginx in front |
| `8444` (`proxy.tls_port`) | HTTP CONNECT inside TLS | a browser pointed straight at the server |

Compose publishes both. Leave `proxy.bind` at `0.0.0.0`: it is the address
*inside* the container. What the outside can reach is set by
`PROXY_BIND_ADDRESS` (`127.0.0.1`) and `PROXY_TLS_BIND_ADDRESS` (`0.0.0.0`) in
`.env`.

If a port is already taken on the host, the container does not start at all.
Check with `ss -ltn | grep 844`, and change `PROXY_PORT` or `PROXY_TLS_PORT`.

## 2. Allow it on the Ghost

Both halves are needed, so that neither side alone can turn a Ghost into a proxy:

- in Oddjob, **Ghosts → that Ghost → Proxy**;
- on the Ghost, start it with `--proxy` or `GHOST_PROXY=1`.

The Proxy dialog says which half is missing. The Ghost then dials out and
`proxy_connected` becomes true.

## 3. Create a credential

**Ghosts → that Ghost → Proxy → New credential.** The password is shown once. The
credential works for that one Ghost and is not an Oddjob login. Give it an expiry.

## Connect

### Through an SSH tunnel

This needs no certificate:

```bash
ssh -N -L 8443:127.0.0.1:8443 you@your-server
curl --proxy socks5h://USER:PASS@127.0.0.1:8443 https://intranet.acme.example/
```

In Firefox, under **Settings → Network Settings → Manual proxy configuration**,
set SOCKS v5 host `127.0.0.1`, port `8443`, and turn on **Proxy DNS when using
SOCKS v5**.

Resolve names at the far end: `socks5h`, not `socks5`, and the Firefox option.
Otherwise your own machine resolves them, and scope is checked against an
address instead of the name.

### Straight at the server

SOCKS5 sends its password in the clear, so **never publish port 8443**. Use
CONNECT inside TLS, one of two ways:

- **nginx holds the certificate** (preferred). Put
  [`deploy/nginx/oddjob-connect.conf`](../deploy/nginx/oddjob-connect.conf) in
  nginx's `stream { }` block, not `http { }`, and set the certificate paths. It
  listens on `9443`, because Docker holds `8443`. Browsers and curl use `9443`.
- **Oddjob holds it.** Set `proxy.tls_cert` and `proxy.tls_key` to paths inside
  the container. A browser offers no way past a bad proxy certificate, so a
  self-signed one must be imported on every machine.

```bash
curl --proxy https://USER:PASS@your-server:8444 https://intranet.acme.example/
```

Firefox needs a proxy auto-config (PAC) file for this. Write one and enter its
address under **Automatic proxy configuration URL**:

```js
function FindProxyForURL(url, host) { return "HTTPS your-server:8444"; }
```

Never add `DIRECT` to it: if the proxy were down, the browser would reach the
target from your own address.

When Oddjob holds the certificate it writes this file for you, with the port from
`PROXY_TLS_PORT`. Reading it needs a session or an API key, so save it and host it
where the browser can fetch it:

```bash
curl -H "Authorization: Bearer msk_..." https://your-server/api/ghosts/proxy.pac
```

To check the listener itself, expect `407 Proxy Authentication Required`:

```bash
printf 'CONNECT example.com:443 HTTP/1.1\r\n\r\n' | \
  openssl s_client -quiet -connect your-server:8444 -servername your-server
```

## What it refuses

| | |
|---|---|
| A host out of scope | Each destination passes the same scope check as a task. |
| No credential, or SOCKS4 | It is never an open proxy. |
| BIND and UDP ASSOCIATE | Only CONNECT is supported. |
| A Ghost that is not connected | Reported as "network unreachable", which is not a refusal. |

## Records and revocation

Every connection is recorded, allowed or refused: who, which Ghost, where, and how
much. HTTPS contents are never captured. See [Ghost traffic](ghost-traffic.md) to
search the record and to limit or block connections.

If a credential leaks, use **Proxy → Revoke**. It stops working on the next
connection.
