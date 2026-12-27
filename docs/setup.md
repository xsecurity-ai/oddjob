# Full setup

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · **Full setup** · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

This page puts Oddjob on a Linux server that your team reaches over HTTPS. To
try it on your own machine, the [quick setup](../README.md#quick-setup) is
enough.

You need Docker with the Compose plugin, nginx, certbot, and a DNS name you can
point at the server.

```mermaid
flowchart LR
    people[Browsers and Ghosts] -- 443, TLS --> nginx
    subgraph host [Your server]
        nginx -- 127.0.0.1:8000 --> app[Oddjob] --> db[(PostgreSQL)]
    end
```

nginx supplies what Oddjob does not have: TLS and a login rate limit. Compose
binds PostgreSQL to `127.0.0.1`, and nothing outside the server needs it.

## 1. Start the stack

```bash
git clone https://github.com/xsecurity-ai/oddjob && cd oddjob
cp .env.example .env
openssl rand -hex 24            # put this in .env as POSTGRES_PASSWORD
docker compose up -d
curl -s 127.0.0.1:8000/api/auth/setup-required     # {"setup_required":true}
```

Keep the password to letters and digits, because Compose puts it in a URL. Leave
`BIND_ADDRESS` at `127.0.0.1`, so only nginx reaches the app.

This builds the image locally. To run a published one, set `ODDJOB_IMAGE` first:
see [Choose an image](upgrading.md#choose-an-image).

## 2. Create the admin account

The first visitor to an empty install creates the site administrator without
signing in. Do it now, over a tunnel, before the server has a public name:

```bash
ssh -L 8000:127.0.0.1:8000 you@your-server     # then open http://localhost:8000
```

## 3. Add TLS and the proxy

Point the DNS name at the server, then:

```bash
cp deploy/nginx/oddjob.conf        /etc/nginx/sites-available/oddjob
cp deploy/nginx/oddjob-proxy.conf  /etc/nginx/snippets/
sed -i 's/oddjob.example.com/YOUR-HOST/g' /etc/nginx/sites-available/oddjob
ln -s /etc/nginx/sites-available/oddjob /etc/nginx/sites-enabled/
certbot --nginx -d YOUR-HOST
nginx -t && systemctl reload nginx
```

`sudo ./deploy/install.sh YOUR-HOST` does steps 1 and 3 in one go. It keeps an
existing `.env` and is safe to run again. It leaves the admin account to you, so
create that account the moment it finishes.

## 4. Set the base URL

In **Site Config → Site**, set the base URL (`site.base_url`) to
`https://YOUR-HOST`. It decides:

- whether the session cookie is `Secure`, and whether HSTS is sent;
- the host in the sign-in links that Oddjob emails.

## 5. Check it

```bash
# Neither the app nor the database answers directly: expect refusals or timeouts.
curl -m 5 http://YOUR-HOST:8000/
nc -zvw 5 YOUR-HOST 5433

# HSTS is on.
curl -sI https://YOUR-HOST/ | grep -i strict-transport-security

# Sign-in is rate limited: five 401s, then 429.
for i in $(seq 1 8); do
  curl -s -o /dev/null -w "%{http_code} " -X POST \
    -H 'Content-Type: application/json' \
    -d '{"username":"x","password":"y"}' https://YOUR-HOST/api/auth/login
done; echo
```

If the last check prints `401` eight times, the limit is not applied and
passwords can be guessed.

## 6. Add a project and a Ghost

1. Under **Projects**, create a project and enter its scope.
2. Under **Ghosts**, choose **Deploy a Ghost** for a host you already have, or
   **Deploy to the cloud** once a [cloud account](cloud-permissions.md) is
   configured.

Ghosts use the same public URL. The nginx config does not rate-limit their
traffic, because that would drop results. Next:
[Advanced Ghost configuration](ghosts.md).

## What this does not give you

- **Backups.** `pgdata` is a Docker volume. Losing it loses the engagement: see
  [Back up](postgresql.md#back-up).
- **An IP allowlist.** Add `allow` and `deny` in nginx, or put the server behind
  a VPN.
- **A record of what nginx refused.** Only nginx's access log has that.
