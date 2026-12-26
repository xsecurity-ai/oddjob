# Ghost traffic

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · **Ghost traffic** · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

**Upgrade note:** Existing proxy grants are revoked on upgrade to Argon2id.
Project admins must issue replacement grants and update their proxy clients.
Historical traffic keeps its grant attribution. Ghost keys are unchanged.

Open **Ghosts → Traffic** as a project admin. The table covers every Ghost in
the selected project, including historical rows. A site admin can select
**All projects** to see the combined feed. Filter by Ghost, target or TLS SNI,
destination port, ingress type, or decision. Select a row to see why it was
admitted or refused, what was observed during relay, and the byte counts when available.

Switch to **By target** for totals by project and requested destination (host
or IP), across all matching ports. The view shows admitted and refused
connections, connections with recorded byte transfer, distinct Ghosts, and the most recent attempt. Select a target to
open its connections without clearing your filters. This is an observed traffic
view, not an inventory of every target in the project's scope.

## What this records

One row per recorded SOCKS5 or HTTP CONNECT proxy attempt. Older rows show
**Unknown** because the proxy didn't record which listener received them.
`outcome=allowed` means admitted by policy, not that the target was reached.
Use `relay_state` separately: `transferred` means nonzero recorded bytes, not
application success; `not_relayed` means a known pre-relay failure;
`closed_no_bytes` means a relay closed with measured zero bytes; `refused`
means no admission; and `unobserved` means no definitive relay measurement.
Null counts mean not measured. TLS payloads are not captured by the proxy;
plain-HTTP exchanges the proxy captured remain in **Web**. This is not a host
packet monitor: direct scanner, shell, desktop, and other Ghost traffic do not
appear here and are not subject to the controls below. Attempts without a
project remain in the separate site-admin unscoped proxy log.

## Controls

Under a project, **Proxy controls** applies to both proxy listeners and all
Ghosts assigned to that project. Set a project-wide cap and/or per-asset caps
in new connection admissions per rolling 60 seconds. Empty means unlimited;
use **Block** to reject all new admissions at that level. The project and asset
restrictions both apply; neither can allow a destination denied by project
scope. An asset key matches the exact normalized requested hostname or IP
across ports, not aliases, resolved addresses, or TLS SNI. IPv4-mapped IPv6
literals use the equivalent IPv4 rule. Admissions that
fail to relay still count. These controls do not throttle bytes or requests
within an already-open tunnel or close existing streams. Changes are audited.

## REST and MCP

| REST | MCP | What it does |
| --- | --- | --- |
| `GET /api/ghosts/traffic` | `traffic_search` | Search, newest first; combine `agent_id`, `transport`, `host`, `port`, `outcome`, `grant_id`, `since`, and `until`. |
| `GET /api/ghosts/traffic/targets` | `traffic_targets` | Summarize matching records by project and requested destination. Uses `limit` and `offset` to page target groups. |
| `GET /api/ghosts/traffic/{connection_id}` | `traffic_get` | Read a single row by ID under the same permissions. |
| `GET /api/ghosts/traffic/policy` | — | Read the project's proxy controls. |
| `PUT /api/ghosts/traffic/policy` | — | Replace the policy; pass the `revision` returned by GET as a query parameter. A stale revision returns `409`. |

Pass `project` as a query parameter (or named MCP argument). Only a site admin
can omit it for search or inspection, and it is always required for policy.
`transport` accepts `socks5`, `http_connect`, or `unknown`. `host` is a literal,
case-insensitive substring of the requested host or the observed TLS SNI.
For an exact destination drill-down, use `target` on the connection list
with the key and project code returned by the target summary.
Attribute a connection using `project_code` and `agent_id`; display names
can repeat. `grant_id` is the associated grant when recorded; null means no
association was retained. Use REST or MCP for attribution; the in-product
assistant does not have these admin-only audit tools.
`since` and `until` are inclusive ISO 8601 timestamps. Search returns `rows`,
`total`, `limit`, and `next_cursor`. Pass `next_cursor` as `cursor` with the
same filters to page older rows. This avoids shifts when newer connections are
added, but is not a frozen snapshot: TLS SNI can become available when a
connection closes. Return to the first page to pick up late matches that sort
before the current cursor. Offset pagination is also supported; don't combine
a cursor with a nonzero offset.

Example policy body:

```json
{
  "blocked": false,
  "connections_per_minute": 120,
  "assets": {
    "app.acme.example": {"connections_per_minute": 10},
    "maintenance.acme.example": {"blocked": true}
  }
}
```
