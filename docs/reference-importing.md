# Importing

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · **Importing** · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

How tool output becomes targets, services and findings, and what the importers
will not do.

## Importing tool output

Use the **Import** page, or the API:

```
GET  /api/scans/formats
POST /api/scans/import?project=CODE           {"content": "…", "format": "auto"}
POST /api/scans/import/upload?project=CODE    multipart file
```

| Format | Made by |
|---|---|
| `nmap` | `nmap -oX` |
| `masscan` | `-oX`, `-oJ` or `-oL` |
| `nessus` | Nessus or Tenable `.nessus` v2 |
| `metasploit` | `db_export -f xml` |
| `burp` | Scanner → Report issues → XML |
| `burphistory` | Proxy → HTTP history → select all → Save items |
| `bbot` | BBOT `-om json`. Only events in its scope (`scope_distance` 0) are read. |
| `nuclei` | `-jsonl` |
| `httpx` | `-json`. Also reads naabu JSONL. |
| `sarif` | SARIF 2.1, from semgrep, CodeQL, grype or osv |
| `trufflehog` | TruffleHog JSON |
| `cobaltstrike`, `mythic`, `merlin`, `sliver`, `havoc` | [C2 session lists](#c2-callbacks) |
| `crawl`, `gobuster`, `vhost`, `screenshot`, `testssl` | Ghost tasks |

`auto` detects the format from the content. If it cannot, the import is refused
with the list of formats rather than guessed.

Large files are streamed and imported in the background, so you can close the tab.
A 2.5 GB Burp history parsed in about 9 seconds at a steady 360 MB of memory.

### Only hosts you already have

**Imports are strict by default.** Data is written only for hosts the project
already has. The rest are listed with what each would bring ("431 URLs, 17
services"), and you choose:

| | |
|---|---|
| **Skip** | Discard its data. **The default.** |
| **Add as a new target** | Create it. |
| **Attach to an existing target** | Merge it, for example an address into its host name. |

The file is held on the server while you decide. This guards against importing one
client's data into another's project. `mode: "open"` turns it off for a deliberate
bulk load.

### The rules that apply to all of them

- **Only open ports are recorded.** A silent UDP port and a filtered one look the
  same, so `open|filtered` is not evidence.
- **`UNKNOWN`, never blank.** A port that answered but was not identified is named
  `UNKNOWN`. Blank means nobody looked.
- **Importing again updates.** A target is matched by host; a service by target,
  port and protocol; a finding by `external_id`, or else host, title and port.
- **A tool that did not look at a field does not erase it.**
- **Compromise is one-way.** A C2 callback marks a host as compromised, and no
  import clears that.
- **Unknown fields are kept** as JSON in `extra` or `scripts`.

### Per-tool notes worth knowing

- **nmap:** all OS guesses are kept, not only the best, with traceroute and NSE
  output for hosts and ports.
- **Metasploit:** adds credentials and what was exploited. A session marks the
  host compromised. It has no severities, so a vulnerability with references is
  `medium` and one without is `info`.
- **Nessus:** the `host-fqdn` tag names the host, so a scan by address merges with
  the DNS name. Service-detection plugins become services, not findings.
- **Burp issues:** the request and response pairs are left out. To import traffic,
  use Burp's proxy history.
- **Burp history:** a `.burp` project file cannot be read. Export with *Save
  items*. Requests are kept to 16 KB and responses to 48 KB.
- **nuclei:** the template's severity is trusted.

### C2 callbacks

C2 frameworks have no standard export, so give Oddjob the session list as JSON, as
JSONL, or wrapped in an object. Field names are matched without regard to case or
underscores.

| Framework | Fields read |
|---|---|
| Cobalt Strike | `id`, `computer`, `user`, `internal`, `external`, `listener`, `is64`, `ver`, `last`, `note` |
| Mythic | `agent_callback_id`, `host`, `user`, `integrity_level`, `payload_type`, `init_callback`, `last_checkin` |
| Merlin | `id`, `hostname`, `username`, `platform`, `ips`, `integrity`, `statuscheckin` |
| Sliver | `ID`, `Hostname`, `Username`, `UID`, `Transport`, `RemoteAddress`, `IsDead` |
| Havoc | `NameID`, `Hostname`, `Username`, `DomainName`, `InternalIP`, `Elevated`, `FirstCallIn` |

All become one kind of record, with integrity on one scale. Cobalt Strike's `last`
is milliseconds since the last check-in, not a date, so it is kept as
`last_checkin_ms_ago`. Merlin's loopback address is not used as the host's.

## Bulk import

`POST /api/bulk` creates or updates any mix of records in one project, in one
transaction. Sending it twice changes nothing.

```bash
curl -X POST localhost:8000/api/bulk -H "Authorization: Bearer msk_…" \
  -H 'Content-Type: application/json' -d '{
    "project": "FALCON-1",
    "targets":  [{"host":"web01.acme.example","ip_address":"192.0.2.10","alive":true}],
    "services": [{"host":"web01.acme.example","port":443,"name":"https"}]
  }'
```

Rows with an unusable host are skipped and listed in `errors`, and the rest are
saved. `created`, `updated` and `skipped` add up to what you sent.

`notes` says what the counts cannot. An address that is also in the
`ip_addresses` of a named target is still created as a target of its own, and the
note names the other one. A reverse lookup may later fold it into that target. Its
address keeps working in every path: it opens the one target that has it, or, when
several do, answers `404` with their names. Editing or deleting needs the target's
own name.

## Importing from Faraday

From `backend/`:

```bash
FARADAY_URL=… FARADAY_USER=… FARADAY_PASS=… \
ODDJOB_URL=… ODDJOB_USER=… ODDJOB_PASS=… \
uv run python faraday_sync.py [--only NAME,NAME] [--dry-run]
```

Each workspace becomes one project, and running it again updates. Hosts are named
by host name where Faraday has one. An archived workspace is unarchived, read and
archived again, even on an error or Ctrl-C, and the script checks at the end that
every workspace is as it was.

## Version, not banner

The Services table shows **Version**: what software is listening. The field is
still called `banner` in the API. **Notes** is separate, for what a person recorded
about the service.

## Alive is inferred from services

A host with an open service is alive, whatever its flag said. The inference only
goes up: an import that shows no open ports never marks a host down.

## Web addresses

The **Web** page appears once a project has an HTTP port. One row is one captured
exchange, not one URL: the same endpoint probed ten ways is ten pieces of evidence.
The UI groups them by URL. Importing the same file again adds nothing.

URLs are normalized. Letter case in the host and a default port do not matter; a
trailing slash and a query string do. Each row lists the tools that found it, and
whether something fetched it or only saw a link.

### The packet view

Select a URL to see its request and response. **A stored exchange is credential
material**: it can hold live session cookies. A body that was cut is marked
`truncated`. Listings never include bodies; `/api/web/{id}/packet` returns one.

**Replay** sends an edited request to a host that is already a target, and stores
the result as a new exchange.

**Headers.** `/api/web/{id}/headers` returns them parsed, with credential values
replaced by their length. `/api/web/headers/search` searches every host:

- `name=WWW-Authenticate&value=NTLM`
- `name=Strict-Transport-Security&absent=true`

`unindexed` in the answer says how many exchanges have not been read yet. Check it
before you believe an empty result. Noise such as `Date` and `ETag` is not indexed,
and searching for it is refused.

## Detect New Domains

A button above the Targets table suggests host names, with the reason for each. It
works from names the project already has and **sends no packets**.

| Source | Example | Score |
|---|---|---|
| `sequence` | `web01` exists, so `web02` | 80–85 |
| `environment` | `api-uat` exists, so `api-qa` | 75 |
| `label` | a first label used under the project's other domains | 45–80 |
| `sibling` | a known name under the parent domain | 20 |
| seeds | common names, only when little is known | 15 |

Searches are remembered, and rejected names do not come back. A suggestion becomes
a target only when you promote it, with `alive` unset, because nothing checked.
