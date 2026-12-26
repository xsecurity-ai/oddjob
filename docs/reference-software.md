# Software and CVEs

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · **Software and CVEs** · [Repositories](repositories.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

What the project's hosts run, how sure Oddjob is, and what is known to be wrong
with it.

## Exposure: what to look at first

The **Exposure** tab groups software by product and version across the project, so
nmap's "Apache httpd" and httpx's "Apache HTTP Server" are one row. Each has:

- **How sure the version is:** established (a researcher said so), reported (a
  scanner's banner), family (`2.4.x`), distribution build (fixes are often
  backported) or unknown.
- **CVEs in range.** Counted only when the version is inside the range NVD
  records. A bound that cannot be compared is shown as such and not scored.
- **A priority from 0 to 100**, with its reasons: known exploitation, CVSS, public
  exploits, EPSS and how many hosts. It is weighted by how sure the version is, and
  halved for client-side libraries.
- **Confirm:** a nuclei task limited to the CVEs in range, through the usual scope
  checks.

## Software and agent handoffs

Select a product for its version, documents, evidence, files and nuclei templates.
A version a scanner reports is evidence, never a verified version. Attaching a
template stores it; it does not run it or change the version.

Agents use the same records. Start with `software_guide`, then
`list_known_software` and `get_software_intel`. `read_software_artifact` reads one
record, `register_software` adds a product, `import_software_inventory` rebuilds
the inventory and `update_software_intel` makes one change. A `409` means somebody
else changed it: read again and merge.

The workflow is in the
[oddjob-software skill](../backend/skills/oddjob-software/SKILL.md). `software_guide`
returns the same text, so an agent does not need a checkout.

## Where inventory comes from, and keeping it current

Sources are service products, web technology labels, JavaScript libraries, nuclei
technology matches and Oddjob's own fingerprint rules. Each is kept with its
source.

The inventory rebuilds itself after `ODDJOB_SOFTWARE_REFRESH` seconds (`20`)
without new data. If that conflicts with an edit somebody is making, the edit wins.

### Fingerprint rules

Rules are in
[`backend/app/fingerprints/rules.yaml`](../backend/app/fingerprints/rules.yaml). A
rule names a product and vendor, is `strong` or `weak`, and matches the title,
body, headers, cookie names, path or asset URLs. It may extract a version.

To add one:

1. Append it with an ID that will never be reused, and one sentence on what it
   reads. Only add a rule you have seen a real response for.
2. Add a match and a near miss to `backend/tests/fingerprinttest.py`, with
   invented data.
3. Preview it with
   `POST /api/software/fingerprints/run?project=ACME&dry_run=true`.

A changed file makes the server read every exchange again.

## Exploits and CVEs, held locally

Oddjob keeps its own copy of Exploit-DB and the NVD list and matches against that.
**Looking something up therefore tells nobody what the client runs.** The lookup
routes take a product and version, never a host.

Turn it on under **Site Config → Site** (`vulnfeed.enabled`), or sync now:

```bash
curl -X POST -H "Authorization: Bearer $KEY" "$ODDJOB/api/vulnfeeds/sync?source=all"

curl -H "Authorization: Bearer $KEY" \
     "$ODDJOB/api/vulnfeeds/leads?product=Apache+httpd&version=2.4.49"
```

Exploit-DB takes seconds. The first NVD sync fetches about 300,000 records and can
resume; a free NVD API key makes it ten times faster. Both refresh daily.

| `version_match` | Means |
|---|---|
| `exact` | The CVE names this version. |
| `product only` | It covers every version, so it says nothing about yours. |
| `unknown` | NVD has not analyzed it. |

Every answer includes the age of the feed. A feed that never synced says so,
instead of returning an empty list.

**These are leads, not findings.** Banners are often wrong, and a patched host can
report the same version as an unpatched one. Confirm them on the target.
