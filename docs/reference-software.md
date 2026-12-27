# Software and CVEs

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · **Software and CVEs** · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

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

### Where a library's version comes from

A script or stylesheet has a `version_source`. A stronger one is never replaced by a
weaker one:

| `version_source` | Means |
|---|---|
| `person` | recorded by hand, with `version_evidence` |
| `header` | the file's own opening comment, such as `/*! jQuery v3.6.0 */` |
| `url` or empty | the file name, the path or `?v=` |

A `?v=` is ignored when differently named files on the host share it, or when a page
on the host reports that version for another product, such as the CMS. The version is
then unknown, Known Software says so, and no CVE is matched to it. Findings already
filed from such a version stay for you to triage.

To record one yourself, use `record_library_version` or:

```bash
curl -X POST 'localhost:8000/api/web/assets/version?project=FALCON-1' \
  -H "Authorization: Bearer msk_…" -H 'Content-Type: application/json' -d '{
    "url": "https://app.acme.example/js/jquery.prettyPhoto.js?v=11.4.14",
    "version": "3.1.6", "evidence": "File header: Version: 3.1.6"}'
```

Add `page`, the page that loads it, for a file no crawl has seen. An empty `version`
takes yours back.

### Files behind a redirect

A finding in a script names the address that served the file, after redirects, which
is `final_url` on the asset. Files fetched before 0.17.3 did not keep it. To correct
their findings, queue them to be fetched and read again:

```bash
curl -X POST 'localhost:8000/api/web/assets/recheck-locations?project=FALCON-1&limit=200' \
  -H "Authorization: Bearer msk_…"
```

This sends one request per file to the client's hosts, at the usual pace and under
the scope check, so nothing does it for you. Repeat until `left` is 0.

### One finding, several files

When an opengrep rule matches the same code on the same line of several files, such
as a library served twice, that is one finding. Its evidence names one file and lists
the others under **Also in**. Different code in another file is a finding of its own.
A file stays with its finding when its content hash, version or `?v=` changes, and
leaves the list once it is read again without the match. A credential found by a
secret scanner is one finding per target, however many files it is in.

Before 0.18.2 files with different code shared a finding too. Upgrading changes
nothing by itself, and a finding keeps its triage, notes and PoCs. As files are read
again, a target gets at most 3 new findings for a rule and line, 25 a day and 100 in
all. Files beyond that are listed on the finding there is, under **where the rule
matched different code**. New findings wait in the usual queues for validation and
triage.

### Clean up what is not a product

Early versions stored three things as software that are not: bundle hashes and a
site's own file names, lists of products as one product, and scanner labels such as
"AspNet Version Disclosure". New ones are read correctly. An inventory import removes
file names that are still on an asset. The rest waits for a site admin to preview and
clean it. The preview changes nothing:

```bash
A='Authorization: Bearer <a site admin'"'"'s session token>'
U=localhost:8000/api/software/cleanup
curl -H "$A" "$U/preview?project=FALCON-1"             # one project at a time
curl -X POST -H "$A" -H 'Content-Type: application/json' \
  -d '{"confirm": "FALCON-1"}' "$U?project=FALCON-1"   # repeat with "run" until done
curl -H "$A" "$U/runs?project=FALCON-1"
curl -H "$A" -OJ "$U/runs/<run>/export"
curl -X POST -H "$A" "$U/runs/<run>/restore"
```

Cleaning and restoring need a person's session, not an API key. A deployment goes
only when nobody has worked on it and every observation behind it is one of these.
A scanner label's deployments move to the product it means (`would_move`), with their
evidence; one that the product already has is removed. `no_room` counts those left
where they are because the product is full. What is removed is stored with the
project and can be put back. A second preview or cleanup is refused with 409 while
one is running.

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
