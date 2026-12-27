# Trash

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · **Trash** · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

A deleted target, finding or report goes to its project's trash for 30 days. It is
out of every list, count, export, report, search and AI context from that moment,
and can be restored with everything it had. Then it is purged: deleted for good.

Everything else (services, proofs, web pages, credentials, notes) is deleted for
good when you delete it by itself.

## False positives

A finding marked **false positive** goes to the trash, whoever or whatever gave the
verdict: a person, an AI tool or a proof that disproved it. The notice offers **Undo**.
**Verified benign** stays in the list.

- **A later scan does not file it again** while it is in the trash. What the scan found is
  kept hidden instead, also after the one in the trash is purged.
- **Restoring it clears the verdict** to *needs investigating*. With the verdict left on, it
  would go straight back.
- **A project that keeps no trash** (retention `0`) keeps false positives in its list,
  because a verdict must not destroy evidence. So does a closed project.
- Proofs are not written for findings marked false positive or verified benign.

## Restore

**Undo** in the notice right after a delete, or **Trash** in the project's menu:
search, restore one or many, or delete permanently. Any contributor can restore.

What comes back has the ids it had, with its relations, tags, triage, log book and
timeline.

| Deleted | Goes with it |
|---|---|
| Target | Services, findings, proofs, web pages with captured traffic and screenshots, notes, log book, timeline, intel files, tags, credential assignments, DNS records, takeovers, shells, agentic sessions |
| Finding | Evidence, stored secret, tags, version matches. Its proofs stay on the host and are linked to it again |
| Report | Revisions, files, activity. It comes back archived |

What cannot come back:

- **Tasks.** Queued and running Ghost tasks for the host alone are canceled, and are
  not queued again. A queued task for several hosts goes on without this one. One
  already running on several hosts cannot be stopped for one of them. A domain
  enumeration stays: it is about the zone.
- **Links to something else that is gone by then**, such as a service or user deleted
  meanwhile. The answer says how many rows were left out (`not_restored`).
- **Sharing you ended before the delete.** A target another project also has is only
  taken out of this project. Nothing goes to the trash; share it again to get it back.

### When it is there again

- **A target with the same name exists.** Restore offers to merge the deleted one into
  it. A merge carries services, findings, proofs, web pages, intel, log book and
  timeline, but not DNS records, takeovers, screenshots, WAF observations or
  credential assignments. For an exact restore, delete the new one first.
- **The same finding exists.** Refused, naming it. Delete that one first.
- **A finding's host is in the trash too.** Restore the host first, or both together.
  If the host was merged into another, the finding follows it.

### When a scan finds a deleted host

The trash neither brings it back nor blocks it. The scan or import follows the
project's scope and import rules, as for any host, and records a new target. Its
timeline says that one with this name is in the trash, and the Trash page shows
**found again**. To keep a host out, put it on the out-of-scope list.

## How long

| Where | Who | Values |
|---|---|---|
| **Site Config → Site → Trash retention** (`trash.retention_days`, default 30) | Site admin | 0 to 365 days |
| **Project settings → Trash** | Project admin | Follow the site, or 0 to 365 days |

`0` is **No retention**: a delete is permanent at once. Delete dialogs and tool previews
say which applies.

Lowering it asks first, and says how many items the next purge removes and when.
Nothing is removed while you save. The purge runs hourly and a minute after a start. It
counts from the time of the delete, with the retention in force at that moment, so
raising the value before a purge saves what was due. If the site's value cannot be
read, projects that follow it are not purged.

Only a signed-in person can change it. No AI tool, MCP call or API key can, since a
lower value destroys evidence.

## Delete permanently

A project admin can delete single items, or empty the trash after typing the project's
code. No tool can do this either.

- **Closing a project** (complete or archived) removes its trash at the next purge, after
  you confirm. Opening it again before then keeps the items.
- **Deleting a project** deletes its trash with it.

## Secrets and backups

An item keeps the secrets and captured traffic it held, in the same database and as
encrypted as before. The API and the tools list items by name, never by content.
A purge deletes the rows and the file contents in them.

Backups are whole copies of the database, so they include the trash, and a purge does not
reach into those you already have. To be rid of something for good, let its backups
expire too. The space on disk is reused after the next vacuum.

## API and tools

| Route | |
|---|---|
| `GET /api/projects/{code}/trash` | List: `q`, `kind`, `sort`, `order`, `limit`, `offset` |
| `POST /api/projects/{code}/trash/restore` | `{"ids": [], "merge": false}` |
| `POST /api/projects/{code}/trash/purge` | For good: `{"ids": []}`, or `{"confirm": "CODE"}` for all |
| `GET`, `PUT /api/projects/{code}/trash/retention` | `{"days": 7, "confirm": true}`; `null` follows the site |
| `GET /api/projects/{code}/trash/retention/preview?days=7` | What a value would remove |

`DELETE` of a target, finding or report takes an optional `reason`, and answers with
`trash_ids` and `retention_days`. Tools: `list_trash` and `restore_from_trash`,
which waits for a person's approval because it can undo a person's delete.

## How it works

`backend/app/trash.py` moves the rows out of their tables into `trash_rows`, instead of
marking them deleted. A query that forgets about the trash therefore cannot show a
deleted record. Which tables belong to a record is read from the foreign keys, so a new
table is covered when it is added. `tests/trashtest.py` fills every such table and
looks for what is left.

A target with more than 10,000 rows is moved by the `trash` worker in pieces of 2,000, and
is still listed until that is done. A restart continues where it stopped. The Health page
shows the worker. The audit log has an entry for each delete, restore and purge.
