# Web UI

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · **Web UI** · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

How the pages behave, where that is not obvious.

## Reports

Open **Reports** in a project and choose **New report**. A report is Markdown under
a report type. The built-in types are **Individual Finding** and **Daily Status**.
Project admins can copy or import a type and revise it. A report keeps the type
revision it was made with.

- **Draft with AI** writes from the findings or notes you select. Agents can save
  their own with `report_push`.
- **Every save is a revision.** History compares and restores. A save against an
  outdated revision is refused.
- **Lint** checks the draft and attachments, and must pass before you record a
  share or download the ZIP.
- **Export** as PDF, or as a ZIP with `report.md` and its files. The ZIP can have a
  password.
- **Review & sharing** records approval and who received the report. It sends
  nothing. A later save shows **Changed since shared** and needs approval again.
- **Archive** hides a report without deleting it. Reports from the older generator
  are there, read-only.

Agents start with `pack_index`, `pack_read` and `reports_guide`.

**Creating many at once.** In **New report**, every selector may be left
blank, and blank means no restriction: all findings, any severity, all
targets. **Create reports** makes reports for everything that matches.
Findings triaged false positive or verified benign never match; open, fixed
and closed ones do. **One report per** chooses what a report covers:

| value | one report covers | default for |
|---|---|---|
| `finding` | one finding on its target | finding report types |
| `target` | one target's matching findings | |
| `all` | every match, up to 100 targets | other report types |

Without authored Markdown each report is filled in from the stored finding
(description, affected target, severity, remediation) under the type's
required sections; sections Oddjob has no data for say "Not yet written."
Review them like any draft. With **Write each with AI**, the configured model
writes each one under the same rules as a single draft, one call per report,
checked against the project's token and turn budgets; a spent budget stops the
batch and keeps what was made. A drafted report takes at most 30 findings.

The server counts before creating. More than 10 reports needs confirmation:
the UI shows the total in a dialog, and the API refuses with 409 unless
`confirm_count` equals that total (a count that has changed is refused too).
One batch makes at most 500, and one batch runs per project at a time.
Creating again with the same selection creates a second set.

| route | does |
|---|---|
| `POST /api/reports/bulk/preview?project=` | count and breakdown; creates nothing |
| `POST /api/reports/bulk?project=` | create; 201 when done, 202 when running in the background |
| `GET /api/reports/bulk/{job_id}` | progress, created ids, failures |

All three need the role that creating one report needs (`user`; status needs
read access). Background progress is held in memory, so a restart ends the
batch: reports already created stay. MCP: `report_bulk_preview`,
`report_bulk_create`, `report_bulk_status`.

## Editing

Every grid has **Add**, and **Edit** and **Delete** for a selection. In a bulk edit,
tick the fields you want to change; the others are left alone. `host` and `port`
cannot be changed in bulk. If a selection spans projects, the rows you may edit are
changed and the rest are reported.

Deleted targets, findings and reports can be restored: [Trash](trash.md).

## Tables remember how you left them

Sort, filters, search, columns, page size and density are kept per table, in your
browser. When a remembered filter hides rows, a chip such as `filtered · 37 shown`
says so and resets it.

Lists are alphabetical, except ranked ones such as severity and roles. Those are in
`frontend/src/lib/sortOptions.ts`.

## Service actions

Select a **host** anywhere for its full record: ports, findings, proofs and notes.
Select a **port or service name** to list every host with it, or to explore it:
what listens there, its findings, and the hosts ranked worst first.

**Grab banner** is a stub. It needs `ODDJOB_ALLOW_ACTIVE_PROBES` and a scope check
in `backend/app/actions.py` that refuses everything for now, so it reports
`unavailable`. Scan with a Ghost instead.

## Layout

The left rail is navigation and collapses to icons. The header shows the project.
Both choices are kept in your browser.

**AI → Tasks** opens one task at `?aitask=<id>`. `&tab=` names its tab and
`&agent=` the session shown: a job id, or `oversight`. Without them it is the main
agent's session. The list holds tasks across a project and those on one target or
service; `?tab=queue` is all AI work. The former Sessions page redirects:
`/sessions?agenticSession=<id>` opens the task with that id.

The robot icon on Targets, Services and a target's page starts a task there, or
opens the one already open: see [Tasks on a target](agentic.md#tasks-on-a-target).

## Overview map

Scroll, pinch or use the buttons to zoom, down to a city block. Up close, streets and
buildings come from [OpenFreeMap](https://openfreemap.org), which needs no key.

- **Only zooming in close asks it for anything.** The world view is part of Oddjob. The
  browser then fetches the tiles in view from `tiles.openfreemap.org`, which therefore
  sees that browser's address and which area is being looked at. No host, finding or
  project is sent. To prevent it, block that name on your network: the built-in map stays.
- **A place comes from an IP address**, so it is right to about a city. The dashed circle
  is how far off it may be.

## Theme

**Profile → Appearance** has 24 themes, light, dark and retro, kept per browser.
**Neon Dreams** adds a glow, on themes where that stays readable.

For developers: every palette in `frontend/src/palettes.ts` fills the same 13
slots, which are roles and not literal colors. `neon.pink` is "primary accent",
even where it is navy. Changing theme remounts the page, so keep state in the URL
or in storage. `theme.contrast.check.mjs` holds each theme to a contrast floor.

## URLs

The URL is the app's state, so any page can be pasted to a colleague:

```
/projects                                                  the project list
/projects/ACME                                             its targets
/projects/ACME/vulns                                       its findings
/projects/ACME/targets/web01.acme.example                  one host
/projects/ACME/targets/web01.acme.example/services/tcp/443 one service
/config  /users  /profile                                  site-wide pages
```

A browser gets the app. Another client gets a redirect to the same path under
`/api`, so `curl -L` with a key returns the data. The routes are in
`frontend/src/lib/route.ts`.
