# Reference

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | **Reference** · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

The data model, access rules and API. Other subjects have their own pages:

- [Importing](reference-importing.md): formats, strict mode, web traffic
- [Software and CVEs](reference-software.md)
- [Agent and Slack](reference-agent.md)
- [Web UI](reference-ui.md): reports, tables, themes, URLs

## Model

```
Project 1---* Target 1---* Service        a port and a service are one row
                     1---* Vuln           shown as "finding"
                     1---* Poc
                     1---* WebAddress     one captured exchange
```

- A **project** is identified by its `code`, such as `FALCON-1`.
- A **target** is unique by host within a project, not across projects. It can be
  shared with other projects.
- A **service** is unique by target, port and protocol.
- **alive** has three values: `null` not checked, `true` answered, `false` checked
  and silent.

More of the vocabulary and tables is in [CONTEXT.md](../CONTEXT.md).

### Targets come in three kinds

| Kind | Identified by | A blank address means |
|---|---|---|
| `host` | host name or IP address | not resolved yet |
| `mobile` | bundle or package ID | nothing to resolve |
| `cloud` | host name, ARN or resource path | it may have none |

### What is not a host

Wildcards, regular expressions, and anything with spaces or a slash are refused as
a host. A value in `ip_address` that is not an address is dropped.

## Auth

- **Every route needs a session**, apart from first-run setup, sign-in, and the
  files that show the sign-in page. Middleware enforces it, so it covers the API
  documentation and unknown paths too. Slack's HTTP routes and Ghost routes check
  their own signatures.
- A browser without a session is sent to sign in and then returned to its page. An
  API call gets `401`.
- Three credentials work: the session cookie, a bearer JWT, and an API key
  (`msk_…`), made under **Profile → API keys**.
- Roles are `readonly`, `user` and `admin`, granted for each project to a user or a
  group. The highest applies. Without one, the project answers `404`.
- Site admins are the members of the `site-admins` group, which cannot be emptied.
- **Google sign-in** is set up in Site Config. A new Google account sees nothing
  until somebody grants it a project.

## Users

Site admins create, disable and delete accounts. Project admins manage only the
members of their own projects, and see names but not the account list. You cannot
delete or demote yourself.

## Magic-link sign-in

Available once SMTP works. A site admin creates an account and chooses **Invite**.
The link works once, for 15 minutes, and only its hash is stored. Requesting one
always answers `202`, so it does not reveal whether an account exists. A person can
be sent one every 60 seconds and three in 15 minutes.

## Site Config

Rendered from `backend/app/settings_spec.py`. The settings are in
[Configuration](configuration.md#site-config).

### Test before save

SMTP, Google and database settings must pass **Test** with the exact values in the
form before they can be saved. Clearing the main field turns an integration off and
needs no test. Slack is not tested. The SMTP test sends a real message.

Secrets are write-only: the API says only whether one is set. The database string
is shown with its password masked, so you can see where it points.

## Security headers

They are derived from `site.base_url` and sent on every response.

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'`, no inline scripts, no framing |
| `Strict-Transport-Security` | only when the base URL is `https` |
| `X-Frame-Options`, `X-Content-Type-Options` | `DENY`, `nosniff` |
| `Referrer-Policy` | `no-referrer`, so targets never see this host |
| `Permissions-Policy` | everything denied |
| `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` | `same-origin` |
| `Cache-Control` | `no-store` under `/api/` |

Inline styles are allowed, because the UI library needs them.
`site.frame_ancestors`, `site.extra_origins` and `site.hsts_days` relax the
defaults.

## Credentials

Kept for each project, in plain text. `readonly` callers see that a secret exists
but not its value. The UI hides each one until you reveal it, and search does not
look inside them.

[Provisioned test accounts](credentials-recorder.md) are separate and are always
encrypted.

## Timeline

Every target has one, from `GET /api/targets/{project}/{host}/timeline`.

| Kind | What |
|---|---|
| `discovered` | First seen, and by what |
| `note` | Written by a person |
| `scan` | Output from a tool |
| `service`, `change`, `status` | Ports, fields, and `alive` or compromised changing |
| `vuln`, `poc`, `credential` | Something attached |

People can add only `note` and `scan`. Entries are never edited.

## Target Intel

The maintained picture of one target, as a small tree of text files. It is for
what is understood now, not for each attempt (the log book) or each issue (a
finding). Every tree has a README and a read-only `AGENTS.md` with the rules for
writing in it. A shared target has one shared tree. Do not put secrets or raw
captures in it. See the [design](spec/target-intel.md).

## The resource tree

```
GET /api                                           start here
    /api/projects/{project}/targets
    /api/projects/{project}/targets/{target}
    /api/projects/{project}/targets/{target}/services/{protocol}/{port}
    /api/projects/{project}/targets/{target}/web | vulns | timeline | implants
```

Every response has `_links`, so you can follow it from `/api`. `{target}` is a host
name or an ID. The flat lists, such as `/api/targets?project=…`, take `q`, `sort`,
`order`, `limit` and `offset`.

The full list of routes, with their fields, is at `/docs` on your own install.

| | |
|---|---|
| AI Tasks | `GET`, `POST /api/agent/missions?project=`, `GET …/{id}`, `POST …/{id}/stop` |
| Overview | `GET /api/overview`, `GET /api/overview/usage?bucket=day\|hour\|minute` |
| CVSS | `cvss_vector` on `/api/vulns`, `GET /api/vulns/cvss/score?vector=` |
| Skills | `GET /api/skills`, `GET /api/skills/{slug}`, `POST /api/skills/{slug}/run` |
| Cloud Ghosts | `/api/ghosts/cloud`: `GET providers`, `effective`, `regions`; `POST provision`, `{id}/cycle`, `{id}/terminate`; `PUT autoscale`, `memory-limit` |
| Tools | `GET /api/tools` |

## Paging the task list and other lists

`GET /api/ghosts/tasks?project=` returns a bare list, newest first, with
`X-Has-More` and `X-Next-Cursor` headers. `GET /api/ghosts/tasks/page` takes the
same parameters and returns `{items, total, has_more, next_cursor}`, which is
what the `list_ghost_tasks` tool uses. To read everything, pass `next_cursor`
back as `cursor`, with the same filters, until `has_more` is false. The cursor
is keyed on the task id, so tasks queued while you page neither repeat nor shift
rows. `limit` is at most 5,000 a page.

| Parameter | |
|---|---|
| `since`, `until` | ISO 8601 with a timezone (encode `+` as `%2B`); `since` inclusive, `until` exclusive |
| `time_field` | which time they apply to: `created` (default), `started`, `finished`. A task with no such time is outside the window |
| `state`, `status`, `kind`, `agent_id` | readable state, stored status, task kind, one Ghost |
| `order` | `desc` (default) or `asc` |

`GET /api/ghosts/tasks/summary` (tool `ghost_task_summary`) takes the same
filters and returns `total`, `by_state`, `by_status` and `by_kind`, counted in
SQL. Use it for report figures instead of paging.

### Reading many tasks

`POST /api/ghosts/tasks/detail?project=` (tool `get_ghost_tasks`) returns
everything one task's detail says, for up to 1,000 tasks a request. Do not
request tasks one at a time.

```bash
curl -s "$ODDJOB_URL/api/ghosts/tasks/detail?project=ACME" \
  -H "Authorization: Bearer $ODDJOB_API_KEY" -H "Content-Type: application/json" \
  -d '{"state": "failed", "time_field": "finished",
       "since": "2026-01-01T00:00:00Z", "until": "2026-01-04T00:00:00Z", "limit": 1000}'
```

| In the body | |
|---|---|
| `ids` | up to 5,000 task ids. Instead of the filters, not with them |
| `since`, `until`, `time_field`, `state`, `status`, `kind`, `agent_id`, `order` | as for the task list |
| `limit`, `cursor` | rows a page, 500 by default and at most 1,000; `next_cursor` from the last page |
| `fields` | only these columns. `id`, `kind`, `state`, `attempts`, `finished_at`, `updated_at` and `sensitive` always come |
| `include_output`, `output_bytes` | the start of each task's raw output, 16 KB by default and at most 1 MB. Without it, `output_size` says how much there is |
| `max_bytes` | the page ends early rather than pass this: 4 MB by default, at most 8 MB |

The answer is `{items, missing, errors, has_more, next_cursor, truncated}`.

- `missing` has every id that is no task on this project. A task on another
  project is there too, and nothing says it exists.
- `errors` has rows that could not be read, each with its `id`.
- `truncated` means the page ended at `max_bytes`. Nothing is dropped: the next
  page continues. `output_truncated` on a row means its output was cut.
- A task back in the pool has `detail_available: false`, a `note` that says why,
  and no results. What its last run left behind is not this run's.

**To see that a task was retried**, compare `updated_at` with the value you had.
`attempts` alone is not enough: restarting a task by hand sets it back to 0.
For a stable window, fix `until` and use `time_field: finished`; a task that
finishes while you page is then outside it.

`GET /api/ghosts/tasks/failures` (tool `ghost_failure_summary`) counts failed
tasks by kind and reason, with example ids. Hosts, addresses, numbers and Ghost
names are taken out of a failure first. It takes the same window, `kind` and
`agent_id`. A task that may have been sent with credentials is counted, but its
reason is withheld from read-only users and models.

[`scripts/collect_tasks.py`](../scripts/collect_tasks.py) saves a window to a
file. It continues where it stopped, backs off when asked to, and lists tasks
that changed after they were read.

#### How fast you can go

Send one request after another, with no pause, and 500 to 1,000 tasks a page.
Two at once is the most one user may have. On a laptop with 100,000 tasks in
the database, 14,000 failed tasks took about a second and all 100,000 about
12 seconds.

| Limit | Where | Past it |
|---|---|---|
| 2 bulk reads at once for a user, 4 in all | the bulk routes only | `429` with `Retry-After: 1` |
| 30 requests a second for an address, bursts of 60 | the supplied nginx config, on general paths and `/mcp` | `429` without `Retry-After` |
| none | `/api/ghosts/…` in the supplied nginx config, so Ghosts are never slowed | |

Oddjob itself limits nothing else. Your own proxy may.

The log book routes and `GET /api/timeline` also take `since` and `until`. The
MCP tools for targets, findings, PoCs, ports, services, web addresses and URLs,
credentials, actions, the log book and both timelines take `offset`, and answer
with `has_more` and `next_offset`. Offset pages can shift if rows are added while
you read them; for the log book and project timeline, fix `until` to prevent it.

## Live updates

`GET /api/events` is a stream that says when something changed, without the data.
The UI fetches again. Behind nginx it needs `proxy_buffering off`, which the
supplied config sets.

## Design notes

Records of how features were designed. They are not kept up to date.

- [Target intel](spec/target-intel.md), its
  [interface trial](spec/target-intel-experiment.md) and
  [curation audit](spec/intel-curation-audit.md)
- [Agentic capabilities](spec/agentic-roadmap.md)
- [Code analysis](spec/code-analysis.md)

## Site health

Health (site admins) starts with what needs a person: the reason, and what
to do. Under it is everything that is monitored, one line each.
`GET /api/health/site` serves the page. `?brief=true` leaves out the chart
history and the per-Ghost rows, and is what the MCP tool `site_health` asks
for. `verdict.items` is the same list the page shows.

| State | Meaning |
|---|---|
| `ok` | Working |
| `attention` | A person should look; the rest still works |
| `failing` | Broken now |
| `unused` | Set up, and nothing has used it yet |
| `off` | Not configured, or switched off |

| Section | What is checked |
|---|---|
| Core | Event loop delay and stalls, database latency, size and connections in use, disk space |
| AI | Each model connection, usage by purpose, spent budgets, requests waiting for approval, the AI workers |
| Ghosts | Fleet, versions, queued work no Ghost will take, running work that will not finish, failures by kind, imports |
| Cloud | The cloud loop, when a cloud account exists |
| Integrations | Slack and email over the last day, MaxMind, the CVE and exploit feeds |
| Background | Every loop in `app/workers.py` |

**Model connections.** One provider, address and key is one connection. Its
state comes from real requests first. Every five minutes the server is also
asked for its model list, which costs no tokens. Errors are kept as a type,
such as `rate limited (429)`, because a provider's error text can quote the
prompt.

**Ghosts.** Only Ghosts heard from in the last 24 hours are listed or counted
in the versions. The rest appear as totals under `ghosts.not_listed`.

**Work on a Ghost that is gone.** A sweep runs every minute. Work held by a
disabled Ghost is closed, not run again. Work held by a Ghost that stopped
answering is queued again by the usual rules. A Ghost that autoscaling
terminates gives its work back. A queued task is never touched: it is listed
under Waiting work, to cancel or to unpin
(`POST /api/ghosts/tasks/{id}/unpin`, MCP `unpin_ghost_task`), which lets any
Ghost on the project take it.

**MaxMind** databases are downloaded again when one is a week old, while
lookups are on and the account is set. A failed download is retried after an
hour, then after twice as long each time, up to a day.

**Adding a loop.** Register it in `app/workers.py`. A test reads `main.py` and
fails when it starts something the registry does not name.

Set any of these to `0` to stop that loop in one process:
`ODDJOB_FLEET_SWEEP`, `ODDJOB_GEOIP_REFRESH`, `ODDJOB_AI_CHECK`.

## Known limits

- The Targets, Vulns, Web and Timeline tables page on the server. The others load
  everything and filter in the browser, which slows down past a few thousand rows.
- Oddjob runs as one process. It does not scale to several replicas.
- There is no login rate limit. Put a proxy in front: see
  [Full setup](setup.md#3-add-tls-and-the-proxy).
