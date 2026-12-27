# Reference

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | **Reference** · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

The data model, access rules and API. Other subjects have their own pages:

- [Importing](reference-importing.md): formats, strict mode, web traffic
- [Software and CVEs](reference-software.md)
- [Repositories](repositories.md): pulling, browsing and scanning source code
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

### Out of scope, but kept

**Targets → Collateral Damage** lists what was seen and is not being tested. You can
also move a target there, or a bare name:

```bash
curl -X POST 'localhost:8000/api/collateral/move?project=FALCON-1' \
  -H "Authorization: Bearer msk_…" -H 'Content-Type: application/json' \
  -d '{"hosts": ["old.acme.example"], "reason": "Run by a supplier"}'
```

- Findings, log book and history stay on the target, and it still opens by name. It
  leaves the target lists, the ranking and the scope violations.
- A name that is in scope is refused. With `"bar": true`, which needs project admin,
  it goes on the out-of-scope list as well.
- `POST /api/collateral/move-back` with the same `hosts` undoes it, including that
  scope entry. A scope change that lets the name in brings it back by itself.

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
| AI Tasks | `GET`, `POST /api/agent/missions?project=`, `GET …/{id}`, `POST …/{id}/stop`; `GET /api/agent/missions/all` lists those on a target too |
| Overview | `GET /api/overview`, `GET /api/overview/usage?bucket=day\|hour\|minute` |
| CVSS | `cvss_vector` on `/api/vulns`, `GET /api/vulns/cvss/score?vector=` |
| Skills | `GET /api/skills`, `GET /api/skills/{slug}`, `POST /api/skills/{slug}/run` |
| Cloud Ghosts | `/api/ghosts/cloud`: `GET providers`, `effective`, `regions`; `POST provision`, `{id}/cycle`, `{id}/terminate`; `PUT autoscale` (one cloud), `memory-limit`; `GET`/`PUT`/`DELETE autoscale-policy` (all clouds); `POST autoscale-try` (one try of a cloud that is waiting; signed-in people only). Site default: `/api/site/cloud/autoscale-policy` |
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

`not tested` (stored as `not_tested`) is a web brute force that ran and
[could not tell](ghost-tools.md#gobuster-and-virtual-hosts) a real page from a
missing one. Count it apart from `complete` and `failed`.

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

### Reading many records

`POST /api/bulk/read?project=` (tool `get_records`) does the same for the other
records. It needs read access.

```bash
curl -s "$ODDJOB_URL/api/bulk/read?project=ACME" \
  -H "Authorization: Bearer $ODDJOB_API_KEY" -H "Content-Type: application/json" \
  -d '{"kind": "vulns", "where": {"severity": "critical"}, "limit": 1000}'
```

| In the body | |
|---|---|
| `kind` | `targets`, `services`, `vulns`, `pocs`, `credentials`, `web`, `reports`, `logbook`, `software` or `scope` |
| `ids` | up to 5,000 |
| `where` | conditions a row must all meet. Without `ids` or `where` you get every row |
| `limit`, `cursor`, `max_bytes` | as above. Rows come in id order |
| `max_chars` | the most of one long text, 16 KB by default. A row lists what was cut in `cut` |
| `headers` | `web` only: each exchange's headers, with credential values withheld |

| Kind | `where` takes, beside `updated_since` |
|---|---|
| `targets` | `host`, `host_contains`, `color`, `alive`, `hacked` |
| `services` | `host`, `host_contains`, `port`, `state`, `name` |
| `vulns` | `host`, `host_contains`, `title_contains`, `severity`, `status`, `triage`, `scanner`, `external_id`, `port` |
| `pocs` | `host`, `host_contains`, `title_contains`, `status` |
| `credentials` | `host`, `host_contains`, `validated`, `port` |
| `web` | `host`, `host_contains`, `title_contains`, `status_code` |
| `reports` | `title_contains` |
| `logbook` | `host`, `host_contains`, `outcome`, `technique` |
| `software` | `name` |
| `scope` | `included` |

Deleted records and findings held for validation are never returned; asked for
by id they are `missing`. A target moved to Collateral Damage is returned by id
only.

The answer has the same shape as for tasks. A credential's value is never in it,
for any role; `secret_set` says there is one. `reports` gives the current
revision's text; review state, sharing and files are in `GET /api/reports`.

### Changing many records

`POST /api/bulk/patch` makes one change to many rows. Each row is checked and
written the way its own route does it. Name rows by `ids` (up to 10,000), or by
`where` with a `project` (up to 5,000).

```json
{"project": "ACME", "kind": "vulns", "where": {"scanner": "nuclei", "severity": "info"},
 "fields": {"triage": "verified_benign", "triage_note": "expected on this estate"},
 "dry_run": true}
```

| Kind | `fields` |
|---|---|
| `targets` | `alive`, `hacked`, `color`, `os`, `notes`, `tags` |
| `services` | `state`, `name`, `product`, `version`, `banner`, `notes` |
| `vulns` | `severity`, `severity_reason`, `status`, `triage`, `triage_note`, `description`, `remediation` |
| `pocs` | `status`, `exit_code`, `path`, `notes` |
| `credentials` | `kind`, `validated`, `source`, `service`, `port`, `notes` |
| `web` | `notes` |
| `logbook` | `outcome`, `technique`, `tags`, `hands_on_minutes`; the entry's author or a project admin |
| `scope` | `included`, `include_subdomains`, `country`, `notes`; project admins |

- **`dry_run`** changes nothing. It returns `matched`, `changed`, a `sample` and
  what would become of each row.
- **`confirm_count`** must equal the number a `where` matches when that is above
  10, or the answer is `409` and nothing changes.
- **`expected`** maps ids to the `updated_at` you last read. A row that has moved
  on is a `conflict` and is left alone.
- **`results`** has each row as `changed`, `unchanged`, `missing`, `refused` or
  `conflict`. One that is refused does not stop the others. A row on a project
  you cannot see is `missing`.
- Sending the same change twice changes nothing the second time, so there is no
  idempotency key.
- The audit log gets one entry a project, with the first 50 ids.

`PUT /api/credentials/targets?project=` takes `hosts` (up to 5,000) and
`credential_ids`, and replaces what is assigned to each host.

Tags on records are `POST /api/tags` and `/api/tags/remove`. Tasks have
`/api/ghosts/tasks/retry`, `/cancel`, `/priority` and `/unpin`, each with `ids`.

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
Ghost on the project take it. Work whose targets are only on IPv6 is listed there
too, while no Ghost that could take it has [working IPv6](ghosts.md#ipv6).

**MaxMind** databases are downloaded again when one is a week old, while
lookups are on and the account is set. A failed download is retried after an
hour, then after twice as long each time, up to a day.

**Adding a loop.** Register it in `app/workers.py`. A test reads `main.py` and
fails when it starts something the registry does not name.

Set any of these to `0` to stop that loop in one process:
`ODDJOB_FLEET_SWEEP`, `ODDJOB_GEOIP_REFRESH`, `ODDJOB_AI_CHECK`.

## What a model can change

The built-in agent and MCP clients have the same tools for records. A name
marked \* waits for a person by default, some of them for certain calls only: see
[Require Approval](agentic.md#require-approval). `backend/tests/toolcoverage.py`
holds this table and fails the suite for a route that changes something and is
in neither half of it.

<!-- tool coverage: begin (tests/toolcoverage.py) -->

| | List | Read | Create | Change | Delete |
|---|---|---|---|---|---|
| Projects | `list_projects` | `get_project`, `project_overview` | `create_project`\* | `edit_project`\*, `set_engagement_rules`\*, `clear_engagement_dates`\*, `set_standing_orders`\*, `set_ghost_startup_script`\*, `set_target_color_legend` | `delete_project`\* |
| Project LLM and Slack | `list_project_llm_profiles` | `get_project_llm`, `get_project_slack` |  | `edit_project_llm`\*, `set_project_llm_profiles`\*, `clear_project_llm_token`\*, `edit_project_slack`\*, `clear_project_slack_token`\* |  |
| Project access | `list_project_access` |  | `grant_project_access`\* | `grant_project_access`\* | `revoke_project_access`\* |
| Users | `list_users` |  | `invite_user`\* | `edit_user`\*, `resend_invite`\* | `delete_users`\* |
| Groups | `list_groups` |  | `create_group`\* | `add_group_member`\*, `remove_group_member`\* | `delete_groups`\* |
| API keys (your own) | `list_api_keys` |  |  |  | `revoke_api_keys`\* |
| Site settings |  | `get_site_settings` |  | `edit_site_settings`\*, `test_site_settings`\* | `reset_site_settings`\* |
| Cloud accounts |  | `get_cloud_account`, `get_site_cloud_account` | `set_cloud_account`\*, `set_site_cloud_account`\* | `set_cloud_account`\*, `set_site_cloud_account`\*, `test_cloud_account`, `test_site_cloud_account` | `delete_cloud_account`\*, `delete_site_cloud_account`\* |
| Scope | `list_scope` |  | `add_scope`\* | `edit_scope_entry`\*, `update_scope_entries`\*, `move_to_collateral`\*, `move_from_collateral`\* | `delete_scope_entries`\* |
| Targets | `list_targets` | `get_host` | `add_target` | `edit_target`, `update_targets`\*, `set_target_flags`, `merge_targets`\* | `delete_targets`\* |
| Trash | `list_trash` |  |  | `restore_from_trash`\* |  |
| Services | `list_services` |  | `add_service` | `edit_service`, `update_services`\* | `delete_services`\* |
| Findings | `list_findings` | `get_finding` | `add_finding`, `add_secret_finding` | `edit_finding`\*, `update_findings`\*, `set_finding_severity`\*, `reset_finding_severity`\*, `triage_findings`\*, `set_finding_secret`\*, `link_finding_traffic` | `delete_findings`\*, `unlink_finding_traffic`\* |
| Questions of AI tasks | `list_questions` |  |  |  |  |
| PoCs | `list_pocs` | `get_poc` | `create_poc`, `request_poc` | `edit_poc`, `run_poc` | `delete_pocs`\* |
| Timeline | `host_timeline`, `project_timeline` |  | `add_note` | `edit_timeline_entry`\* | `delete_timeline_entries`\* |
| Log book | `list_logbook` |  | `add_logbook_entry` | `edit_logbook_entry`\*, `update_logbook_entries`\* | `delete_logbook_entries`\* |
| Working memory | `read_facts` |  | `record_fact` | `edit_fact` | `delete_facts`\* |
| Web pages | `list_web_addresses` | `get_web_packet` | `add_web_page` | `edit_web_page`, `update_web_pages`\*, `mark_login_page` | `delete_web_pages`\* |
| Takeovers | `list_takeovers` |  |  | `edit_takeover`\* |  |
| WAF observations | `get_waf_observations` |  | `add_waf_observation` | `edit_waf_observation` | `delete_waf_observation`\* |
| Credentials | `list_credentials` |  | `add_credential`\* | `edit_credential`\*, `update_credentials`\*, `set_target_credentials`\* | `delete_credentials`\* |
| Test accounts | `list_test_accounts` |  |  | `retire_test_account`\* | `delete_test_accounts`\* |
| Known Software | `list_known_software` | `get_software_intel` | `register_software` | `update_software_intel` | `delete_software`\* |
| Repositories | `list_repositories` | `get_repository`, `list_repository_files`, `read_repository_file`, `search_repository` | `add_repository` | `pull_repository`\*, `scan_repository`, `test_from_source`\* (MCP) | `delete_repository`\* |
| Binaries | `list_binaries` | `binary_overview`, `binary_functions`, `read_function`, `binary_strings` | `analyze_binary` |  |  |
| AI source checks |  | `get_source_checks` | `estimate_source_checks` |  |  |
| Target intel | `intel_ls` | `intel_read` | `intel_change` | `intel_change` | `delete_intel_files`\* |
| Tags | `list_tags` | `tagged_items` | `tag_items` |  | `untag_items` |
| Reports | `reports_list` | `report_read` | `report_create`, `report_push`, `report_bulk_create`\* | `report_save`, `archive_report`, `unarchive_report`, `restore_report_revision` | `delete_reports`\* |
| Report files |  |  | `report_attach` |  | `delete_report_file`\* |
| Report types | `pack_index` | `pack_read` | `pack_create` | `pack_edit` | `pack_delete`\* |
| Contacts | `list_contacts` |  | `add_contact` | `edit_contact`\* | `delete_contacts`\* |
| Categories | `list_categories` |  | `create_category` | `edit_category`\*, `set_project_categories` | `delete_categories`\* |
| Engagement templates | `list_engagement_templates` |  | `create_engagement_template`\* | `edit_engagement_template`\* | `delete_engagement_templates`\* |
| Skills | `list_skills` | `get_skill` | `create_skill`\* | `edit_skill`\*, `set_skill_visibility`\* | `delete_skill`\* |
| Ghosts | `list_ghost` |  | `enroll_ghost`\*, `deploy_cloud_ghosts`\* | `edit_ghost`\*, `pause_ghost`\*, `resume_ghost`, `cycle_ghost_ip`\*, `kill_ghost`\*, `terminate_cloud_ghost`\* | `delete_ghosts`\* |
| Held imports |  |  |  | `resume_import` | `discard_held_import`\* |
| Browser sessions | `list_browser_sessions` |  |  |  | `close_browser_sessions`\* |
| Listeners and shells | `list_listeners`, `list_shell_sessions` |  |  | `edit_listener`\*, `label_shell_session`, `close_shell_session`\* | `delete_listeners`\* |
| Exploration graph | `list_untested_targets`, `get_exploration_graph` | `get_exploration_step` | `add_exploration_step`, `link_exploration_steps` |  |  |
| External MCP servers | `list_mcp_servers` |  |  |  |  |
| AI threads | `list_ai_threads` | `read_ai_threads` |  |  |  |
| Missions, agentic sessions | `list_missions`, `list_agentic_sessions` | `get_mission`, `get_agentic_session` | `start_agentic_session`\* (MCP) | `stop_mission`, `stop_agentic_session` |  |

No model has a tool for these routes:

| Why | Routes |
|---|---|
| A person's answer to an AI task | `POST /api/questions/{question_id}/answer`, `POST /api/questions/{question_id}/dismiss` |
| Releases a model's own calls, or decides which wait | `POST /api/approvals/{approval_id}/decide`, `POST /api/approvals/bulk`, `POST /api/approvals/turbo`, `POST /api/approval-rules`, `PATCH /api/approval-rules/{rule_id}`, `DELETE /api/approval-rules/{rule_id}`, `PATCH /api/tools/{name}`, `PATCH /api/auth/keys/{key_id}` |
| Skips the wait between launches that failed, so a model could launch in a loop | `POST /api/ghosts/cloud/autoscale-try` |
| Decides which outside servers a model may use, and what may be sent there | `POST /api/mcp-servers`, `PATCH /api/mcp-servers/{server_id}`, `DELETE /api/mcp-servers/{server_id}`, `POST /api/mcp-servers/{server_id}/check`, `PATCH /api/mcp-servers/{server_id}/tools/{name}`, `PUT /api/mcp-servers/{server_id}/allow` |
| How the MCP server runs tools | `POST /api/tools/run`, `POST /api/tools/gate` |
| A person's own sign-in and profile | `POST /api/auth/setup`, `POST /api/auth/login`, `POST /api/auth/logout`, `PATCH /api/auth/me`, `POST /api/auth/magic-link`, `POST /api/projects/{project}/slack/me`, `POST /api/projects/{project}/slack/me/adopt`, `POST /api/projects/{project}/slack/me/decline` |
| Answers with a new secret | `POST /api/auth/keys`, `POST /api/ghosts/{agent_id}/reenroll`, `PUT /api/projects/{project}/decepticon` |
| A person's sign-off on text or a result a model may have written | `POST /api/pocs/{poc_id}/approve`, `POST /api/pocs/{poc_id}/confirm`, `POST /api/validation/findings/{vuln_id}/publish`, `POST /api/reports/{report_id}/review`, `POST /api/credentials/accounts/recordings/{recording_id}/review` |
| Sends the client's data out of Oddjob, or renders a file for a person | `POST /api/reports/{report_id}/share`, `POST /api/reports/{report_id}/download`, `POST /api/exports/pdf`, `POST /api/exports/email` |
| Shows one engagement's data to another | `POST /api/targets/{project}/{host}/share`, `POST /api/targets/{project}/{host}/unshare` |
| Typing into a live shell or browser, which a person does | `POST /api/c2/sessions/{sid}/input`, `POST /api/c2/sessions/{sid}/resize`, `POST /api/c2/sessions/{sid}/target`, `POST /api/c2/ghosts/{agent_id}/shell`, `POST /api/c2/targets/{target_id}/shell`, `POST /api/c2/listeners`, `POST /api/browser-sessions`, `POST /api/credentials/accounts/record`, `POST /api/credentials/accounts/session/redeem`, `POST /api/ghosts/tasks/{task_id}/browser-session` |
| Holds, steers or restarts a model's work: a person's call | `POST /api/jobs/{job_id}/cancel`, `POST /api/jobs/{job_id}/pause`, `POST /api/jobs/{job_id}/resume`, `POST /api/jobs/{job_id}/steer`, `POST /api/jobs/{job_id}/retry`, `POST /api/jobs/{job_id}/goals`, `PATCH /api/jobs/{job_id}/goals/{goal_id}` |
| Decides which model sees the engagements, and holds its key | `POST /api/llm-connections`, `PATCH /api/llm-connections/{connection_id}`, `DELETE /api/llm-connections/{connection_id}` |
| The model's own conversation or run | `POST /api/agent/chat`, `POST /api/agent/session/new`, `POST /api/agent/session/{thread}/rename`, `POST /api/agent/session/{thread}/close`, `POST /api/agent/target-session`, `POST /api/agent/missions`, `POST /api/planner/plan`, `POST /api/planner/step` |
| Called by a Ghost with its own credential | `POST /api/ghosts/enroll`, `POST /api/ghosts/register`, `POST /api/ghosts/retired`, `POST /api/ghosts/heartbeat`, `POST /api/ghosts/debug-lines`, `POST /api/ghosts/tasks/{task_id}/start`, `POST /api/ghosts/assets/held`, `POST /api/ghosts/callback/probe`, `POST /api/ghosts/tasks/{task_id}/result`, `POST /api/ghosts/tasks/{task_id}/repository/part` |
| Called by Slack or Decepticon with their own credential | `POST /api/slack/events`, `POST /api/slack/commands`, `POST /api/slack/interactive`, `POST /api/decepticon/ingest` |
| Says which source code may be read, from where and with what credential | `PATCH /api/repositories/{repo_id}`, `POST /api/repositories/{repo_id}/authorize`, `POST /api/repositories/upload` |
| Takes in, or removes for good, a program people collected | `POST /api/binaries`, `DELETE /api/binaries/{binary_id}` |
| Called by the Ghidra worker with its own secret | `POST /api/ghidra/next`, `POST /api/ghidra/result` |
| Ties a repository to a host, which a person confirms from a suggestion | `POST /api/repositories/{repo_id}/leads/{lead_id}`, `POST /api/repositories/{repo_id}/links`, `DELETE /api/repositories/{repo_id}/links/{link_id}` |
| Spends tokens on source code, or writes the instructions that do | `POST /api/source-checks`, `POST /api/source-checks/draft`, `PUT /api/source-checks/check/{slug}`, `DELETE /api/source-checks/check/{slug}`, `POST /api/source-checks/runs/{run_id}/start`, `POST /api/source-checks/runs/{run_id}/stop`, `POST /api/source-checks/runs/{run_id}/file/{candidate_id}` |
| Turns certificate checks off for an account: a person's call | `PATCH /api/credentials/accounts/{account_id}/tls` |
| Takes a whole table at once; the tools take lists of ids | `POST /api/bulk/delete`, `POST /api/projects/{project}/scope/apply`, `POST /api/projects/{project}/scope/conflicts/resolve` |
| Which credentials are tried on many hosts at once; `set_target_credentials` does one | `PUT /api/credentials/targets` |
| A site admin's one-time repair, after reading what it would remove | `POST /api/software/cleanup`, `POST /api/software/cleanup/runs/{run}/restore` |
| Picks one of several answers a person was asked about | `POST /api/enumerate/resolve` |
| Upkeep Oddjob also runs by itself | `POST /api/enumerate/geolocate`, `POST /api/web/assets/fetch`, `POST /api/web/pages/scan`, `POST /api/web/assets/scan`, `POST /api/web/assets/recheck-locations`, `POST /api/web/takeovers/refresh`, `POST /api/domains/candidates/archived-urls`, `POST /api/domains/candidates/ct`, `POST /api/vulnfeeds/sync`, `POST /api/vulnfeeds/version-match`, `POST /api/settings/geoip/refresh`, `POST /api/projects/slack/refresh`, `POST /api/intel/{target_id}/backfill`, `POST /api/ghosts/{agent_id}/reach`, `POST /api/ghosts/{agent_id}/set-ip-hold`, `POST /api/ghosts/{agent_id}/clear-ip-hold` |
| Layout or versioning choices of the person writing the report | `POST /api/reports/{report_id}/move`, `POST /api/reports/{report_id}/upgrade`, `POST /api/reports/packs/{pack_id}/archive` |
| Destroys evidence that could still be restored: a person's call | `POST /api/projects/{project}/trash/purge`, `PUT /api/projects/{project}/trash/retention` |
| Limits on proxied traffic for the whole site, set by its operator | `PUT /api/ghosts/traffic/policy` |
| Which clouds may spend money by default, and going back to that default | `PUT /api/site/cloud/autoscale-policy`, `DELETE /api/site/cloud/autoscale-policy`, `DELETE /api/ghosts/cloud/autoscale-policy` |

<!-- tool coverage: end -->

## Known limits

- The Targets, Vulns, Web and Timeline tables page on the server. The others load
  everything and filter in the browser, which slows down past a few thousand rows.
- Oddjob runs as one process. It does not scale to several replicas.
- There is no login rate limit. Put a proxy in front: see
  [Full setup](setup.md#3-add-tls-and-the-proxy).

## Proofs, validation and AI triage

### A proof is a script

Bash or Python. Exit 0 is reproduced, 1 is not reproduced, anything else is
could not test. The target is in `POC_URL` / `POC_TARGET`, `POC_HOST` and
`POC_PORT`; a stored credential, when used, in `POC_SECRET`. nuclei templates
written as proofs before this are kept, marked legacy, and never run; asking
for a proof again writes a script. nuclei *scanning* is unchanged.

A script runs only while its text is approved. Site Config → Agent → *Proof
scripts: what runs without approval* (`agent.poc_approval`):

- **Read-only runs automatically, anything else needs approval** (default,
  `read_only`). The server reads the script before queueing it
  (`app/pocsafety.py`) and runs it unattended only when everything it does is
  recognised as reading: `GET`/`HEAD`/`OPTIONS` and TLS handshakes. A script
  that opens a raw socket or writes its own bytes is never read-only, even to
  read a banner. Those, any `POST` (whatever the body), other methods, request
  bodies, anything that writes to a share, database or queue,
  `eval`, `subprocess`, values it cannot follow and code it cannot parse are
  held.
- **Every script needs approval** (`all`).

A project with *Agentic testing* and *Auto-approve agentic testing* both on
asks nobody, whatever this setting says: every script the server's model wrote
runs, what was already waiting is released, and each is recorded as approved
automatically. Those runs stay confined to the finding's host and port, and one
that calls a finding false does not dismiss it. A script that may guess a login
is not run there; its finding is published as `could_not_validate`.

The other Require Approval bypasses (chat auto-approve, an API key that skips
approvals) do not release a held script.
Changing this setting, answering a held script, changing the script while it
waits, and publishing a held finding take a person signed in: no API key and no
tool can. What a held finding's proof printed is shown to `user` and above, and
to no model.

Without that switch, scripts that carry a credential always need a person.
Scripts written over the API or MCP always do.

The static check is a safety net, not a guarantee: a script can be written to
look like a read and not be one, and a `GET` can change data on a badly built
service.

A held script appears in **Waiting Approvals** with its text and the reason.
Only a signed-in person with the `user` role can approve it; API keys and
agents cannot, and turbo does not cover it. Approving
runs it on a Ghost as a person's script. Declining, or no answer within
`agent.poc_approval_days` (7), publishes the finding as `could_not_validate`
("needs approval").

### Validated before publishing

When a model is configured **and** an online Ghost of the project reports
`script_sandbox`, a finding from a scanner, import job, feed, or model
(in-product or over MCP) is held: it is not in any findings list, count,
export or Slack message. A finding a person files or imports is not held.

| what happened | outcome |
|---|---|
| the proof needs a person's approval | held, shown as *waiting for approval* |
| the proof reproduced it | published, `validated`, with the proof and output |
| the proof exited 1, printed `DISPROVED:`, and the model agrees on reading it | a person approved the script: not published, kept as a false positive with reason and evidence. Nobody did: published, `could_not_validate`, saying that an unapproved proof disputes it |
| anything else: unreachable, error, timeout, refusal, out of scope, no capable Ghost for 15 minutes, 24 hours queued | published, `could_not_validate`, with the reason |
| no model or no capable Ghost when it arrived | published, `not_validated` |

A secret finding is never sent to the model. Its allow-listed validator
decides: accepted is `validated`; rejected, unknown or no validator is
`could_not_validate` (a revoked key was still found where it says).

A published finding later marked false positive goes to the project's
[trash](trash.md#false-positives).

A disproved candidate is remembered, so a re-scan does not file it again or spend
another validation on it. Vulns → *Validation* lists what is waiting and what
was disproved, and has *Publish anyway*, which needs a signed-in person: API
keys and agents are refused. Work is paced, worst severity first, within the
model token budget. Findings that already existed are not touched.

A caller using an API key directly over HTTP counts as a person unless it
sends `X-Oddjob-Origin: agent`, which the MCP server always does. Oddjob does not
guess whether a model wrote the call. A client of your own that calls for a model
should send the header; it only ever makes a request less trusted.

`ODDJOB_VALIDATION_WORKER=0` stops the worker; `ODDJOB_FINDING_VALIDATION=0`
turns holding off.

### AI triage

*Standing orders → AI triage* (`auto_triage`, **on** by default, inert without
a model). Each new or newly published finding gets a verdict with a reason,
from any source including hand-filed. `true_positive` needs a reproducing
proof or a quote found in the recorded evidence; `false_positive` needs a
proof a person approved that positively disproved it;
anything else is `needs_investigating`. It never changes a person's or the validator's verdict and never deletes.
Findings that existed already are queued only by *Triage untriaged*
(`POST /api/validation/triage`). Credential findings are left to the secret
validators. `ODDJOB_AI_TRIAGE=0` stops the worker.

### What the sandbox does and does not do

In the Ghost image a script runs as a uid of its own (61000-61063) with a
clean environment, a fresh directory, limits on time, output, processes, file
size, open files and memory; everything it started and every file it left in
`/tmp`, `/var/tmp` and `/dev/shm` is removed. An unattended script also has:

- an iptables cage: the finding's own host and port only; 5 new connections a
  second (burst 10), 40 in all, 128 KiB sent; link-local and loopback targets
  refused
- no DNS: the Ghost resolves the name first and pins it in `/etc/hosts`
- a 60 second deadline
- guards in `curl` and Python's `http.client` that stop it at the first method
  other than `GET`/`HEAD`/`OPTIONS`, or after 30 requests, and record the run
  as "could not test"

It needs `NET_ADMIN`, `SETUID`, `SETGID` and a writable `/etc/hosts`; a Ghost
without them does not report `script_sandbox` and gets no unattended script.

It does **not** give the script its own filesystem or process namespace (it
can read world-readable files and other processes' command lines) and has no
seccomp filter. The method guards live in the client libraries: a program
that builds a request on its own socket is held by the caps and by the
server's reading of it, not by the guards. A person-approved script is not
caged. Windows Ghosts run approved scripts only, unconfined.
