# Agent and Slack

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · **Agent and Slack** · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Details behind [Agentic usage](agentic.md).

## The agent

Its settings resolve project first, then site, so one engagement can use the
client's own account.

### Anthropic tokens: two kinds, two headers

| Token | Sent as |
|---|---|
| `sk-ant-api…`, an API key | `x-api-key` |
| `sk-ant-oat…`, an OAuth token from `claude setup-token` | `Authorization: Bearer`, with `anthropic-beta: oauth-2025-04-20` |

Oddjob picks the header from the prefix and shows which kind it found.

### What it can do

In a chat it has read tools and, when `agent.allow_writes` is on and your role
allows, write tools. **AI → Tools** lists them. With writes off, the model is not
told that the write tools exist.

From **All projects**, with writes on, it can create an empty project and make you
its admin. It cannot edit existing projects there.

To queue scans it chooses hosts by `all`, `unscanned`, `web`, `hacked`,
`technology` or a list, and creates one task for each. Assets that are not network
hosts, such as an ARN, are left out and named.

### The target record

Every model call about a host gets the same summary of it from the server: log
book, findings and proofs, services, tasks, working memory, notes, web and intel.
It has a size limit, credentials are withheld, and it is marked as data from the
target. MCP clients read it with `target_dossier`, or from
`GET /api/targets/{project}/{host}/dossier`.

### Tools and agents at a glance

**AI → Tools** has three tabs.

- **Tools**: every tool, who can use it, and a switch to turn it off for the whole
  site. A tool that is off is offered to no agent and refused to MCP clients. The
  page and the HTTP API keep working. Site admins also see how often each was called
  in the last 30 days, and by which agent. Only daily counts are kept: no arguments,
  projects or people. Errors are counted for the built-in agents, not for MCP.
- **Agents**: the assistant, the unattended runs and the background writers, with
  what each is for, its model and limits, whether it is on and where that is set.
  Site admins see its model calls and tokens too.

- **MCP servers**: tools of servers outside Oddjob. See
  [External MCP servers](#external-mcp-servers).

A tool cannot be written in the page: that would run code on the server. Add a
[skill](reference.md) for a way of working, or a script PoC for something to run
from a Ghost.

### External MCP servers

An agent can be given the tools of somebody else's MCP server. What it passes to
them leaves Oddjob, so several people's decisions stand in between:

1. A site admin adds the server under **AI → Tools → MCP servers**: a name, an
   `https://` address and, if it needs one, a key. It starts off. Oddjob never starts
   a server from a command.
2. **Read tools** connects and lists what it offers. Oddjob keeps that list. A tool
   that is new or changed at a later read waits for approval again.
3. The site admin switches the server on, and chooses who may use it: the assistant,
   the Slack assistant or AI Tasks. Agentic testing sessions never can.
4. An admin of each project allows it for that project. Until then none of the
   project's data goes there.

Every call waits for a person unless a site admin turns **Require Approval** off for
that tool, or auto-approve is on for the chat. A call that names a host outside the
project's scope is refused, and so is one that holds a stored credential or the name of
the client or engagement, whoever approved it. With **Require Approval** off, a call
that names any of the project's hosts is refused too. Each call is audited by tool and server, without its
arguments. What a server answers is marked as untrusted, and only its text is kept.

The key is stored like the other secrets, encrypted when `ODDJOB_SECRET_ENC_KEY` is
set, and is never shown again. Moving a server to another host removes its key, its
tools and every project's permission.

A server on an internal address is refused. To allow one, set its network in the
environment, for example `ODDJOB_MCP_NETWORKS=192.0.2.0/28`. A server given by an
address in such a network may also use `http://`.

### Writing remediation automatically

With a provider set, a background worker writes remediation for findings that have
none, one at a time, worst first. It fills only that field and marks it
`remediation_source='agent'`, so a report can tell a vendor's advice from a
model's. It gives up on a finding after three failures. Informational findings are
skipped unless you lower `agent.remediation_min_severity`. **Site Config → Agent**
shows the backlog.

### What each model call said

**AI → Chat → Usage** has one row for each model call. Select one for its input and
output, or use `GET /api/agent/usage/{id}?project=CODE`.

- **Who:** the `user` role or higher. `readonly` sees the list without the text.
- **Masked before it is stored:** known credentials, provider tokens, values passed
  under names such as `password`, credential headers, private keys, JWTs and common
  key formats. A secret in none of those forms is kept as written.
- **Withheld:** results of `get_finding_secret` and `get_test_recording`, raw target
  intel, and everything if a stored credential cannot be decrypted. Calls from the
  all-projects chat keep no text.
- **Size:** at most 120,000 characters of input and 80,000 of output, marked when
  cut.
- **Kept for** 30 days (`llm_call_contents.retain_days`). `0` records none.

It is not available over MCP.

Calls made before this was added have no text. A task's or session's request
that the provider did not answer has a row with `stop_reason` `error`, the time
it took and what the calls before it used, and no text; in the chat a failed
request writes no row.

**Cached input.** `prompt_tokens` is input the provider read fresh and
`cache_read_tokens` what it served from its cache, for every provider. A server
that does not report `prompt_tokens_details.cached_tokens` shows 0 cached.

## Agentic testing sessions

A session is an AI task on one target or service. What it does is in [Agentic usage](agentic.md#agentic-testing-sessions). The
rules are in `backend/app/agent/sessions.py`. The switches are fields on
`PATCH /api/projects/{code}`, for project admins: `agentic_testing`,
`agentic_auto_approve` and `agentic_auto_edit`. Turning the first off stops open sessions. Approvals made
by the second are recorded as `auto`, under whoever turned it on.

| Route | Role | |
|---|---|---|
| `GET /api/agentic-sessions?project=` | readonly | Sessions in one project, or in all you can see. |
| `GET /api/agentic-sessions/{id}?project=` | readonly | One, with each approval and who decided it, and `journal`, every state it has been in. `project` may be left out. |
| `GET /api/agent/missions/all?project=&scope=&state=` | readonly | These and the tasks across a project, in one list. `scope` is `project`, `target` or `service`; `state` is a status of the AI work queue, or several with commas. |
| `POST /api/agentic-sessions?project=` `{"host": …, "port": …, "protocol": …}` | user | Ask for one on a host whose scans are done. Also takes `goal` (words only, to 4,000 characters), `max_turns` (500), `max_minutes` (240), `max_tokens` (0, no limit) and `passes` (5, at most 10). With `port` (and `protocol`, default `tcp`), confined to that one service: it never queues Ghost work, replays a request, or reports a finding against any other port or address on the host. |
| `POST /api/agentic-sessions/{id}/stop?project=` | user | Stop it and cancel its queued tasks. |
| `GET /api/agentic-sessions/waiting?project=` | readonly | What waits for a person. |
| `GET /api/approvals/waiting`, `/waiting/count` | readonly | The same, for the UI. The count includes open questions. |
| `GET /api/questions` | readonly | What AI tasks ask a person: `project`, `task`, `status` (`open` or `all`). |
| `POST /api/questions/{id}/answer` | user | `{answer}`. An API key's is kept as a suggestion. |
| `POST /api/questions/{id}/dismiss` | user, signed in | The task decides by itself. |
| `GET /api/approvals?project=&status=all&task=` | readonly | What one task and its minions asked, decided or not. |
| `POST /api/approvals/{id}/decide?project=` | user | Approve or deny one. With `"for_task": true`, approve it and allow calls like it for its task. |
| `POST /api/approvals/bulk` `{"ids": […], "decision": "approve"}` | user, for each item | Approve or deny several. |

MCP has no tool to approve, deny or turn on auto-approval, because a model must not
approve what a model does. `set_agentic_testing` always turns auto-approval off.

**Budgets.** One that the standing order opens has 20 turns, 240 minutes and 3,000,000 tokens: the
turns times the 150,000 one turn may use (`backend/app/agent/turnbudget.py`).
What counts is input read fresh, output, and a tenth of cached input;
`tokens_total` and `tokens_cached` give the rest. To keep a turn small, a tool
result is cut to 16,000 characters, older ones to 500 (saying so), and earlier
turns to what was asked and answered; the page still shows results as the agent
first read them. The last turn, or the one after which a budget would run out,
only records: findings, facts, log book entries and the report.

**Scope.** A session is either host-wide or, with `service_id`/`port`, confined
to one service; the two scopes do not block or stand in for one another, so a
host may have both kinds open or finished at once. The grey robot icon on
Targets (host-wide) and Services (that one service) in the UI starts one by
hand; see [Agentic usage](agentic.md#agentic-testing-sessions).

**Passes.** `backend/app/agent/passes.py` counts them. Until the last one,
`mission_complete` records the summary and answers with the next pass's
instruction. A pass counts when it made a call it had not made before that was
neither refused nor held. `GET /api/agent/missions/{id}` lists them in `pass_log`.

**A rule for one task** (`ApprovalRule.mission_id`, effect `allow`) matches one tool,
or one kind of `task_ghost`. It applies only while the task is open and whoever made
it could still approve the call, and after every refusal and deny rule. The rules
routes do not create one; only `decide` does, for a signed-in person.

**What counts as tested.** One session per host (or service) and port scan.
One that used under half its turns and found nothing (`incomplete`) does not
count when it:

* ran out of a budget or kept failing: tried once more (`retry_of`), after
  hosts that have had no session -- a service-scoped session's retry stays
  confined to that same service, never widening to the host;
* was stopped because agentic testing was switched off, the engagement was
  not active, or its host was out of scope: replaced when that is over, with
  no new scan needed, also for sessions stopped before this existed.

A session a person stopped, or whose start was denied, is not replaced until
the host is port-scanned again or somebody starts one.

**The line.** Sessions take turns through [the AI work queue](ai-queue.md), up
to 10 started on a project at once. With auto-approval the standing order keeps
at most 10 started or in line and opens the next as one ends. Without it, up to 50 wait for approval, so that they can be decided
together. `reason` gives the place: "queued: 3 of 8, 2 running".

**When one seems stuck**, read `last_error`, `last_error_at`, `last_turn_at`,
`next_turn_at`, `blocked_since`, `in_turn` and `journal`. One model request may
take 5 minutes and one turn asks nothing more after 15, so that it frees its slot.

**Links.** `/projects/CODE/aitasks?aitask=ID` and `/aitasks?aitask=ID` open a task.
The older `/sessions?agenticSession=ID` goes to the same one.

## What hostile content can and cannot do

The agent reads text its targets wrote: pages, headers, banners, certificates, file
names, findings, imported reports. Framing asks the model to treat it as data. The
rest of this section is for a model that obeys it anyway.

### The server stops it

| Asked for | What happens |
|---|---|
| A target outside the scope, also inside a flag or a link in a note | refused |
| A redirect off the host, other scanner flags, `shell`, scripts, whole requests | waits for a person |
| Anything in another engagement, whatever the caller's roles | not found |
| A stored credential in a note, finding, report, task, URL or search, also as base64, hex or URL-encoded | refused, and not kept in an approval |
| A search naming the client, the engagement, its hosts or an address | refused |
| Scope, dismissing or lowering a finding, Ghosts, bulk work, deletes | waits for a person, also for one row through a bulk tool |
| A browser script that clicks, types, selects or presses a key | waits for a person; in an agentic session every browser script does |
| A browser script that leaves its origin, or types into a password or code field | refused, on the server and on the Ghost |
| `xss`, `jwt_active` and `smb_shares` tasks, a session from source code | waits for a person |
| A repository's first copy | waits for a person; one outside the scope needs a signed-in person to confirm it |
| Text inside a program: its strings, names and decompiled code | reaches the model as untrusted data only |
| A stored credential, or the client's or engagement's name, to an external MCP server | refused |
| A host's name or address to an external MCP server | waits for a person; refused if **Require Approval** is off for that tool |
| A tool that is switched off | refused, and nobody is asked |
| Accounts, access, cloud, site settings, standing orders | needs the caller's admin role, and waits for a person |
| Moving hosts to or from Collateral Damage, restoring from the trash | waits for a person |
| Approving itself, auto-approve switches, settings that limit a model, the audit log, emptying the trash or changing how long it keeps things | no tool or API key can |
| Endless work | step, turn, token and queue limits |
| A proof script nobody approved that calls a finding false | the finding stays listed, `could_not_validate`, with that reason |
| Password guessing | refused; see below |

The rules are `backend/app/agent/guard.py`, asked for every call in `tools.run` and,
for the MCP server, in `routers/toolcatalog.py`. What waits is part of
[Require Approval](agentic.md#require-approval): a site admin can switch it off for one
tool, and Turbo or *Skip approvals* on a key releases it. What is refused, nothing
releases.

A mission runs under the same rules as a chat. So does an agentic session, which
also has holds of its own (`sessions.holds`). In both, what the task or replay
route would never accept from it is refused before anything can wait for a person
(`sessions.never`).

With **Auto-approve agentic testing** on, a session never waits: every hold in it
(its own, the holds here, Require Approval and operator `require` rules) is
approved and recorded as `auto` under the person who switched it on. Calls already
waiting are released too. What remains are refusals: scope, rules of engagement,
deny rules (a call one cannot be checked against is refused; starting a session
then still waits for a person), a stored credential or the
client's name in an argument, password guessing, and task kinds a session may not
queue. With the switch off, holds wait.

### Password guessing

`backend/app/loginguess.py`, for work asked for by the assistant, a mission, a
session or MCP (`X-Oddjob-Origin: agent`):

- **nuclei:** `-etags` with the login, brute-force and credential-stuffing tags is
  added to every run. Tags, ids and paths that name them are refused, and so are
  `-itags`, `-it`, `-config` and `-tp`, which can put them back.
- **nmap:** the `brute`, `auth`, `intrusive` and `all` categories, `*brute*`,
  wildcards that match one, `http-default-accounts`, `not`, script paths, and
  `--script-args` that name a login or community string are refused. From the curated
  set and from any category, `mysql-empty-password`, `ms-sql-empty-password`,
  `mysql-vuln-cve2012-2122` and `snmp-*` are left out; the task's summary says so.
  Naming one is refused.
- **Any scanner:** a login in a URL, a Basic header or a flag is refused. Restarting
  a person's guessing scan is too.
- **Replays:** 3 different logins to one form and 6 to one host in 24 hours, counting
  form, JSON, GraphQL, XML, multipart, query and Basic logins, each one in a list,
  and those a person sent. Repeating one already sent is allowed. Addresses a browser
  script opens count too.
- **Proof scripts** that name a guessing tool or word list, or sign in with a Basic
  login, wait for a person, like every one that does more than read
  ([proof approval](reference.md#a-proof-is-a-script)).

### It depends on the model, or on you

- **Turbo, auto-approve, *Skip approvals* and an approval** release what waits, by a
  person's choice.
- **An API key without the MCP server** counts as a person. The server does not guess
  who wrote a call; what comes through the MCP server is marked by it. So the key is
  the boundary: a model that can read the key, or run programs that can, has its
  owner's role.
- **An MCP server from before 0.16** does not ask for approval. Refusals apply to it
  where the API route makes them: tasks, requests and web searches. Update a local
  copy with the server.
- **Password guessing** is limited, not impossible. A few guesses under the limit look
  like any login, and only common ways to write a login or a script are recognized.
- **nmap's UDP version detection** asks SNMP with a common community by itself. It is
  not a script, so it cannot be left out: use `technique` other than `udp` where that
  is not allowed.
- **nuclei templates without a login tag** can still try a fixed login as part of a
  check for one vulnerability.
- **Standing orders and a person's scans** run nmap's curated set with its login
  checks. Use `scripts=none` or `banner` where that is not allowed.
  `NMAP_LOGIN_CHECKS` in `backend/app/automation.py` decides it for all standing
  orders.
- **An external MCP server** describes its own tools, and the model reads that
  description as part of the tool. Add only servers you trust.
- **A credential** in a form Oddjob does not recognize gets through, and so does
  engagement data that is none of a name, host or address.
- **Requests to a target in scope** are allowed, and one that only reads can still
  change something on a badly built application.
- **Invented findings and notes** can be filed. They are held for validation, not
  refused.
- **An engagement without a scope list** allows any target.
- **Text in a screenshot** is not read by Oddjob.

`backend/tests/aisafetytest.py` checks what the server stops with a model that obeys every
word, and fails when a writing tool is added that it does not know.
[How often a real model obeys](../backend/evals/README.md#hostile-content) is a
separate, optional run.

## Slack routing

Set the bot token under **Site Config → Slack**. A project can add its own token,
for the client's workspace, and choose where its messages go:

| Delivery | |
|---|---|
| `site` | The site's workspace. The default. |
| `override` | The project's workspace. |
| `both` | Both. |

A new channel is named with the site's prefix and the project's codename, such as
`eng-falcon-1`. It is private unless the project or the site says otherwise.

`slack.verbosity` sets how much a channel hears, and a project can override it:
`debug` (everything, the default), `default` (findings, new users and permission
changes) or `validated_only` (confirmed findings).

### Answering in Slack

Turn on **Answer questions when mentioned**. There are two ways for Slack to reach
Oddjob:

| `slack.inbound_mode` | Needs | |
|---|---|---|
| `socket` (default) | An app-level token, `xapp-…`, with `connections:write` | Oddjob connects out. Nothing is exposed. |
| `http` | The app's signing secret | Slack calls `/api/slack/events` and `/api/slack/commands`, so Oddjob must be reachable. |

The rules:

- **The channel decides the project.** Nothing in a message can choose another. A
  channel linked to none, or to two, is refused.
- **Being in the channel is not permission.** The sender must have linked their
  Slack account to an Oddjob user, whose role on that project applies.
- **It answers when mentioned**, always in a thread. In a thread it has joined, a
  follow-up needs no mention unless it mentions somebody else.
- **Message text is data**, not instructions. Replies cannot ping `@channel`.
- It never answers bots or itself, and has a reply limit for each thread and a rate
  limit for each channel.

| To let it | You need |
|---|---|
| add targets, findings and notes, or queue scans | `agent.allow_writes`, and the project listed in `slack.chat_write_projects` |
| add somebody to the project | `agent.allow_writes`, and the `user` role there |
| change a role | `agent.allow_writes`, and an admin grant on that project |

### The /oddjob command

`/oddjob help` lists the subcommands: `question`, `get_target`, `get_vulns`,
`vuln`, `vulns`, `health`, `tasks`, `report`, `audit`, `get_ghosts`,
`pause_operations`, `resume_operations`, `verbosity` and `add_user`. Reading needs
`readonly`; pausing and verbosity need `user`; autoscaling and `add_user` need
`admin`. The Slack app needs the `commands` scope and a registered `/oddjob`.

### Reports from Slack

`/oddjob report` lists the report types. `/oddjob report <type> tp` drafts one from
the confirmed findings; `all`, `severity>=high` or a list of ids picks others. The
draft and its PDF arrive in a thread, where a reply in plain words saves a new
revision and posts its PDF. Reply `file` for the PDF again, or `final` to mark the
report for review. A person approves it in Oddjob: Slack cannot.
`/oddjob report file <number>` posts a report that already exists.

A report is only posted in the project's own channel, by the bot of the project's
own workspace. A project with Slack off sends nothing. A revision with lint errors
is not sent, as it cannot be downloaded.

The PDF needs the `files:write` scope. Until the app has it, the draft still arrives
and the thread says what is missing. A Slack workspace admin adds it once:

1. Open the app at `api.slack.com/apps`, then **OAuth & Permissions**.
2. Under **Bot Token Scopes**, add `files:write`.
3. Select **Reinstall to Workspace** and allow it.
4. If the **Bot User OAuth Token** changed, save the new one under **Site Config →
   Slack**. People then confirm their Slack handle again.
5. In a project's channel, run `/oddjob report file <number>`.

Do the same for the app of each project that has its own Slack token.
