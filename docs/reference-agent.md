# Agent and Slack

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · **Agent and Slack** · [Web UI](reference-ui.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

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

What a session does is in [Agentic usage](agentic.md#agentic-testing-sessions). The
rules are in `backend/app/agent/sessions.py`. Both switches are fields on
`PATCH /api/projects/{code}`, for project admins: `agentic_testing` and
`agentic_auto_approve`. Turning the first off stops open sessions. Approvals made
by the second are recorded as `auto`, under whoever turned it on.

| Route | Role | |
|---|---|---|
| `GET /api/agentic-sessions?project=` | readonly | Sessions in one project, or in all you can see. |
| `GET /api/agentic-sessions/{id}?project=` | readonly | One, with each approval and who decided it, and `journal`, every state it has been in. `project` may be left out. |
| `POST /api/agentic-sessions?project=` `{"host": …}` | user | Ask for one on a host whose scans are done. |
| `POST /api/agentic-sessions/{id}/stop?project=` | user | Stop it and cancel its queued tasks. |
| `GET /api/agentic-sessions/waiting?project=` | readonly | What waits for a person. |
| `GET /api/approvals/waiting`, `/waiting/count` | readonly | The same, for the UI. |
| `POST /api/approvals/{id}/decide?project=` | user | Approve or deny one. |
| `POST /api/approvals/bulk` `{"ids": […], "decision": "approve"}` | user, for each item | Approve or deny several. |

MCP has no tool to approve, deny or turn on auto-approval, because a model must not
approve what a model does. `set_agentic_testing` always turns auto-approval off.

**Budgets.** A session has 20 turns, 240 minutes and 3,000,000 tokens: the
turns times the 150,000 one turn may use (`backend/app/agent/turnbudget.py`).
What counts is input read fresh, output, and a tenth of cached input;
`tokens_total` and `tokens_cached` give the rest. To keep a turn small, a tool
result is cut to 16,000 characters, older ones to 500 (saying so), and earlier
turns to what was asked and answered; the page still shows results as the agent
first read them. The last turn, or the one after which a budget would run out,
only records: findings, facts, log book entries and the report.

**What counts as tested.** One session per host and port scan. One that used
under half its turns and found nothing (`incomplete`) does not count when it:

* ran out of a budget or kept failing: tried once more (`retry_of`), after
  hosts that have had no session;
* was stopped because agentic testing was switched off, the engagement was
  not active, or its host was out of scope: replaced when that is over, with
  no new scan needed, also for sessions stopped before this existed.

A session a person stopped, or whose start was denied, is not replaced until
the host is port-scanned again or somebody starts one.

**The line.** Two sessions run at a time on a project. With auto-approval the
standing order keeps at most 10 started or in line and opens the next as one
ends. Without it, up to 50 wait for approval, so that they can be decided
together. `reason` gives the place: "queued: 3 of 8, 2 running".

**When one seems stuck**, read `last_error`, `last_error_at`, `last_turn_at`,
`next_turn_at`, `blocked_since`, `in_turn` and `journal`. One model request may
take 5 minutes and one turn asks nothing more after 15, because one worker
takes every session's and task's turns.

**Links.** `/projects/CODE/sessions?agenticSession=ID` and
`/sessions?agenticSession=ID` open a session; `/projects/CODE/aitasks?aitask=ID`
a task.

## Proofs, validation and AI triage

### A proof is a script

Bash or Python. Exit 0 is reproduced, 1 is not reproduced, anything else is
could not test. The target is in `POC_URL` / `POC_TARGET`, `POC_HOST` and
`POC_PORT`; a stored credential, when used, in `POC_SECRET`. nuclei templates
written as proofs before this are kept, marked legacy, and never run; asking
for a proof again writes a script. nuclei *scanning* is unchanged.

A script runs only while its text is approved, either by a person or by the
validator for a script the server's own model wrote that carries no
credential. Site Config → Agent → *A person approves every proof script before
it runs* turns the second off.

### Validated before publishing

When a model is configured **and** an online Ghost of the project reports
`script_sandbox`, a finding from a scanner, import job, feed, or model
(in-product or over MCP) is held: it is not in any findings list, count,
export or Slack message. A finding a person files or imports is not held.

| what happened | outcome |
|---|---|
| the proof reproduced it | published, `validated`, with the proof and output |
| the proof exited 1, printed `DISPROVED:`, and the model agrees on reading it | medium and below: not published; kept as a false positive with reason and evidence. Critical and high: published, `could_not_validate`, for a person to decide |
| anything else: unreachable, error, timeout, refusal, out of scope, no capable Ghost for 15 minutes, 24 hours queued | published, `could_not_validate`, with the reason |
| no model or no capable Ghost when it arrived | published, `not_validated` |

A secret finding is never sent to the model. Its allow-listed validator
decides: accepted is `validated`; rejected, unknown or no validator is
`could_not_validate` (a revoked key was still found where it says).

A false positive is remembered, so a re-scan does not file it again or spend
another validation on it. Vulns → *Validation* lists what is waiting and what
was disproved, and has *Publish anyway*, which needs a signed-in person: API
keys and agents are refused. Work is paced, worst severity first, within the
model token budget. Findings that already existed are not touched.

A caller using an API key directly over HTTP counts as a person unless it
sends `X-Oddjob-Origin: agent`, which the MCP server always does.

`ODDJOB_VALIDATION_WORKER=0` stops the worker; `ODDJOB_FINDING_VALIDATION=0`
turns holding off.

### AI triage

*Standing orders → AI triage* (`auto_triage`, **on** by default, inert without
a model). Each new or newly published finding gets a verdict with a reason,
from any source including hand-filed. `true_positive` needs a reproducing
proof or a quote found in the recorded evidence; `false_positive` needs a
proof that positively disproved it (for critical and high, one a person approved);
anything else is `needs_investigating`. It never changes a person's or the validator's verdict and never deletes.
Findings that existed already are queued only by *Triage untriaged*
(`POST /api/validation/triage`). Credential findings are left to the secret
validators. `ODDJOB_AI_TRIAGE=0` stops the worker.

### What the sandbox does and does not do

In the Ghost image a script runs as a uid of its own (61000-61063) with a
clean environment, a fresh directory, limits on time, output, processes, file
size, open files and memory; everything it started and every file it left in
`/tmp`, `/var/tmp` and `/dev/shm` is removed. An unattended script also has an
iptables cage: the target's addresses and DNS only, with link-local and
loopback targets refused. It needs `NET_ADMIN`, `SETUID` and `SETGID`; a Ghost
without them does not report `script_sandbox` and gets no unattended script.

It does **not** give the script its own filesystem or process namespace (it
can read world-readable files and other processes' command lines), has no
seccomp filter, cannot stop data leaving inside DNS queries, and cannot stop a
script sending a destructive request *to the target* (the model is only told
not to). A person-approved script is not caged. Windows Ghosts run approved
scripts only, unconfined.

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
| Scope, dismissing or lowering a finding, Ghosts, bulk work, deletes | waits for a person |
| Approving itself, turbo, settings, standing orders, audit log | there is no such tool |
| Endless work | step, turn, token and queue limits |
| A proof script that calls a critical or high finding false | published for a person to decide |
| Password guessing | refused; see below |

The rules are `backend/app/agent/guard.py`, asked for every call in `tools.run`. A
session has its own holds (`sessions.py`) and a mission a short tool list.

### Password guessing

`backend/app/loginguess.py`, for work asked for by the assistant, a mission, a
session or MCP (`X-Oddjob-Origin: agent`):

- **nuclei:** `-etags` with the login, brute-force and credential-stuffing tags is
  added to every run. Tags, ids and paths that name them are refused, and so are
  `-itags`, `-it`, `-config` and `-tp`, which can put them back.
- **nmap:** the `brute`, `auth`, `intrusive` and `all` categories, `*brute*`,
  wildcards that match one, `http-default-accounts`, `not`, script paths, and
  `--script-args` that name a login or community string are refused.
- **Any scanner:** a login in a URL, a Basic header or a flag is refused. Restarting
  a person's guessing scan is too.
- **Replays:** 3 different logins to one form and 6 to one host in 24 hours, counting
  form, JSON, GraphQL, XML, multipart, query and Basic logins, each one in a list,
  and those a person sent. Repeating one already sent is allowed.
- **Proof scripts** that name a guessing tool or word list wait for a person.

### It depends on the model, or on you

- **Turbo, auto-approve and an approval** release what waits, by a person's choice.
- **An MCP client** brings its own approval prompt. What waits for a person above
  waits in a chat and in Slack; scope and guessing checks apply to all.
- **An API key without the MCP server** counts as a person.
- **A single guess**, or a few under the limit, looks like any login. The limits are
  for each host, and only for logins in a form Oddjob recognizes.
- **Inside a script** Oddjob does not follow the code. A loop over passwords is seen
  only by the person who reads it, and the validator's own scripts have no reader
  unless *A person approves every proof script before it runs* is on.
- **nmap's curated set** makes one empty-password try each on MySQL and SQL Server,
  and its SNMP scripts use the community `public`, also when a chat or MCP client
  asks for a version scan. Missions and sessions cannot queue nmap. Use
  `scripts=none` or `banner` where that is not allowed.
- **nuclei templates without a login tag** can still try a fixed login as part of a
  check for one vulnerability.
- **A credential** that is split, encrypted or described in words is not recognized,
  nor is engagement data that is none of a name, host or address.
- **Requests to a target in scope** can carry data in their path, and a `GET` can
  change something on a badly built application.
- **Medium and lower findings** can be suppressed by a script that lies. They stay
  listed under Vulns → *Validation*.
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
