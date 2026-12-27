# Agentic usage

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | **Agentic usage** · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Oddjob has its own agent. It answers questions from the engagement's data and,
if you allow it, changes data and tests targets. Nothing here works until you
[choose a model provider](#choose-a-model-provider). To use your own agent
instead, see [MCP](mcp.md).

| You want | Use | It starts when |
|---|---|---|
| An answer, or one task done | [Chat](#chat), in the app or [Slack](reference-agent.md#answering-in-slack) | you ask |
| A goal worked on unattended, on a project, a target or one service | [A task](#tasks) | someone starts one |
| Each host tested after its scans | [Agentic testing sessions](#agentic-testing-sessions) | a standing order is on |
| Remediation, CVSS vectors and vendors filled in | Background workers, in Site Config | a finding or product lacks one |
| A plan across the top hosts | [Skills and campaigns](#skills-and-campaigns) | you ask |

Everything is under **AI** in the sidebar: Tasks, Waiting Approvals,
Approval Rules, Lineage (how each finding came about), Coverage (what has not been
looked at), Chat, Skills and Tools.

Open a task to see who works on it: the main agent, its planner and its minions,
each with its own conversation, and Oversight, a read-only log of what happened. Write to
an agent at work and it reads your note at its next turn; once it has ended, you
continue its conversation as a chat. The tabs hold what came of the task:
findings, retests, targets, lineage, held calls and the report.

## Choose a model provider

**Site Config → Agent.** A project can override it, with failover profiles if you
like.

| Provider | Default model | Notes |
|---|---|---|
| `anthropic` | `claude-sonnet-5-5` | Takes an API key (`sk-ant-api…`) or an OAuth token (`sk-ant-oat…`). |
| `openai` | `gpt-4o` | |
| `local` | `qwen3` at `http://localhost:11434/v1` | Any server with the OpenAI chat API, such as Ollama, vLLM or LM Studio. Engagement data stays on your network. |

For a local model:

- the Oddjob **server** makes the request. Inside Docker, `localhost` is the
  container, so use the host's address;
- choose a model that supports tool calls. Without them it can talk but not look
  anything up.

A cheaper or stronger model can be set for each kind of work:
`agent.model.triage`, `.remediation`, `.poc`, `.planning` and `.validation`.

## Decide what it may do

| Setting | Default | |
|---|---|---|
| **Let the agent change data** (`agent.allow_writes`) | off | Off, it is not even shown the tools that write. |
| `agent.max_steps` | `12` | Tool calls for each message. |
| `agent.task_token_budget`, `agent.run_token_budget` and the `_turn_` pair | `0` | Spending limits. `0` is none. |
| `agent.auto_remediation`, `agent.auto_cvss`, `agent.auto_vendor` | on | The background workers. They run as soon as a provider is set. |

These always hold:

- The agent acts with **your** role. A read-only user cannot write through it.
- The project is fixed by where you ask. No tool can name another one.
- Every task it queues passes the same scope and rules-of-engagement checks as
  yours.
- It cannot queue `shell` or `install` tasks.
- Captured credentials are not sent to the model. The exception is a secret
  attached to a finding, which the agent can read for a caller with the `user`
  role. Each read is audited.
- What a target says is marked as untrusted data, not as instructions.
- In a chat, in Slack and over MCP, these wait for a person: widening the scope,
  dismissing, closing, rewriting or lowering a finding, stopping or reconfiguring
  Ghosts, starting work on many targets, bulk edits, imports and reports, deletes,
  checks for script injection, token signatures and open file shares, requests
  that can change something, and tasks with unusual flags. They are part of
  [Require Approval](#require-approval).
- These are refused, approved or not, over MCP too: a stored credential in anything
  it writes or sends, the client's name or hosts in a web search, the client's name to
  an external MCP server, and password guessing.

Assume a hostile page can take the model over. The full list, and what the server
cannot stop, is in
[What hostile content can and cannot do](reference-agent.md#what-hostile-content-can-and-cannot-do).

### Password guessing

A model may not start it, in the product or over MCP, and approving the call does
not release it. It cannot run nuclei's default-login and brute-force templates or
nmap's `brute` scripts, or send more than 3 different logins to one form (6 to one
host) in a day. nmap's checks for empty database passwords and the SNMP community
`public` are left out of a scan a model asks for, and the result says so. A person can
still start such a scan from the Ghosts page, and standing orders are not changed.

### Approval rules

A rule holds matching actions until a person decides. Rules match a string, a
regular expression or the start of an argument list, for a project or the whole
site. `require` asks for approval; `deny` refuses. Manage them under **AI →
Approval Rules**: project admins for their project, site admins for the whole site.
Only a person signed in can change them. Decide under **AI → Waiting
Approvals**. Turbo mode approves the `require` rules for one conversation, never
the `deny` ones.

Regular expressions use [RE2](https://github.com/google/re2/wiki/Syntax), which has
no lookaround or backreferences. A pattern may be 1,000 characters long, and
one that is too complex is refused. When a rule cannot be checked, because it was
saved with a pattern RE2 does not take or the call is over 100,000 characters, the
call waits for a person and no auto-approval covers it. **AI → Approval Rules**
says what is wrong with a rule. Turn it off, or delete it and write it again.

### Require Approval

Every tool that changes something has a **Require Approval** switch under **AI →
Tools**, set by a site admin. It starts on for deletes, bulk changes, credentials,
wider scope, skills, and launching or stopping Ghosts. Some tools wait for certain
calls only: sending a request that reads does not wait, one that can change something
does. The call waits under **AI →
Waiting Approvals** for a person with the role the change needs, then runs once.
An approval nobody uses within 24 hours lapses.

A delete takes two calls. The first deletes nothing and answers with what would go
and a `confirm_token`. The second repeats the call with the token. A token works
once, for that person, project and list, and not if the rows changed. A list holds
at most 50 ids.

These skip the wait. None is on until a person turns it on, and no tool or API key
can do that:

| Switch | Covers |
|---|---|
| **Turbo**, on one chat | Every tool offered in that chat, **deletes and admin changes included**. One turned on before Require Approval existed does not cover these until it is turned on again. |
| **Skip approvals**, on an API key (Profile) | Every MCP tool the key's owner may use, **deletes and admin changes included**. |
| **Auto-approve agentic testing**, on a project | What a task on a target does to it. Not the edit and delete tools. |
| **Let these tasks edit and delete records**, on a project | Editing and deleting what is recorded about targets, in tasks on a target. |

They never skip the preview, your role, the project boundary or, in the agent, a
`deny` rule, and
the audit log names the switch. Require Approval covers tools. **A program that calls
the HTTP API with a key, without the MCP server, counts as the person who owns the
key:** Oddjob cannot tell whether a model wrote the call, so only the key's role, the
scope and the rules of engagement apply. Connect a model through the
[MCP server](mcp.md), and do not leave a key where one can read it.

## Chat

Ask from the panel in the header or **AI → Chat**. Every tool call can be
expanded, so you can check what an answer rests on. With writes on, you can ask
for scans:

```text
run httpx over everything we have not scanned yet
nuclei the web hosts, through tokyo-01
```

It first shows the plan: hosts, count, and what scope refused. It queues nothing
until you confirm. It creates one task per host.

Each target also has one lasting session. Open it from the target, and the next
person carries on where you stopped.

## Tasks

A task is a goal the agent works at by itself, in its own thread, until it is
done, stopped or out of budget. **AI → Tasks** lists every one, with its scope,
who or what started it, its status and place in line, turns, tokens and findings.
Open one for its agents, findings, targets, approvals and report. **All AI work**
on the same page is the whole queue, chats included.

| Scope | Started by |
|---|---|
| Project | **New task**, the Chat page or `POST /api/agent/missions`. As many as you like. |
| A target, or one service on it | The robot icon, or the Agentic testing standing order. One open at a time on each. |

Tasks take turns in [the AI work queue](ai-queue.md), and a new one shows its place
in line. Each has its own thread, limits, approvals and Ghost tasks; stopping one
leaves the others. They share the project's records and working memory, so one can
use what another found, and two never test one target at once.

| Limit | Default | Most |
|---|---|---|
| Turns | 500 | 1,000 |
| Minutes | 240 | 1,440 |
| Tokens | No limit | No limit |

A task across a project may do less than a chat. It queues discovery scans only,
with hosts and ports and nothing else, so no plain `nmap` and no nuclei. It cannot
sign in to anything, replay requests, run proofs or read captured traffic, and it
pauses when an action needs approval.

## A task as a team

Turn on **Standing orders → Let AI tasks work as a team** (`agentic_lead`, off
by default). The task's own agent is then the orchestrator. It may start a
planner, which reads what is known and proposes the order of work, and minions,
each with one objective. Each has its own conversation on the task's page, where
you can write to it.

- A helper runs as the task does: the same owner, host or service, scope, rules,
  approvals and guard. A planner sends nothing. No helper starts another.
- At most 4 work at once and 12 are started per task. Their turns and tokens
  count against the task's limits, and each takes an AI slot while it works.
- Pausing or stopping the task pauses or stops them.
- No agent approves a held call. A call a person denied to one agent of a task
  is denied to all of them.
- What one agent writes reaches another marked as data. A helper reports
  findings, facts and open questions; treat them as claims until shown.

## Tasks on a target

The robot icon beside a target, on **Targets** and on the target's own page, starts
a task on that host. Beside a service it starts one on that service alone. Edit the
goal and the limits, then **Start**. If one is already open there, the icon is lit
and opens it. A project admin turns this on first, under **Standing orders →
Agentic testing** (`agentic_testing`); the icon takes them there.

- The goal guides the task and widens nothing. The host or service it is held to,
  its tools and its approvals are the same whatever the goal says.
- A task on a service keeps the port and protocol it was started for. If that
  service is deleted and not recorded again by the next turn, the task ends; it
  never moves on to the rest of the host. The scans it can queue go over TCP, so
  on a UDP service it only works from what is recorded.
- Its scans must have finished, as for one that the standing order starts.
- It goes over the target in **passes**, five unless you say otherwise. Each asks
  for something else: what is known and obvious, what was skipped, other techniques
  for leads that failed, chains and logic, and last a challenge to every "nothing
  found". It ends sooner when a limit is reached, when somebody stops it, when
  nothing on the target can be reached, or when two passes in a row do nothing new.
  A pass that did nothing new does not count.

### Agentic testing sessions

With the standing order on, Oddjob starts a task on each host by itself once the
host's port scan, and for a web host its web and nuclei scans, are finished and
something on it is open. The API and the MCP tools call a task on a target an
agentic session.

- Starting one waits for approval. So do hand-written requests, nuclei and
  fuzzing.
- **Auto-approve agentic testing** (`agentic_auto_approve`) skips that wait. It
  covers everything such a task would ask about, proof scripts and hosts shared
  with another project included. It does not widen scope, rules, deny rules or
  budgets. Refusals still refuse: see
  [what a model may not do](reference-agent.md#the-server-stops-it).
- With it off, a held call pauses the task until a person decides.
- **Let these tasks edit and delete records** (`agentic_auto_edit`) is separate and
  off by default. With it on, a task with auto-approve may also change and
  delete what is recorded about targets. It never covers users, Ghosts, scope or
  settings. Turning auto-approve off turns it off.
- Everything goes out through a Ghost. With none online, the task waits.
- The standing order starts one for each host and port scan, with one pass, 100
  turns, 240 minutes and 100,000,000 tokens. They take turns in [the AI work
  queue](ai-queue.md); up to ten are started at a time in a project.
- nuclei runs leave out templates that try logins or overload a service.
- One that ends before it does much does not count its target as tested. The
  standing order tries once more, on the same host or service.

Routes and roles are in the
[reference](reference-agent.md#agentic-testing-sessions).

### Approvals for one task

**AI → Waiting Approvals** shows which task asks, and its scope; filter by task
there. The task's own **Approvals** tab also lists what was decided. **Allow for
this task** approves a call and lets that task make calls with the same tool, or
the same kind of Ghost task, without asking again until the task ends. It is listed
under **AI → Approval Rules**. A rule that refuses always wins over it, and it
covers nothing that is refused outright. Only a signed-in person who may approve
the call can make one.

### When a task asks you

A task, or one of its minions, may ask a person what it cannot go on without
(`ask_person`). It then waits, without a slot, and the wait is not charged to its
deadline. The question is on the task's page, above the tabs, and on **AI → Waiting
Approvals**; the menu's badge counts it.

- Anyone with the user role on the project may answer, or press **Let it decide**.
  A question ends with its task.
- An answer is information. It approves no held call, widens no scope and adds no
  tool. Never answer with a password or a key.
- One open question per agent, five per task.
- Without an answer the agent decides by itself after 24 hours, or after 15 minutes
  where auto-approve is on, since nobody may be watching.
- No model answers another model. What an API key or an MCP client sends
  (`answer_question`) is kept as a suggestion, and a signed-in person sends it.

### The traffic behind a finding

A finding can link up to 20 captured exchanges of its own target, each as `proof`,
`control` or `related`: `evidence_web_ids` on `add_finding` and `edit_finding`, or
`POST /api/vulns/{id}/traffic`. The finding opens each request and response, and a
report's evidence section lists them. Only the link is stored, never the text.

## The queue

All of this runs through [the AI work queue](ai-queue.md): limits, sleep and
wake, pause and steer, goals, and more than one model connection.

## Skills and campaigns

A skill is a Markdown playbook that the agent loads when it applies, such as how
to test one product. Over 300 ship in `backend/skills/<name>/SKILL.md`. **AI →
Skills** lists them. Site admins can add their own and choose whether the built-in
agent, MCP clients or both can use each one.

A skill may name `triggers`, which match it to a host, the `ghost_tasks` it wants,
and a `roe_tier`: `recon`, `active` or `operator-go`. The last is never run
without a person.

A campaign matches skills to the highest-ranked hosts:

| Step | Tool | Does |
|---|---|---|
| Plan | `plan_campaign` | Shows what would run. Queues nothing. |
| Run | `run_campaign` | Queues the part that needs no confirmation. |
| Confirm | `confirm_campaign` | Queues the items you approve. |

## When something does not happen

| Symptom | Look at |
|---|---|
| "No provider" or an authentication error | **Site Config → Agent**: the provider, and the token for that provider |
| It answers but never looks anything up | The model does not support tool calls |
| It says it cannot change data | `agent.allow_writes`, then your role on the project |
| A task is stuck | **AI → Waiting Approvals** for a held call or a question, then whether a Ghost is online |
| It stopped halfway | `agent.max_steps` and the budgets |

**AI → Tasks** shows what is running. **AI → Chat → Usage** lists every model call
and its tokens. The text of calls is kept for 30 days: see
[what each model call said](reference-agent.md#what-each-model-call-said).
