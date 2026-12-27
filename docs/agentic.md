# Agentic usage

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | **Agentic usage** · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Oddjob has its own agent. It answers questions from the engagement's data and,
if you allow it, changes data and tests targets. Nothing here works until you
[choose a model provider](#choose-a-model-provider). To use your own agent
instead, see [MCP](mcp.md).

| You want | Use | It starts when |
|---|---|---|
| An answer, or one task done | [Chat](#chat), in the app or [Slack](reference-agent.md#answering-in-slack) | you ask |
| A goal worked on unattended | [A mission](#missions) | someone starts one |
| Each host tested after its scans | [Agentic testing sessions](#agentic-testing-sessions) | a standing order is on |
| Remediation, CVSS vectors and vendors filled in | Background workers, in Site Config | a finding or product lacks one |
| A plan across the top hosts | [Skills and campaigns](#skills-and-campaigns) | you ask |

Everything is under **AI** in the sidebar: Tasks, Sessions, Waiting Approvals,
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
| **Auto-approve agentic testing**, on a project | What a session does to its target. Not the edit and delete tools. |
| **Let sessions edit and delete records**, on a project | Editing and deleting what is recorded about targets, in those sessions. |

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

## Missions

A mission is a goal the agent works at by itself, in its own thread. It runs until
it is done, stopped or out of budget. Start one from the Chat page or
`POST /api/agent/missions`. A project can have one at a time.

| Limit | Default | Most |
|---|---|---|
| Turns | 500 | 1,000 |
| Minutes | 240 | 1,440 |
| Tokens | No limit | No limit |

A mission may do less than a chat. It queues discovery scans only, with hosts and
ports and nothing else, so no plain `nmap` and no nuclei. It cannot sign in to
anything, replay requests, run proofs or read captured traffic, and it pauses when
an action needs approval.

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

## Agentic testing sessions

Turn on **Standing orders → Agentic testing** (`agentic_testing`). When a host's
port scan, and for a web host its web and nuclei scans, are finished, and
something on it is open, Oddjob opens
a session that tests that host further.

- Starting a session waits for approval. So do hand-written requests, nuclei and
  fuzzing.
- **Auto-approve agentic testing** (`agentic_auto_approve`) skips that wait. It
  covers everything a session would ask about, proof scripts and hosts shared
  with another project included. It does not widen scope, rules, deny rules or
  budgets, and refusals still refuse: see
  [what a model may not do](reference-agent.md#the-server-stops-it).
- With it off, a held call pauses the session until a person decides.
- **Let sessions edit and delete records** (`agentic_auto_edit`) is separate and
  off by default. With it on, a session with auto-approve may also change and
  delete what is recorded about targets. It never covers users, Ghosts, scope or
  settings. Turning auto-approve off turns it off.
- Everything goes out through a Ghost. With none online, the session waits.
- There is one session for each host and port scan, and they take turns in [the
  AI work queue](ai-queue.md); up to ten are started at a time in a
  project. Each may take 20 turns, 240 minutes and 3,000,000 tokens.
- nuclei runs leave out templates that try logins or overload a service.

A grey robot icon beside a target's session icon, on **Targets**, and to the
left of the host column on **Services**, starts one by hand instead of
waiting for the standing order: the Targets icon on everything known about
the whole host, the Services icon confined to that one service. A manual
start goes through the same approval gate as an automatic one, and the icon
lights up and opens the running or queued session instead of starting a
second one while its scope -- the whole host, or that one service -- already
has one open. If a host or service's session ends before it does much, the
standing order's own retry (and the next manual start on that scope) takes
over the same scan generation and stays confined to the scope that session
was: a retry of a service-scoped session never widens to the whole host.

Routes and roles are in the
[reference](reference-agent.md#agentic-testing-sessions).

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
| A session or mission is stuck | **AI → Waiting Approvals**, then whether a Ghost is online |
| It stopped halfway | `agent.max_steps` and the budgets |

**AI → Tasks** shows what is running. **AI → Chat → Usage** lists every model call
and its tokens. The text of calls is kept for 30 days: see
[what each model call said](reference-agent.md#what-each-model-call-said).
