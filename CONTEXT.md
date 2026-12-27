# How Oddjob fits together

For someone, or an agent, new to the code. For the rules when changing it, see
[CLAUDE.md](CLAUDE.md). For using it, see the [README](README.md).

Oddjob records what an engagement knows about its targets, and what supports that
knowledge. Ghosts collect it, importers normalize it, and people and agents reason
over it.

## Vocabulary

| Word | Means | Not |
|---|---|---|
| **Project** | One engagement: its scope, people, Ghosts and data. Identified by `code`. | |
| **Target** | A host, mobile app or cloud resource. Can be shared by projects. | An address: a target can have several |
| **Finding** | One security issue or candidate that can be triaged alone. `Vuln` in code. | A general observation. Uncertainty is not `info` severity |
| **Proof (PoC)** | The steps or template that show a finding is real. | |
| **Evidence** | An observation or artifact that supports or contradicts a claim. | A summary of evidence |
| **Logbook entry** | One attempt on a target and its outcome, failures included. | What is currently understood |
| **Target intel** | The maintained picture of one target. Follows it when shared. | A list of findings. Link to them |
| **Software intel** | Research on one product in an engagement: version and evidence. | Target intel |
| **Ghost** | The Go agent that runs scans. `Agent` in code and in the database. | The AI |
| **Task** | One unit of work for a Ghost. `AgentTask` in code. | An AI Task |
| **AI Task** | A goal the AI works on unattended. `AgentMission`, "mission" in the API. | A Ghost task |
| **Agentic session** | An AI Task on one target or service: an `AgentMission` of kind `session`. | A chat |
| **Standing order** | Follow-up work a project does by itself. | A schedule |

`Agent` nearly always means a Ghost, and the AI is under `backend/app/agent/`.

## The parts

```mermaid
flowchart LR
  UI[React UI] -->|/api, cookie| API
  MCP[MCP clients] -->|/mcp, key| API
  Slack --> API
  API[FastAPI app<br>one process] --> DB[(PostgreSQL)]
  API --- W[Background workers]
  Ghost -->|signed, sealed| API
  Ghost --> T[Targets]
  Ghidra[Ghidra worker<br>optional] -->|own secret| API
  API --> LLM[Model provider]
```

- **The app** is one FastAPI process with one event loop. It serves the API, the
  built UI, MCP and the live event stream, and runs the workers.
- **PostgreSQL** holds everything, including the Ghost queue. There is no broker.
- **Ghosts** connect out to the app. They verify it, and it verifies them.
- **The Ghidra worker** is optional and separate, because the programs it reads are
  hostile. It asks the app for one file at a time and holds nothing else.
- **The model** is whichever provider the site or project chose. It acts only
  through tools.

## Where things live

### Backend, `backend/app/`

| Area | Files |
|---|---|
| Startup, middleware, workers | `main.py`, `db.py` |
| Tables, API shapes, settings | `models.py`, `schemas.py`, `settings_spec.py` |
| HTTP routes | `routers/` |
| Reading many tasks, failure reasons, bulk limits | `routers/taskbulk.py`, `taskfailures.py`, `bulkops.py` |
| Access | `gatekeeper.py` (is there a session), `security.py` (roles), `targetshare.py` (shared targets) |
| May this happen | `scopegate.py`, `scope.py`, `countrygate.py`, `roe.py`, `agent/gate.py` |
| Reading tool output | `importers/`, `importwork.py` |
| Ghost queue and follow-up work | `routers/agents.py`, `taskqueue.py`, `tasking.py`, `ipv6.py`, `automation.py` |
| Browser scripts | `browse.py`, `routers/web.py`; on the Ghost `tasks/browse.go` |
| Ghost trust | `agentcrypto.py` (identity), `agentseal.py` (encryption) |
| Cloud Ghosts | `clouds.py`, `fleets/`, `cloudaws.py`, `autoscale.py` |
| Ghost proxy | `proxyserver.py`, `proxyhub.py`, `socks.py`, `proxypolicy.py` |
| Software and CVEs | `software*.py`, `assetversions.py`, `fingerprints/`, `versionmatch.py`, `vulnfeed.py` |
| Which target a name or address means | `targetlookup.py`, `hosts.py`, `addresses.py` |
| Seen, but not being tested | `collateral.py` |
| Which files a code finding is in | `fileidentity.py` |
| Programs, and the Ghidra worker's answers | `binaries.py`, `routers/binaries.py`; the worker is `ghidra/` |
| Knowledge | `intel/`, `logbook.py`, `dossier.py`, `lineage.py` |
| The AI | `agent/`: `tools.py`, `providers.py`, `missions.py`, `sessions.py` |
| Slack | `slack.py`, `slackchat.py`, `slackcmd.py` |
| Secrets | `redact.py`, `secretcrypto.py`, `credseal.py`, `cloudcrypto.py` |
| Deleting and restoring | `trash.py` |
| Telling the UI | `events.py` |

Most modules open with a docstring that explains why they exist. Read it first.

### Frontend, `frontend/src/`

`App.tsx` has the layout and loads each view on demand. `views/` is one file per
page, `components/` the shared parts, `lib/api.ts` the API client, `lib/route.ts`
the URLs and `lib/useLive.ts` the event stream. The URL is the state. Data comes
through TanStack Query.

### Ghost, `ghost/internal/`

`agent` is the loop, `tasks` runs one unit of work, `tools` installs scanners,
`client` talks to Oddjob and `identity` holds the keys. `capacity` decides how much
to run at once, `blockwatch` notices when a target blocks it, and `spool` survives a
restart.

## Data model

```
Project --< Target --< Service
                  --< Vuln --< Poc, FindingSecret
                  --< WebAddress            captured exchanges
                  --< IntelFile, LogbookEntry, Event (the timeline)
        --< TargetShare                     a target lent to another project
        --< ProjectScope, ProjectACL, Credential, KnownSoftware, Report
        --< DiscoveredAsset                 collateral damage; may point at a moved Target
        --< WebAsset --< WebAssetFile       scripts and styles pages load
        --< SoftwareCleanup                 what a cleanup removed, to restore it
        --< Agent --< AgentTask
        --< ImportJob
        --< AgentMission, Approval          AI work
Setting                                     site settings, by key
AuditEvent                                  who did what
```

| Table | Identity |
|---|---|
| `Target` | project and host |
| `Service` | target, port, protocol |
| `WebAddress` | target and a hash of method, URL, request and response |
| `KnownSoftware` | project and normalized product name |

Things that surprise people:

- **Triage** is `needs_investigating` (the only value a scanner can set),
  `true_positive`, `false_positive` or `verified_benign`. The last two leave every
  count, but the row stays.
- **Deleting** a target, finding or report moves its rows to `TrashItem` and
  `TrashRow` for a while ([Trash](docs/trash.md)). Delete one with `trash.delete`,
  never `session.delete`.
- **`alive`** is true, false or null for "not checked".
- **A target can be out of sight.** One moved to Collateral Damage keeps its row and
  records; what lists targets to work on adds `collateral.listed(project)`.
- **`Agent`** rows are Ghosts, and `ApiKey` is what an MCP client uses.

## Main flows

### A request

Middleware in `main.py` checks the session, body size and origin, and writes the
audit trail. The route then checks the caller's role on the project. After a write
it publishes an event, and open browsers fetch again.

### A scan

1. A person, a standing order or an AI creates an `AgentTask`. Scope, countries and
   the rules of engagement are checked, and repeated work is refused.
2. A Ghost asks for work. The queue order and the project's routing choose a task,
   and the gates are checked again.
3. The task goes `queued`, `claimed`, `running`, then `done`, `failed` or
   `cancelled`.
4. The Ghost returns the tool's own output format, sealed.
5. The matching importer parses it and writes rows. Unknown hosts are held for a
   decision.
6. Standing orders look at what is new and queue the next step.

### An AI turn

1. `agent/providers.py` picks the project's provider, or the site's.
2. The model gets the tools its caller may use, and target text marked as untrusted.
3. Each call goes through one function, `run` in `agent/tools.py`, which applies
   approval rules.
4. Tokens and redacted text are recorded, and attempts go to the log book.

AI Tasks and agentic sessions run the same loop without a person typing, with limits
on steps, time and tokens. An MCP client brings its own model and uses the HTTP API
instead.

### Software to CVE

Services, web technology and fingerprint rules become `KnownSoftware`. It is
matched to a local copy of NVD and Exploit-DB, ranked, and offered as leads. A lead
becomes a finding only when someone confirms it.

## Read next

- [Reference](docs/reference.md): behavior in detail
- [Local development](docs/development.md): run it, change the schema, add a tool
- [Target intel design](docs/spec/target-intel.md)
