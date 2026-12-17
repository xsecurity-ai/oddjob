# Agentic Capabilities — Design Doc & PR Roadmap

## Context

Oddjob's agent today is a **read-mostly chat on a bare tool-use loop**. `agent/providers.py`
hand-rolls an Anthropic/OpenAI loop (`anthropic_chat`, `openai_chat`): one system prompt,
a flat list of ~124 tools (`agent/tools.py build()`), `max_tokens=4096`, no prompt caching,
no model routing. Two narrow autonomous workers sit beside it — `agent/pocworker.py`
(nuclei-template PoC, one finding at a time) and `agent/remediate.py` (remediation text,
one at a time). Execution is the Go Ghost (`ghost/internal/tasks/*`: amass, dnsx, gobuster,
httpx, katana(+openapi/secrets/validators), nuclei, ports, testssl, vhost, screenshot,
replay, pocscript). The whole thing is scope/RoE-gated (`scopegate.py`, `roe.py`,
`gatekeeper.py`) and the assistant previews a plan and queues nothing until a human says go.

That foundation is good. What's missing is everything above the single tool-call. There are
two **skills** today — `oddjob-reports` and `oddjob-software`, each a `SKILL.md` injected on
demand as a tool result — but through a bespoke loader (`reports_skill.py`) and a bespoke
tool per skill, with no registry, no triggers, no index, and no *technique* playbooks. Above
that the agent has no **planner** (it answers, it
does not run a campaign), no **structured working memory** (the chat thread is the only
state, and `budget.py` trims it by dropping tool results), and the loop itself leaves cheap
wins on the table (the 124-tool schema is resent uncached on every turn).

The 2026 offensive-AI landscape has converged on four things this roadmap adds: **skill
packs with index routing**, **explicit fact-graphs for long-horizon state**, **planner /
executor tiers**, and **evidence-gated source-vs-runtime validation**. None of it requires
throwing away what works — each phase builds on an existing Oddjob primitive.

This doc is the spec. Each numbered item below is one PR.

---

## Principles

- **Build on the gates, don't rebuild them.** Every new write/exec path goes through the
  same `scopegate`/`roe`/`gatekeeper` + plan-confirm that Ghost tasking already uses. A
  capability you could not queue by hand must not become queueable by asking an agent.
- **One at a time, worst first, bounded failure.** The pacing discipline in `pocworker.py`
  and `remediate.py` is the house pattern for any new autonomous worker.
- **"Found / absent / could-not-determine" are three answers.** New workers record the third
  honestly; a trap or an unreachable host is not a clean negative.
- **No client data in this repo.** Skills, fixtures and examples use `acme.example` / `ACME`.

---

## Phase 0 — Harness (P0, cheap, unblocks everything)

### 0.1 Prompt caching

Every turn re-sends the system prompt + the full tool schema (~124 tools) uncached. That is
the single largest avoidable cost, and the reason `budget.py` has to exist.

- `agent/providers.py` `_anthropic_tools()` / `anthropic_chat()` — add `cache_control:
  {"type": "ephemeral"}` to the last tool in the schema and to the system block, on the
  Anthropic path only (OpenAI path unchanged). Works on both the `x-api-key` and OAuth
  bearer flows; add the `prompt-caching` beta header where required.
- Surface `cache_read_input_tokens` / `cache_creation_input_tokens` in the `Reply.usage`
  dict so the UI transcript can show cache hits.
- Test: `tests/agenttest.py` — assert the request body carries `cache_control` on the
  system and the final tool, and that usage echoes cache fields from a stubbed response.

### 0.2 Parametrize `max_tokens` and add model routing

- **Shipped:** `agent/providers.py` — `max_tokens` is now a parameter on both `anthropic_chat`
  and `openai_chat`, default 4096 (so chat is unchanged; planning / report-writing can pass
  more). `agent/modelroute.py` — a thin `route(cfg, task, default)` lookup: a per-task model
  override lives in Site Config at `agent.model.<task>` (triage / remediation / poc / planning /
  validation), and `route()` returns it when set, falling back to the resolved default for an
  unknown task, an unset override, or a blank one — so routing only ever redirects a task an
  operator deliberately pointed elsewhere, and a deployment that configures nothing behaves
  exactly as before. No benchmarking engine, no provider switch; just a model-name lookup.
  `pocworker` (poc) and `remediate` (remediation) pass their resolved model through it; the five
  override keys are in `settings_spec`.
- Test: `tests/modelroutetest.py` (pure) — an override wins, an unknown/unset/blank task falls
  back to the default, the override is trimmed and the task name case-folded, and the
  settings_spec carries one override key per task.

---

## Phase 1 — Skills (P0, the headline)

A **skill** is a procedural playbook — identify → exploit → verify → report — that the agent
loads only when a target matches it, instead of carrying every technique in one system
prompt. Oddjob already ships this `SKILL.md` shape (`oddjob-reports`, `oddjob-software`), but
one-off: each has a bespoke loader and tool. This phase generalises it into a registry and
adds *technique* skills, mirroring the SKILL.md ecosystem (Claude-Red, yaklang/hack-skills)
and moving *procedure* out of the 158 KB `tools.py` monolith.

### 1.1 Skill format + loader

- Extend the existing `backend/skills/` tree (loaded per-skill today by `reports_skill.py`)
  with a general `app/skills.py` loader. `skills/<slug>/SKILL.md` with YAML front-matter:
  `name`, `description` (both required — the existing usage guides keep loading), and the
  OPTIONAL technique fields `triggers` (fingerprint/product globs), `roe_tier`
  (`recon | active | operator-go`), `ghost_tasks` (which task kinds it may queue),
  `version`. Body is the methodology in Markdown.
- `backend/app/skills.py` — loader + validator (front-matter schema, unknown-key refusal),
  mirroring `pocscript.check()`'s "reject early with a reason" shape.
- Seed with ports of three existing external playbooks rewritten generic:
  `weak-tls`, `exposed-admin-panel`, `leaked-api-key-validation`.
- Test: `tests/skillstest.py` — every shipped skill parses; a malformed skill is rejected
  with the offending field named.

### 1.2 Skill index + router (do not flat-load)

- `backend/app/skillindex.py` — build a compact index (slug, description, triggers, tier)
  from the tree at startup; this is what the agent sees, not the full bodies.
- Agent tools in `agent/tools.py`: `list_skills(query, host)` returns ranked index rows
  (by trigger match against the host's fingerprints — reuse `find_by_technology`'s
  matching); `get_skill(slug)` returns one full body. Progressive disclosure: the model
  pulls a body only when it commits to a technique.
- Expose both through `oddjob_mcp.py` so the MCP agent gets the same surface.
- Test: a Drupal-fingerprinted host ranks a `drupal` skill above unrelated ones.

### 1.3 Fingerprint auto-trigger

- `backend/app/fingerprints/` — when a target's fingerprint set matches a skill trigger,
  attach a lightweight "skill available" hint to the host (a tag or a timeline note), so
  the suggestion surfaces without the agent having to ask.
- Test: adding a matching fingerprint surfaces the skill; removing it withdraws the hint.

### 1.4 "Capture the kill" — write-back

- After a validation worker (Phase 2) confirms an exploit, draft or update the matching
  skill with the working proof and the FP traps seen, as a suggested-edit PR artifact (not
  an auto-commit). Productizes the human "capture the kill" habit.
- Out of scope for 1.x if it slips; file as a follow-up.

---

## Phase 2 — Validation agent (P1)

Generalize `pocworker.py` from *nuclei-template-only* into a **proof-method selector**, and
split the datastore's "reported" findings from "validated" ones with an evidence gate.

### 2.1 Multi-modal proof selection

- `app/proofselect.py` — pure `choose(...)` picks the lightest sufficient proof from a
  finding's own fields: nuclei template | `replay` | `testssl` (a Ghost task) | `exposure`
  (the credential path). `agent/pocworker.py` consults it in `build_one`, keeping
  one-at-a-time / worst-first / bounded.
- **Shipped (this PR):** the selector + its pure test, and the concrete gap it closes — a
  weak-TLS/POODLE finding now auto-queues a Ghost `testssl` task against its own `host:port`
  (recorded as a `testssl` Poc stub bound to the finding) instead of a nuclei template that
  only ever reports "could not test".
- **Deferred:** actually wiring the `replay` and `pocscript` branches, and a `skill`-procedure
  proof, into the worker — the selector already names them; only `testssl` queues a task today.
- Test: `tests/proofselecttest.py` — a TLS finding routes to `testssl`; a web-param finding
  routes to nuclei/replay; a credential finding keeps the EXPOSURE path.

### 2.2 Evidence-gated promotion — ALREADY BUILT (`app/verification.py`)

This predates the roadmap and is *stronger* than first described. `Vuln.verification_status`
(`unverified → verified`, plus `verified_at` and a `poe_level` proof-strength: none /
theoretical / observed / reproduced) already gates on **bound evidence**: a finding is
`verified` only when a bound proof (`Poc.vuln_id`) or captured response exists AND every
operator evidence-quote appears verbatim in it (gzip/deflate decoded first). It is surfaced
in the Vulns rollup, the REST serialization, and the Slack digest. No rebuild needed; the
`verification.evaluate(..., persist=True)` path is the gate. A future pass could auto-promote
when 2.1's queued proof passes, but the gate itself is done.

---

## Phase 3 — Working memory & orchestration (P1–P2)

### 3.1 Engagement fact-graph (P1)

The agent has no structured state beyond the chat thread. Add a per-engagement **Fact /
Intent / Hint graph** every worker reads/writes — hypotheses, techniques tried, what
worked/failed, next steps — so a campaign survives context limits instead of losing tool
results to `budget.py`.

- **Shipped (this PR):** `backend/app/factgraph.py` + a `facts` table (`project_id`, `kind`
  in `fact|intent|hint`, `subject`, `body`, `source`, timestamps; migration
  `b2f7a4c91d6e`). Project-scoped routes `GET`/`POST /api/facts` (`require_project`
  readonly/user), agent tools `read_facts` / `record_fact`, and their MCP wrappers. Reads
  filter hard on `project_id`, so one engagement's memory is invisible to another.
- **Shipped (recall pointer):** `budget.py` `fit()` takes a `recall_tool`; when a project is in
  view the caller (`routers/agent.py`, `slackchat.py`) passes `read_facts`, and a dropped
  result's placeholder points the model at recalling a distilled fact from the fact-graph before
  re-running the whole tool — cheaper than regenerating 200 rows. With no project (the
  all-engagements scope) there is no fact-graph, so the plain placeholder stands.
- **Deferred:** INLINE regeneration — the drop path reading the fact-graph itself and
  substituting the distilled fact's text (and naming the exact subject), rather than pointing
  the model at `read_facts`. That needs the DB in the (currently pure) trim path.
- Cross-engagement technique KB (P2 follow-up): index past logbook/findings so FP signatures
  (challenge-token keys, non-canonical token formats, distro backports, advertised≠accepted)
  are recalled, not rediscovered.
- Test: `tests/facttest.py` — a fact written in one engagement is read back in it (a second
  request is "another worker") and is absent from a different engagement; a non-member is
  refused entirely; malformed facts are refused, not stored.

### 3.2 Campaign orchestrator (P2)

- **Shipped (this PR):** `app/orchestrator.py` `plan()` — the DRY-RUN planner. Per ranked
  target (`app/ranking.py`): match skills (skillindex), list each skill's Ghost tasks, and
  mark every task `queue` (recon-tier + in scope, auto-eligible), `confirm` (active-tier,
  needs the plan-confirm), `operator` (operator-go/untiered, draft for a person) or
  `refused` (scope/RoE ceiling forbids it — `roe.refusal`). It queues NOTHING. Exposed as
  `GET /api/campaign/plan`, agent tool `plan_campaign`, and the MCP wrapper.
- **Shipped (executor):** `app/orchestrator.py` `execute()` — the gated other half.
  `confirm=False` is `plan()` (queues nothing); `confirm=True` queues the `queue`-marked
  tasks and ONLY those (recon-tier, in-scope), routing each through `create_pooled_task` —
  the one chokepoint `task_ghost` and the Ghost page use — so scope and the RoE are enforced
  in one place and the orchestrator cannot queue what an operator could not. `confirm` tasks
  are held, `operator` drafted, `refused` never run. Each queue is written to 3.1's
  fact-graph as a `campaign:<host>` intent, so the run is a record. Exposed as
  `POST /api/campaign/run`, agent WRITE tool `run_campaign`, and the MCP wrapper.
- **Shipped (per-task confirm):** `app/orchestrator.py` `confirm_tasks()` — the per-task human
  go for the `confirm`-tier tasks `execute()` holds. A person approves specific tasks by their
  `(host, skill, kind)` triple and only those queue, and only while they are still `confirm`-tier
  in a fresh `plan()` — a triple that now resolves to `queue`, `operator` or `refused` is
  rejected, never run, so the confirm can release an active-tier task a person looked at but
  never escalate an operator or override a scope/RoE refusal. Each approved queue still routes
  through `create_pooled_task` and is recorded to the fact-graph. Exposed as
  `POST /api/campaign/confirm`, agent WRITE tool `confirm_campaign`, and the MCP wrapper.
- **Deferred:** a standing worker that re-plans as results land. Validation + the finding write
  stay with the existing import/verification pipeline the queued task reports into — not
  re-implemented here.
- Test: `tests/orchestratortest.py` — the dry-run names hosts/skills/decisions and the
  scope-refusal and creates no `AgentTask`; `run confirm=false` queues nothing; `run
  confirm=true` queues exactly the one recon-tier task, holds the active/refused ones, creates
  the `AgentTask`, and records the `campaign:<host>` fact-graph intent; `confirm` with no
  approvals lists the confirm-tier tasks and queues nothing, approving the active-tier `httpx`
  queues exactly it, and an approval for a `refused`/`queue`/unknown task is rejected or
  unmatched and queues nothing.

### 3.3 Sub-agent fan-out (P2)

- **Shipped:** `app/orchestrator.py` `fanout()` + `app/concurrency.py`. The plan's
  rank-ordered targets are dealt round-robin into **disjoint** host shards — no host in two
  shards, every planned host in one — so parallel sub-agents never double-work. The worker
  count and each shard's slice of a **shared** connection budget come from `concurrency.py`
  (`MAX_WORKERS=5`, `CONNECTION_BUDGET=64`, divided not multiplied), which is the human
  workflow's "few agents, one budget" rule in code. Exposed as `GET /api/campaign/fanout`,
  agent tool `fanout_campaign`, and the MCP wrapper. Queues nothing — it is the division of
  labour; each shard is then driven by `run_campaign`.
  - *(Named `concurrency.py`, not `agent/budget.py` as first sketched: that path is taken —
    `app/agent/budget.py` already means fitting a conversation to the context window.)*
- **Deferred:** specialised worker *roles* (recon / web / validate / report) rather than
  host partitions, and actually spawning the sub-agents; the partition + budget is the safe,
  deterministic core they would build on, coordinated through 3.1's fact-graph.
- Test: `tests/concurrencytest.py` (the budget, pure — the cap holds at the edges, the
  budget divides) and `tests/orchestratortest.py` (fan-out is disjoint and complete, capped
  at `MAX_WORKERS`, the per-worker budget is `64/workers`, and a `workers` request can only
  ask for fewer).

---

## Phase 4 — Safety & measurement (P1–P2)

### 4.1 Per-skill RoE tiers (P1)

- Skills already carry an `roe_tier` (shipped in 1.1). **Shipped (this PR):** the gate in
  `roe.py` — `skill_gate(tier)` → `auto` (recon) | `confirm` (active) | `operator`
  (operator-go), and `may_autoqueue(tier)` (true only for recon). An unset or unrecognised
  tier is treated as `operator-go` (strictest), the same "unknown → most restrictive" rule
  `impact_of` follows, so an omission cannot open the gate. `get_skill` surfaces the gate to
  the agent. Tiers compose with scope and `max_impact`, never replace them.
- **Enforcement point:** 3.2's orchestrator must call `roe.may_autoqueue(skill.roe_tier)`
  before queuing anything a skill names — that is where the test's guarantee bites at
  runtime (there is no skill→task auto-queue path yet; the gate lands first, per the build
  order's "4.1 … gate how far 3.x can safely push").
- Test: `tests/roeskilltest.py` — an `operator-go` (or unset/unknown) skill never
  auto-queues; only `recon` does; the gate covers every `skills.ROE_TIERS` value.

### 4.2 Trap / decoy awareness (P2)

- **Shipped:** `app/traps.py`. A conservative heuristic over a host's own signals (improbable
  port count, one banner faked across many ports, a service that names itself a honeypot)
  scores trap-likelihood; `reconcile` flags the target with a withdrawable `trap:likely` tag
  (like `skillhints`), run in the fingerprint sweep so a signal that goes away withdraws the
  flag. The verification gate (`routers/findings.py::_set_verification`) reads it: a finding
  whose evidence is *supported* on a trap-likely host is recorded `cannot_confirm`
  (could-not-determine), **never** auto-promoted to `verified` — a trap's "success" is the
  thing to distrust. It only ever downgrades; it never invents a finding.
  - *(Named `trap`, not `decoy`: `app/decoy.py` already means OUR Ghost's takeover-proof
    page. This is about THEIR honeypot catching us.)*
- **Shipped (active analysis):** `traps.probe_tells(probes)` — the analysis half of active
  liveness / shadow-routing detection. Given the responses to a set of crafted probes (a random
  path that should 404, two different requests that should differ) it reads the tells a honeypot
  or shadow route leaves: answering everything (a 2xx to an `expect_absent` probe), one canned
  response wearing many URLs (byte-identical replies to distinct requests, retry-safe), a
  honeypot signature in the reply. Pure, additive with `score()`, downgrade-only.
- **Deferred:** SENDING the crafted probes — a live act (a Ghost task / an operator) whose
  responses `probe_tells` then scores — and wiring its result into `reconcile`/the gate.
- Test: `tests/trapstest.py` — the same supported finding verifies on a normal host but is
  held at `cannot_confirm` on a trap-flagged one (the roadmap's "cannot auto-promote to
  validated"), plus the score heuristic and the tag reconcile/withdraw.

### 4.3 Eval harness (P2)

- **Shipped:** `backend/evals/` — `score.py` computes triage **precision**, **false-positive
  rate**, **recall** and **proof success** from label rows (a row carries the agent's
  `predicted` verdict and the ground-truth `actual`, plus optional proof outcome), with a
  verdict normaliser over the many spellings and divide-by-zero handled. `run.py`
  (`python -m evals.run [fixture]`) loads a fixture and prints the scores; `fixtures/sample.json`
  is a fully de-identified sample; `README.md` documents the metrics and how to freeze a real
  engagement. Precision is the headline for the FP-reduction work (2.1 / 2.2 / 4.2); recall is
  reported alongside so it can't be gamed by calling everything false.
- **Shipped (replay frame):** `backend/evals/replay.py` — a **snapshot** is a de-identified
  engagement frozen as cases (inputs + ground-truth `actual`, no `predicted`); `replay(snapshot,
  predictor)` runs a PREDICTOR over the cases to produce the `predicted` rows `score()` eats, and
  `replay_and_score()` does both. Two predictors need nothing live: `oracle_predictor` (predicts
  the ground truth — replaying with it scores a perfect precision/recall, a check on the frame)
  and `predictions(mapping)` (replays a precomputed run, how an async-agent pass feeds in).
  `cases_from_records(records, actual=…, …)` maps an external suite's records into cases by
  naming the fields, so wiring XBOW / Cybench is a field map, not a schema baked into code.
  `python -m evals.replay [snapshot]`; `fixtures/snapshot.json` is a synthetic sample.
- **Deferred:** the LIVE predictor — re-running the in-product agent (async, spawns the agent)
  against each de-identified case to read its verdict — and committing concrete XBOW
  validation-benchmarks / Cybench fixtures (their real record schemas, mapped through
  `cases_from_records`). `replay()` is the deterministic frame both plug into.
- Test: `tests/evalscoretest.py` (pure) — the confusion counts and every ratio on a hand-built
  set, the normaliser's synonyms and the unlabelled drop, empty input, and the bundled fixture
  loading and scoring in range. `tests/evalreplaytest.py` (pure) — the oracle scores a perfect
  precision/recall, a precomputed `predictions` run yields a confusion matrix known by eye, an
  omitted case drops from triage, `cases_from_records` maps by named fields, and the bundled
  snapshot replays end to end.

---

## Build order

1. **0.1 + 0.2** (harness) — cheap, makes a bigger agent affordable.
2. **1.1 → 1.3** (skills) — highest leverage; the seed content already exists as playbooks.
3. **2.1 + 2.2** (validation) — reuses Ghost tasks already shipped; immediate FP reduction.
4. **3.1 → 3.2 → 3.3** (memory → orchestration → fan-out).
5. **4.1 + 4.3** in parallel with 3.x — they gate how far 3.x can safely push.

Each phase is independently shippable and leaves the agent working if the next never lands.
