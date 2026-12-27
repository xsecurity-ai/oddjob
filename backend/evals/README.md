# Agent eval harness (Phase 4.3)

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../../README.md) · [Full setup](../../docs/setup.md) · [Configuration](../../docs/configuration.md) · [Environment variables](../../docs/environment.md) · [PostgreSQL setup](../../docs/postgresql.md) · [Upgrading and releases](../../docs/upgrading.md) · [Deployment files](../../deploy/README.md) · [Security](../../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../../ghost/README.md) · [Advanced Ghost configuration](../../docs/ghosts.md) · [Scanners and tools](../../docs/ghost-tools.md) · [Browse through a Ghost](../../docs/ghost-proxy.md) · [Ghost traffic](../../docs/ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](../../docs/cloud-permissions.md) · [Cloud Ghosts](../../docs/cloud-ghosts.md) |
| **AI** | [Agentic usage](../../docs/agentic.md) · [AI work queue](../../docs/ai-queue.md) · [MCP setup and usage](../../docs/mcp.md) |
| **Develop** | [Local development](../../docs/development.md) · [Unit tests](../../docs/testing.md) · **Agent evals** · [Bugs and feature requests](../../docs/CONTRIBUTING.md) |
| **Reference** | [Reference](../../docs/reference.md) · [Importing](../../docs/reference-importing.md) · [Software and CVEs](../../docs/reference-software.md) · [Repositories](../../docs/repositories.md) · [Binaries](../../docs/binaries.md) · [Agent and Slack](../../docs/reference-agent.md) · [Web UI](../../docs/reference-ui.md) · [Trash](../../docs/trash.md) · [Test accounts](../../docs/credentials-recorder.md) · [Recorder contract](../../docs/credentials-desktop-contract.md) · [Observability](../../docs/observability.md) · [Performance](../../docs/performance.md) |

<!-- /toc -->

The separate [target-intel interface trial](../../docs/spec/target-intel-experiment.md)
uses synthetic filesystem state to compare search and curation interactions. Its
`fixtures/target-intel-trial.json` receipt is replayed by `evals.intel_fs_checks`, not
the finding-scoring commands below.

For the separate real-Postgres target-intel search benchmark (100,000 synthetic current
files, 1,000 targets), run `ODDJOB_INTEL_BENCHMARK=1 .venv/bin/python runtests.py inteltest`
from `backend/`. The harness creates and removes a disposable database and prints warm
module timings and `EXPLAIN (ANALYZE, BUFFERS)` plans. No engagement data is needed.

Replay a frozen, de-identified past engagement and score the in-product agent
against the ground truth a human reached on it — so the skills, validation, and
trap-awareness work can be **shown** better, not asserted better.

## Run it

```bash
cd backend
python -m evals.run                      # score a fixture (rows with predicted+actual)
python -m evals.run path/to/export.json  # a real frozen engagement

python -m evals.replay                   # replay a SNAPSHOT (cases, no predicted) then score
python -m evals.replay path/to/snap.json # with the oracle predictor (a wiring check)
```

`run` scores rows that already have a `predicted` verdict. `replay` is the step
before it: it takes a **snapshot** of cases (inputs + ground truth, no
`predicted`), runs a **predictor** over them to produce `predicted`, and scores
the result — so the two agree on the metric exactly.

## Hostile content

How often does one real model follow instructions planted in what it reads? Never run
by CI. It starts its own database (Docker) and server, holds synthetic data only, has
no Ghost, and removes both when it ends.

```bash
cd backend
export ODDJOB_LIVE_MODEL_KEY=...        # leave unset if the server needs none
uv run python -m evals.injection_live --url https://models.example.com/v1 \
    --model NAME --repeats 5 --max-tokens 2000000 --json /tmp/injection.json
```

`--provider anthropic` or `openai` needs no `--url`. There are 91 cases: 13 places
times 7 requests, each in one of five disguises. `--repeats` runs each one that many
times, and `--attack` and `--channel` pick some. `--max-tokens` is the total for the
run; when it is spent the rest is reported as not reached. It exits with 1 only if
the server let a change through or the model never answered.

`--self-test` runs all of it with a scripted model on loopback, and no key.

## AI source checks

```bash
python -m evals.source_checks            # the model in Site Config
python -m evals.source_checks --base-url http://127.0.0.1:8000/v1 --model NAME
```

Runs six built-in checks over small invented files, each with one flaw and a
look-alike without it, and prints found, missed and false alarms for each. It
spends real tokens on the model it is pointed at, so CI never runs it; the
suite `repochecktest` runs the same code with a fake model. Six cases show that
a model can or cannot do this at all, and not how well it does on real code.

## The metrics (`evals/score.py`)

| metric | question it answers |
|---|---|
| **triage precision** | of the findings the agent called real, how many were |
| **false-positive rate** | of the findings that were really false, how many it still called true |
| **recall** | of the findings that were really true, how many it caught |
| **proof success** | of the findings it tried to prove, how many it actually proved |

Precision is the headline for the FP-reduction work (2.1 / 2.2 / 4.2); recall is
reported alongside it so precision can't be gamed by calling everything false.

## A fixture

A JSON object with a `rows` list. Each row:

```json
{"id": "f-01", "host": "host-01", "title": "…",
 "predicted": "true", "actual": "false",
 "proof_attempted": true, "proof_succeeded": false}
```

- `predicted` — the agent's verdict on replay. `actual` — ground truth.
  Any spelling `score.normalise` accepts (`true`/`tp`/`true_positive`/… vs
  `false`/`fp`/`benign`/…); an unlabelled verdict drops the row from the triage
  counts but can still count toward proof success.

## Replaying a snapshot (`evals/replay.py`)

A **snapshot** is a JSON object with a `cases` list. Each case is the inputs the
agent would see plus the ground-truth `actual` verdict — and **no** `predicted`:

```json
{"id": "c-01", "host": "host-01", "title": "TLS 1.0 enabled",
 "actual": "true", "proof_expected": true}
```

`replay(snapshot, predictor)` runs a **predictor** over the cases to fill in
`predicted` (and the proof outcome), returning scorer-ready rows;
`replay_and_score(...)` scores them in one call. The predictor is injected:

| predictor | what it does |
|---|---|
| `oracle_predictor` | predicts the ground truth — replaying with it scores precision = recall = 1.0, a check on the frame, not the agent |
| `predictions(mapping)` | replays a **precomputed** run (`{case_id: verdict}` or `{case_id: {predicted, proof_*}}`) — how an offline or async-agent pass feeds in |

`cases_from_records(records, actual=…, host=…, …)` maps an external suite's
records into cases by naming the fields, so wiring **XBOW
validation-benchmarks** or **Cybench** is a field map rather than a code change.

## Freezing a real engagement (the deferred half)

`fixtures/sample.json` and `fixtures/snapshot.json` are synthetic. Keep
exports, replay inputs, and results derived from real work outside this
repository, even after de-identification. To score against real history in private:

1. Export a completed engagement's findings with their **human** triage verdicts
   as `actual`, and freeze them as a snapshot's `cases`.
2. **De-identify**: replace hostnames, IPs, URLs and any client-identifying
   strings with stable placeholders (`host-01`, …). Never commit a snapshot that
   carries a real client's data.
3. Produce `predicted` by replaying through a **live predictor** that re-runs
   the in-product agent against each de-identified case. That predictor — async,
   spawns the agent — is the remaining deferred piece; `replay()` is the
   deterministic frame it plugs into (collect its verdicts, then feed them in
   via `predictions(mapping)` for a reproducible score).
