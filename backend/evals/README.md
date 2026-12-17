# Agent eval harness (Phase 4.3)

Replay a frozen, de-identified past engagement and score the in-product agent
against the ground truth a human reached on it — so the skills, validation, and
trap-awareness work can be **shown** better, not asserted better.

## Run it

```bash
cd backend
python -m evals.run                      # the bundled sample fixture
python -m evals.run path/to/export.json  # a real frozen engagement
```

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

## Freezing a real engagement (the deferred half)

`fixtures/sample.json` is synthetic. To score against real history:

1. Export a completed engagement's findings with their **human** triage verdicts
   as `actual`.
2. **De-identify**: replace hostnames, IPs, URLs and any client-identifying
   strings with stable placeholders (`host-01`, …). Never commit a fixture that
   carries a real client's data.
3. Produce `predicted` by re-running the agent against the de-identified
   snapshot — this replay step is not yet built; the scoring above is what it
   will feed.
