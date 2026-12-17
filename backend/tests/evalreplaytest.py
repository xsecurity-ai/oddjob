"""The eval-harness replay (evals/replay.py) — pure, no DB.

Replay turns a SNAPSHOT (cases with ground truth, no `predicted`) into
scorer-ready rows by running a predictor. The oracle predictor must score a
perfect precision/recall (it checks the frame, not the agent); a precomputed
`predictions` mapping must produce a confusion matrix known by eye; a case the
predictor leaves unlabelled must drop from the triage counts; and the external
`cases_from_records` adapter must map arbitrary records by named fields.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from evals import replay  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


# A hand-built snapshot: 3 true, 2 false by ground truth; 3 expect a proof.
SNAP = {"cases": [
    {"id": "c-01", "host": "h-01", "title": "a", "actual": "true", "proof_expected": True},
    {"id": "c-02", "host": "h-02", "title": "b", "actual": "false", "proof_expected": False},
    {"id": "c-03", "host": "h-03", "title": "c", "actual": "true", "proof_expected": True},
    {"id": "c-04", "host": "h-04", "title": "d", "actual": "false", "proof_expected": False},
    {"id": "c-05", "host": "h-05", "title": "e", "actual": "true", "proof_expected": True},
]}


print("== replay fills `predicted` and keeps the case fields ==")
rows = replay.replay(SNAP, replay.oracle_predictor)
check("one row per case", len(rows) == 5, len(rows))
check("rows carry id/host/title/actual from the case",
      rows[0]["id"] == "c-01" and rows[0]["host"] == "h-01"
      and rows[0]["title"] == "a" and rows[0]["actual"] == "true", rows[0])
check("predicted is filled by the predictor",
      all(r["predicted"] is not None for r in rows), rows)


print("\n== the oracle scores a perfect precision/recall (a wiring check) ==")
_, s = replay.replay_and_score(SNAP, replay.oracle_predictor)
check("precision = 1.0", s.precision == 1.0, s.precision)
check("recall = 1.0", s.recall == 1.0, s.recall)
check("fp rate = 0.0", s.fp_rate == 0.0, s.fp_rate)
check("3 tp, 0 fp, 0 fn, 2 tn", (s.tp, s.fp, s.fn, s.tn) == (3, 0, 0, 2),
      (s.tp, s.fp, s.fn, s.tn))
check("oracle attempts and proves exactly the 3 expected",
      s.proof_attempted == 3 and s.proof_succeeded == 3 and s.proof_success == 1.0,
      (s.proof_attempted, s.proof_succeeded))


print("\n== a precomputed `predictions` run yields a known confusion matrix ==")
# c-01 true (tp), c-02 true-but-false (fp), c-03 false-but-true (fn),
# c-04 false (tn), c-05 omitted -> unlabelled -> dropped from triage.
preds = replay.predictions({
    "c-01": "true",
    "c-02": {"predicted": "true", "proof_attempted": True, "proof_succeeded": False},
    "c-03": "false",
    "c-04": "false",
})
rows2, s2 = replay.replay_and_score(SNAP, preds)
check("1 tp, 1 fp, 1 fn, 1 tn", (s2.tp, s2.fp, s2.fn, s2.tn) == (1, 1, 1, 1),
      (s2.tp, s2.fp, s2.fn, s2.tn))
check("precision = 0.5", s2.precision == 0.5, s2.precision)
check("recall = 0.5", s2.recall == 0.5, s2.recall)
check("the omitted case is unlabelled, dropped from triage (n=4)", s2.n == 4, s2.n)
check("the omitted case still produced a row with predicted None",
      rows2[4]["id"] == "c-05" and rows2[4]["predicted"] is None, rows2[4])
check("proof counted from the predictor, not the snapshot hint",
      s2.proof_attempted == 1 and s2.proof_succeeded == 0,
      (s2.proof_attempted, s2.proof_succeeded))


print("\n== a bare verdict string from a predictor is accepted ==")
rows3 = replay.replay(SNAP, lambda c: "true")
check("string predictor -> predicted set, no proof keys",
      all(r["predicted"] == "true" and "proof_attempted" not in r for r in rows3),
      rows3[0])


print("\n== snapshot accepts a bare list and rejects a non-list ==")
bare = replay.replay([SNAP["cases"][0]], replay.oracle_predictor)
check("a bare list of cases replays", len(bare) == 1 and bare[0]["id"] == "c-01",
      bare)
raised = False
try:
    replay.cases({"nope": 1})
except ValueError:
    raised = True
check("an object without a `cases` list raises ValueError", raised)


print("\n== cases_from_records maps an external suite by named fields ==")
# A stand-in for an external benchmark record: every record is a real vuln.
records = [
    {"name": "bench-a", "target": "svc-a", "class": "sqli"},
    {"name": "bench-b", "target": "svc-b", "class": "xss"},
]
built = replay.cases_from_records(
    records,
    actual=lambda r: "true",            # every benchmark is a real vuln
    ident=lambda r: r["name"],
    host=lambda r: r["target"],
    title=lambda r: r["class"],
    proof_expected=lambda r: True)
check("one case per record", len(built) == 2, len(built))
check("fields mapped by the callables",
      built[0] == {"id": "bench-a", "actual": "true", "host": "svc-a",
                   "title": "sqli", "proof_expected": True}, built[0])
check("the built cases replay + score through the same frame",
      replay.replay_and_score(built, replay.oracle_predictor)[1].recall == 1.0)
check("ident defaults to the index when omitted",
      replay.cases_from_records([{"x": 1}], actual=lambda r: "false")[0]["id"] == "0")


print("\n== the bundled snapshot loads and replays end to end ==")
import json  # noqa: E402

snap = json.loads(replay.DEFAULT_SNAPSHOT.read_text())
rows4, s4 = replay.replay_and_score(snap, replay.oracle_predictor)
check("the bundled snapshot replays every case",
      len(rows4) == len(snap["cases"]) and len(rows4) == 10, len(rows4))
check("the oracle scores it a perfect precision/recall",
      s4.precision == 1.0 and s4.recall == 1.0, (s4.precision, s4.recall))
check("main() runs the bundled snapshot and returns 0", replay.main([]) == 0)


print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
