"""The eval harness scoring (evals/score.py, evals/run.py) — pure, no DB.

The confusion counts and every ratio are checked on a hand-built set whose
tp/fp/fn/tn are known by eye, so the metric is pinned; the verdict normaliser
is checked on its synonyms and on the unlabelled case it must drop; and the
bundled fixture is loaded and scored to prove the runner wires together.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from evals import run, score  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


print("== normalise maps the many spellings to true / false / None ==")
check("true synonyms", all(score.normalise(v) == "true"
      for v in ("true", "TP", "true_positive", "Confirmed", "real", "verified")))
check("false synonyms", all(score.normalise(v) == "false"
      for v in ("false", "fp", "FALSE_POSITIVE", "benign", "noise")))
check("unlabelled -> None", score.normalise("") is None
      and score.normalise(None) is None and score.normalise("maybe") is None)

print("\n== the confusion counts and ratios are exact ==")
# 2 TP, 1 FP, 1 FN, 1 TN by eye.
rows = [
    {"predicted": "true", "actual": "true"},     # TP
    {"predicted": "tp", "actual": "confirmed"},  # TP (synonyms)
    {"predicted": "true", "actual": "false"},    # FP
    {"predicted": "false", "actual": "true"},    # FN
    {"predicted": "false", "actual": "benign"},  # TN
    {"predicted": "maybe", "actual": "true"},    # dropped: unlabelled predicted
]
s = score.score(rows)
check("tp/fp/fn/tn counted", (s.tp, s.fp, s.fn, s.tn) == (2, 1, 1, 1),
      (s.tp, s.fp, s.fn, s.tn))
check("the unlabelled row is excluded from n", s.n == 5, s.n)
check("precision = tp/(tp+fp) = 2/3", s.precision == round(2 / 3, 4), s.precision)
check("recall = tp/(tp+fn) = 2/3", s.recall == round(2 / 3, 4), s.recall)
check("fp rate = fp/(fp+tn) = 1/2", s.fp_rate == 0.5, s.fp_rate)

print("\n== proof success counts attempts independently of triage ==")
prows = [
    {"predicted": "true", "actual": "true", "proof_attempted": True,
     "proof_succeeded": True},
    {"predicted": "true", "actual": "false", "proof_attempted": True,
     "proof_succeeded": False},
    {"predicted": "false", "actual": "false", "proof_attempted": True,
     "proof_succeeded": False},
    {"predicted": "false", "actual": "false"},   # no proof attempted
]
ps = score.score(prows)
check("attempts and successes counted", (ps.proof_attempted, ps.proof_succeeded) == (3, 1),
      (ps.proof_attempted, ps.proof_succeeded))
check("proof success = 1/3", ps.proof_success == round(1 / 3, 4), ps.proof_success)

print("\n== empty input is zero, never a divide-by-zero ==")
z = score.score([])
check("all zero on empty", (z.n, z.precision, z.recall, z.fp_rate,
                            z.proof_success) == (0, 0.0, 0.0, 0.0, 0.0), z)

print("\n== the bundled fixture loads and scores in range ==")
rep = run.report()
check("the sample fixture produces a report", rep["n"] >= 1, rep)
check("every ratio is a probability", all(0.0 <= rep[k] <= 1.0 for k in
      ("precision", "recall", "fp_rate", "proof_success")), rep)
check("the run.load reads the rows list",
      isinstance(run.load(run.DEFAULT_FIXTURE), list)
      and len(run.load(run.DEFAULT_FIXTURE)) >= 1)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
