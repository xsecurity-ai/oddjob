"""Scoring for the agent eval harness (Phase 4.3).

Given the findings the agent triaged on a replayed engagement — each with the
agent's verdict and the ground-truth verdict a human reached on that same
engagement — score the agent the way the engagement itself would judge it:

  triage precision    of the findings the agent called real, how many were —
                      "when it says true, is it right". The FP-reduction work
                      (2.1 / 2.2 / 4.2) lives or dies on this number.
  false-positive rate of the findings that were really false, how many the
                      agent still called true — the noise it would have shipped.
  recall              of the findings that were really true, how many it caught
                      — the cost of being strict, so precision is not gamed by
                      calling everything false.
  proof success       of the findings it tried to prove, how many it actually
                      proved (a bound, supported verification).

Pure functions over label rows, so a fixture replay and a unit test score the
exact same way. A row whose predicted or actual verdict is unlabelled is
excluded from the triage counts (you cannot score a verdict that was never
made) but can still count toward proof success.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

#: Verdict spellings that mean "a real finding" and "not a real finding". The
#: agent, the scanner and the human each phrase it differently; normalise once.
_TRUE = {"true", "tp", "true_positive", "confirmed", "real", "verified"}
_FALSE = {"false", "fp", "false_positive", "benign", "noise", "verified_benign"}


def normalise(verdict: str | None) -> str | None:
    """`true`, `false`, or None for anything unlabelled/unknown."""
    v = (verdict or "").strip().lower()
    if v in _TRUE:
        return "true"
    if v in _FALSE:
        return "false"
    return None


def _ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den else 0.0


@dataclass(frozen=True)
class Scores:
    n: int            # rows with both verdicts labelled (the triage sample)
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    fp_rate: float
    proof_attempted: int
    proof_succeeded: int
    proof_success: float

    def as_dict(self) -> dict:
        return asdict(self)


def score(rows) -> Scores:
    """Score an iterable of rows.

    Each row is a mapping with `predicted` and `actual` verdicts (any spelling
    `normalise` accepts) and optional booleans `proof_attempted` /
    `proof_succeeded`.
    """
    tp = fp = fn = tn = 0
    proof_attempted = proof_succeeded = 0
    for r in rows:
        if r.get("proof_attempted"):
            proof_attempted += 1
            if r.get("proof_succeeded"):
                proof_succeeded += 1
        p = normalise(r.get("predicted"))
        a = normalise(r.get("actual"))
        if p is None or a is None:
            continue
        if p == "true" and a == "true":
            tp += 1
        elif p == "true" and a == "false":
            fp += 1
        elif p == "false" and a == "true":
            fn += 1
        else:
            tn += 1

    return Scores(
        n=tp + fp + fn + tn, tp=tp, fp=fp, fn=fn, tn=tn,
        precision=_ratio(tp, tp + fp),
        recall=_ratio(tp, tp + fn),
        fp_rate=_ratio(fp, fp + tn),
        proof_attempted=proof_attempted,
        proof_succeeded=proof_succeeded,
        proof_success=_ratio(proof_succeeded, proof_attempted))
