"""Replay a frozen engagement snapshot through a predictor (Phase 4.3).

`score.py` scores rows that already carry both a `predicted` and an `actual`
verdict. This is the step before it. A SNAPSHOT is a de-identified engagement
frozen as a list of CASES — each the inputs the agent would see (host, finding
title, signals) and the ground-truth `actual` verdict a human reached — with
NO `predicted`. `replay()` runs a PREDICTOR over the cases to fill in
`predicted` (and the proof outcome), producing exactly the rows `score()` eats.

The predictor is INJECTED, which is the point. The deferred half is the live
one: re-running the in-product agent against the snapshot to read its verdict.
That predictor is async and spawns the agent, and is out of scope here the way
3.3's sub-agent spawning is. What ships is the deterministic frame it plugs
into, plus two predictors that need nothing live:

  oracle_predictor      predicts the ground truth — a WIRING CHECK: replaying
                        with it must score precision = recall = 1.0, so a
                        regression in the frame (not the agent) is caught.
  predictions(mapping)  replays a PRECOMPUTED run: a {case_id -> verdict} (or
                        {case_id -> {predicted, proof_*}}) mapping some earlier
                        pass produced. This is how the deferred live predictor
                        feeds in once built — collect its verdicts async, then
                        replay deterministically so the scoring is reproducible.

`cases_from_records()` maps an arbitrary external suite's records (XBOW
validation-benchmarks, Cybench, …) into snapshot cases by naming the fields.
No suite's schema is hard-coded, so wiring one is a field map, not a code change
— and nothing here invents a schema it has not seen.
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections.abc import Callable, Iterable, Mapping

from .score import Scores, score

DEFAULT_SNAPSHOT = pathlib.Path(__file__).parent / "fixtures" / "snapshot.json"

#: A predictor maps one case to at least a `predicted` verdict, and optionally
#: `proof_attempted` / `proof_succeeded` booleans. It returns a mapping; a bare
#: verdict string is accepted too (treated as `{"predicted": <string>}`).
Predictor = Callable[[dict], Mapping | str | None]


def cases(snapshot) -> list[dict]:
    """The `cases` of a snapshot: a bare list, or an object with a `cases` list."""
    cs = snapshot.get("cases") if isinstance(snapshot, dict) else snapshot
    if not isinstance(cs, list):
        raise ValueError("snapshot must be a list of cases, or an object with "
                         "a `cases` list")
    return cs


def oracle_predictor(case: dict) -> dict:
    """Predict the ground truth. Replaying with this must score a perfect
    precision and recall — it checks the frame, not the agent."""
    expected = bool(case.get("proof_expected"))
    return {"predicted": case.get("actual"),
            "proof_attempted": expected, "proof_succeeded": expected}


def predictions(mapping: Mapping) -> Predictor:
    """A predictor that replays a PRECOMPUTED run keyed by case `id`.

    `mapping[case_id]` may be a verdict string or a mapping with `predicted`
    and optional `proof_attempted` / `proof_succeeded`. A case absent from the
    mapping gets no verdict (it drops out of the triage counts, honestly)."""
    def predictor(case: dict) -> Mapping:
        got = mapping.get(case.get("id"))
        if got is None:
            return {}
        return {"predicted": got} if isinstance(got, str) else got
    return predictor


def _row(case: dict, out: Mapping | str | None) -> dict:
    if isinstance(out, str):
        out = {"predicted": out}
    out = out or {}
    row = {"id": case.get("id"), "host": case.get("host"),
           "title": case.get("title"), "actual": case.get("actual"),
           "predicted": out.get("predicted")}
    # The predictor states what it attempted / proved. The snapshot's
    # `proof_expected` is only a hint for the oracle; it is never forced onto a
    # row, because whether a proof was attempted is the agent's behaviour, not
    # the ground truth.
    for k in ("proof_attempted", "proof_succeeded"):
        if k in out:
            row[k] = out[k]
    return row


def replay(snapshot, predictor: Predictor) -> list[dict]:
    """Run `predictor` over a snapshot's cases, returning scorer-ready rows —
    each the case's `id`/`host`/`title`/`actual` plus the predictor's
    `predicted` and proof outcome."""
    return [_row(case, predictor(case)) for case in cases(snapshot)]


def replay_and_score(snapshot, predictor: Predictor) -> tuple[list[dict], Scores]:
    """`replay()` then `score()` — the whole measurement in one call."""
    rows = replay(snapshot, predictor)
    return rows, score(rows)


def cases_from_records(records: Iterable, *, actual: Callable,
                       ident: Callable | None = None,
                       host: Callable | None = None,
                       title: Callable | None = None,
                       proof_expected: Callable | None = None) -> list[dict]:
    """Map external-suite records into snapshot cases.

    Each argument is a callable `record -> value` (or None to omit the field),
    so no suite's schema is baked in. `actual` is required and returns the
    ground-truth verdict; for a suite where every record is a real
    vulnerability, pass `actual=lambda r: "true"`. `ident` defaults to the
    record's index."""
    out: list[dict] = []
    for i, r in enumerate(records):
        case = {"id": ident(r) if ident else str(i), "actual": actual(r)}
        if host is not None:
            case["host"] = host(r)
        if title is not None:
            case["title"] = title(r)
        if proof_expected is not None:
            case["proof_expected"] = proof_expected(r)
        out.append(case)
    return out


def _fmt(snapshot, rows: list[dict], s: Scores, path) -> str:
    return (
        f"snapshot: {path}\n"
        f"  cases replayed : {len(rows)} "
        f"(predictor: oracle — a wiring check)\n"
        f"  triage sample  : {s.n} "
        f"(tp={s.tp} fp={s.fp} fn={s.fn} tn={s.tn})\n"
        f"  precision      : {s.precision:.3f}\n"
        f"  recall         : {s.recall:.3f}\n"
        f"  fp rate        : {s.fp_rate:.3f}\n"
        f"  proof success  : {s.proof_success:.3f}   "
        f"({s.proof_succeeded}/{s.proof_attempted} proven)\n"
        f"  (oracle scores a perfect precision/recall by construction; a real "
        f"predictor replaces it.)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    path = argv[0] if argv else DEFAULT_SNAPSHOT
    snapshot = json.loads(pathlib.Path(path).read_text())
    rows, s = replay_and_score(snapshot, oracle_predictor)
    print(_fmt(snapshot, rows, s, path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
