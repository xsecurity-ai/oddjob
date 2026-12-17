"""Run the eval harness over a fixture and print the scores.

    python -m evals.run                     # the bundled sample fixture
    python -m evals.run path/to/export.json # a real frozen engagement

A fixture is a JSON object with a `rows` list; each row carries the agent's
`predicted` verdict, the ground-truth `actual` verdict, and optionally
`proof_attempted` / `proof_succeeded`. See `fixtures/sample.json` for the shape
and `evals/README.md` for how to freeze a real engagement into one.

This is the measurement, not the replay: producing the `predicted` verdicts by
actually re-running the agent against a de-identified engagement snapshot is the
deferred half. The scores here are only as honest as the fixture is.
"""
from __future__ import annotations

import json
import pathlib
import sys

from .score import score

DEFAULT_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "sample.json"


def load(path: str | pathlib.Path) -> list[dict]:
    """The `rows` of a fixture file."""
    data = json.loads(pathlib.Path(path).read_text())
    rows = data.get("rows") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError("fixture must be a list of rows, or an object with a "
                         "`rows` list")
    return rows


def report(path: str | pathlib.Path = DEFAULT_FIXTURE) -> dict:
    rows = load(path)
    s = score(rows)
    out = s.as_dict()
    out["fixture"] = str(path)
    return out


def _fmt(s: dict) -> str:
    return (
        f"fixture: {s['fixture']}\n"
        f"  triage sample : {s['n']} findings "
        f"(tp={s['tp']} fp={s['fp']} fn={s['fn']} tn={s['tn']})\n"
        f"  precision     : {s['precision']:.3f}   "
        f"(of what it called true, how much was)\n"
        f"  recall        : {s['recall']:.3f}   "
        f"(of what was true, how much it caught)\n"
        f"  fp rate       : {s['fp_rate']:.3f}   "
        f"(of what was false, how much it called true)\n"
        f"  proof success : {s['proof_success']:.3f}   "
        f"({s['proof_succeeded']}/{s['proof_attempted']} proven)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    path = argv[0] if argv else DEFAULT_FIXTURE
    print(_fmt(report(path)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
