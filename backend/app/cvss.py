"""CVSS 3.1 base vectors and the score they work out to.

The score is never accepted from anybody: a caller, a model and an import
all give a vector, and this is the only thing that turns one into a number,
so the two cannot disagree on a finding. Formulae and weights are section 7
and Appendix A of the CVSS v3.1 specification (first.org). Base metrics only:
temporal and environmental ones are refused rather than silently dropped,
because a stored vector has to mean what the number beside it says.
"""
from __future__ import annotations

PREFIX = "CVSS:3.1"

_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
#: Metric -> value -> weight, in the order a vector is written. PR is the
#: scope-unchanged weight; `_PR_CHANGED` replaces it when scope changes.
METRICS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},
    "C": _CIA, "I": _CIA, "A": _CIA,
}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def parse(vector: str) -> dict[str, str]:
    """-> {metric: value}. Raises ValueError saying what is wrong."""
    parts = (vector or "").strip().upper().split("/")
    if parts[0] != PREFIX:
        raise ValueError(f"a CVSS vector starts with {PREFIX}/")
    out: dict[str, str] = {}
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if name not in METRICS:
            raise ValueError(f"{name or part!r} is not a CVSS 3.1 base metric")
        if not sep or value not in METRICS[name]:
            raise ValueError(f"{name} is one of {', '.join(METRICS[name])}")
        if name in out:
            raise ValueError(f"{name} is given twice")
        out[name] = value
    if missing := [m for m in METRICS if m not in out]:
        raise ValueError(f"missing base metric(s): {', '.join(missing)}")
    return out


def normalise(vector: str) -> str:
    """The vector in the specification's metric order."""
    got = parse(vector)
    return "/".join([PREFIX, *(f"{m}:{got[m]}" for m in METRICS)])


def _roundup(value: float) -> float:
    """Appendix A: up to one decimal, immune to float representation."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10


def score(vector: str) -> float:
    got = parse(vector)
    w = {m: METRICS[m][got[m]] for m in METRICS}
    changed = got["S"] == "C"
    if changed:
        w["PR"] = _PR_CHANGED[got["PR"]]
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
              if changed else 6.42 * iss)
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]
    return _roundup(min((1.08 if changed else 1) * total, 10))
