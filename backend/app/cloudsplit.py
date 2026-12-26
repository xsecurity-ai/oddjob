"""Turning a percentage split into whole Ghosts. Pure: no database, no cloud.

Every function takes plain dicts keyed by provider. The dict's order is the
last tie-break, so callers pass clouds in one fixed order and the same input
always gives the same answer.
"""
from __future__ import annotations


def largest_remainder(total: int, weights: dict[str, int],
                      prefer: dict[str, int] | None = None) -> dict[str, int]:
    """`total` whole Ghosts shared in proportion to `weights`.

    Everyone gets the whole part of their share; what is left goes one each to
    the largest remainders. Between equal remainders it goes to a cloud that
    already has the extra one (`prefer` is what each has now), so a fleet that
    is on target stays on target, and then by dict order. A cloud with weight 0 never gets one."""
    out = dict.fromkeys(weights, 0)
    whole = sum(weights.values())
    if total <= 0 or whole <= 0:
        return out
    prefer = prefer or {}
    # Integer arithmetic: a float remainder makes 1/3 + 1/3 + 1/3 a coin toss.
    rem = {}
    for k, w in weights.items():
        out[k], rem[k] = divmod(total * w, whole)
    order = {k: i for i, k in enumerate(weights)}
    left = total - sum(out.values())
    ranked = sorted((k for k in weights if weights[k] > 0),
                    key=lambda k: (-rem[k], prefer.get(k, 0) <= out[k], order[k]))
    for k in ranked[:left]:
        out[k] += 1
    return out


def split_targets(total: int, weights: dict[str, int],
                  limits: dict[str, int] | None = None,
                  prefer: dict[str, int] | None = None) -> dict[str, int]:
    """`largest_remainder`, but no cloud goes above its limit: what it cannot
    take is shared among the rest in proportion. A cloud missing from `limits`
    has none. The result sums to less than `total` when nobody can take it."""
    limits = limits or {}
    out = dict.fromkeys(weights, 0)
    open_ = {k: w for k, w in weights.items() if w > 0}
    left = total
    while open_ and left > 0:
        got = largest_remainder(left, open_, prefer)
        full = [k for k in open_ if k in limits and got[k] > limits[k]]
        if not full:
            out.update(got)
            break
        for k in full:
            out[k] = max(limits[k], 0)
            left -= out[k]
            del open_[k]
    return out


def even_shares(clouds: list[str]) -> dict[str, int]:
    """Percentages for clouds that have none yet: equal, summing to 100."""
    return largest_remainder(100, dict.fromkeys(clouds, 1))


def rebalance(shares: dict[str, int], cloud: str, value: int) -> dict[str, int]:
    """Set one cloud's percentage and share the rest among the others in
    proportion to what they had (evenly if they had nothing). Always 100."""
    others = {k: v for k, v in shares.items() if k != cloud}
    if not others:
        return {cloud: 100}
    value = min(100, max(0, value))
    if not sum(others.values()):
        others = dict.fromkeys(others, 1)
    rest = largest_remainder(100 - value, others)
    return {k: value if k == cloud else rest[k] for k in shares}
