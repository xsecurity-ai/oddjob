"""Operator colour tags on targets, and each engagement's legend for them.

A target can carry one of sixteen colours, set by hand from the Targets
grid, so an operator can mark the estate the way they think about it:
red for "we are in", green for "looked hard, nothing there", and so on.
What each colour MEANS is per engagement. The palette is fixed here,
and each project keeps its own legend mapping colour to label.

The colour is stored as a palette KEY, not a hex value. A key can be
validated, filtered and sorted on, and the palette can be re-tuned for
contrast without rewriting a single row.

A shared target (app/targetshare.py) is one row, so its colour is one
colour, seen the same in every engagement that holds it. The legend
that names the colour is still each project's own.
"""
from __future__ import annotations

import json

#: The sixteen, in the order the picker shows them. Hex values are
#: chosen to read on the app's dark background and to stay distinct
#: from each other at the size of a dot.
PALETTE: tuple[tuple[str, str], ...] = (
    ("red", "#ef4444"),
    ("orange", "#f97316"),
    ("amber", "#f59e0b"),
    ("yellow", "#eab308"),
    ("lime", "#84cc16"),
    ("green", "#22c55e"),
    ("teal", "#14b8a6"),
    ("cyan", "#06b6d4"),
    ("sky", "#0ea5e9"),
    ("blue", "#3b82f6"),
    ("indigo", "#6366f1"),
    ("violet", "#8b5cf6"),
    ("purple", "#a855f7"),
    ("pink", "#ec4899"),
    ("brown", "#a16207"),
    ("gray", "#9ca3af"),
)
KEYS = frozenset(k for k, _ in PALETTE)

#: Longest label a legend entry may carry. A legend is read at a
#: glance across the top of a grid; a paragraph belongs in notes.
MAX_LABEL = 40


def clean(value: str | None) -> str | None:
    """A palette key, or None to clear. Raises ValueError otherwise."""
    if value is None:
        return None
    v = str(value).strip().lower()
    if not v:
        return None
    if v not in KEYS:
        raise ValueError(f"{value!r} is not one of the colours: "
                         f"{', '.join(k for k, _ in PALETTE)}")
    return v


def load_legend(raw: str | None) -> dict[str, str]:
    """The stored legend, keeping only palette keys and non-empty labels."""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: str(v)[:MAX_LABEL] for k, v in data.items()
            if k in KEYS and str(v or "").strip()}


def dump_legend(legend: dict[str, str]) -> str:
    """Validate and serialise. An empty label removes that entry."""
    out: dict[str, str] = {}
    for k, v in (legend or {}).items():
        key = clean(k)
        label = str(v or "").strip()[:MAX_LABEL]
        if key and label:
            out[key] = label
    # Stored in palette order so the legend reads the way the picker does.
    return json.dumps({k: out[k] for k, _ in PALETTE if k in out})
