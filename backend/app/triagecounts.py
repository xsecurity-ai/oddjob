"""Which findings count toward totals (#12).

One clause, used by every count and rollup, so "how many criticals does
this host have" has the same answer on every page. A finding triaged
verified benign stays in the findings list and stops counting. A false
positive goes to the trash (app/trash.py), and does not count while it is
still here: a project that keeps no trash keeps it in the list.
"""
from __future__ import annotations

import json

from .filtering import _NO_VALUE
from .models import DISMISSED_TRIAGE, Vuln

#: The verdict that also sends a finding to the trash (app/trash.py).
FALSE_POSITIVE = "false_positive"


def counts_toward_totals():
    """SQL clause: this finding has not been dismissed by triage."""
    return Vuln.triage.notin_(DISMISSED_TRIAGE)


def filters_mention_triage(raw: str | None) -> bool:
    """Whether a chained-filter JSON explicitly asks about triage.

    When someone filters on triage (say `triage = false_positive`) they
    are deliberately asking to see dismissed findings, so the default
    exclusion steps aside. Malformed JSON is left to `apply_filters`,
    which reports it properly.
    """
    if not raw:
        return False
    try:
        items = json.loads(raw)
    except (TypeError, ValueError):
        return False
    if isinstance(items, dict):
        items = [items]
    return isinstance(items, list) and any(
        isinstance(i, dict) and str(i.get("field") or "") == "triage"
        # An unfilled row is skipped by `apply_filters`, so it asks nothing.
        and (str(i.get("op") or i.get("operator") or "contains") in _NO_VALUE
             or i.get("value") not in (None, "", []))
        for i in items)
