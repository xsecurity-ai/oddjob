"""Chained column filters, evaluated in the database.

A table that pages in SQL cannot filter in the browser: the browser
holds one page, so a filter applied there would hide rows from that
page and leave the total and the page count describing something else
entirely. The filters therefore have to travel with the query.

The wire format is the grid's own filter model, narrowed to what SQL
can answer:

    filters=[{"field":"status_code","op":">=","value":"500"},
             {"field":"url","op":"contains","value":"admin"}]
    logic=and

**An unusable filter is an error, never a silent pass.** If the field is
not filterable or the operator is unknown, this raises 400 and names
what it did not understand. The alternative — ignoring it and returning
rows — shows the operator a filtered-looking table that is not filtered,
which on a findings database is how something gets missed.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from fastapi import HTTPException
from sqlalchemy import Boolean, Float, Integer, Numeric, and_, func, not_, or_
from sqlalchemy.sql.elements import ColumnElement

#: Operators that need no value — everything else is skipped when its
#: value is blank, matching the grid, where a half-typed filter row
#: should not yet do anything.
_NO_VALUE = {"isEmpty", "isNotEmpty"}

_TEXT_OPS = {
    "contains", "doesNotContain", "equals", "doesNotEqual", "startsWith",
    "endsWith", "isEmpty", "isNotEmpty", "isAnyOf", "is", "not",
}
_NUM_OPS = {"=", "!=", ">", ">=", "<", "<=", "isEmpty", "isNotEmpty", "isAnyOf"}


def _as_number(v: Any, field: str) -> float:
    try:
        return float(str(v).strip())
    except (TypeError, ValueError) as e:
        raise HTTPException(
            400, f"filter on {field!r} needs a number, got {v!r}") from e


def _clause(col: ColumnElement, op: str, value: Any, field: str):
    whole = isinstance(getattr(col, "type", None), Integer)
    # Neither is an `Integer`, and `Float` is not a `Numeric` in every release.
    numeric = whole or isinstance(getattr(col, "type", None), (Float, Numeric))
    boolish = isinstance(getattr(col, "type", None), Boolean)

    if op == "isEmpty":
        return col.is_(None) if (numeric or boolish) else or_(col.is_(None), col == "")
    if op == "isNotEmpty":
        return col.isnot(None) if (numeric or boolish) else and_(col.isnot(None), col != "")

    if op == "isAnyOf":
        vals = value if isinstance(value, list) else [value]
        if not vals:
            return None
        if numeric:
            numbers = [_as_number(v, field) for v in vals]
            return col.in_([int(n) for n in numbers] if whole else numbers)
        if boolish:
            # Strings into a Boolean column are a database error (a 500
            # on Postgres), not an empty result.
            wanted = {str(v).strip().lower() in ("true", "1", "yes") for v in vals}
            return col.in_(sorted(wanted))
        # Case-insensitive, like "is" (ILIKE) and like the browser-side
        # tables. A plain IN made "is any of post" miss "POST".
        return func.lower(col).in_([str(v).lower() for v in vals])

    if boolish:
        truthy = str(value).strip().lower() in ("true", "1", "yes")
        return col.is_(truthy) if op in ("is", "equals", "=") else col.isnot(truthy)

    if numeric:
        n = _as_number(value, field)
        return {
            "=": col == n, "equals": col == n, "is": col == n,
            "!=": col != n, "doesNotEqual": col != n, "not": col != n,
            ">": col > n, ">=": col >= n, "<": col < n, "<=": col <= n,
        }.get(op) if op in _NUM_OPS | {"equals", "doesNotEqual", "is", "not"} else None

    s = str(value)
    # The documented examples use "=", which text columns refused.
    op = {"=": "equals", "!=": "doesNotEqual"}.get(op, op)
    esc = s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return {
        "contains": col.ilike(f"%{esc}%", escape="\\"),
        "doesNotContain": not_(col.ilike(f"%{esc}%", escape="\\")),
        "equals": col.ilike(esc, escape="\\"),
        "is": col.ilike(esc, escape="\\"),
        "doesNotEqual": not_(col.ilike(esc, escape="\\")),
        "not": not_(col.ilike(esc, escape="\\")),
        "startsWith": col.ilike(f"{esc}%", escape="\\"),
        "endsWith": col.ilike(f"%{esc}", escape="\\"),
    }.get(op)


def apply_filters(stmt, raw: str | None, allowed: dict[str, ColumnElement],
                  logic: str = "and",
                  custom: dict[str, Callable[[str, Any], Any]] | None = None):
    """Add the filters in `raw` to `stmt`.

    `allowed` maps the names the client may use to real columns, so a
    caller cannot filter on a column the endpoint never meant to expose.

    `custom` maps a field that is not one column (a country held on any
    of a target's addresses, say) to a function `(op, value) -> clause`.
    Its clauses join the same AND/OR as every other condition; handling
    such a field outside this list is how "US AND DE" once returned rows.
    """
    custom = custom or {}
    if not (raw or "").strip():
        return stmt
    try:
        items = json.loads(raw)
    except ValueError as e:
        raise HTTPException(400, f"filters is not valid JSON: {e}") from e
    if not isinstance(items, list):
        raise HTTPException(400, "filters must be a JSON array")

    clauses = []
    for item in items:
        if not isinstance(item, dict):
            raise HTTPException(400, f"each filter must be an object, got {item!r}")
        field = str(item.get("field") or "")
        op = str(item.get("op") or item.get("operator") or "contains")
        value = item.get("value")

        if field not in allowed and field not in custom:
            raise HTTPException(
                400, f"cannot filter on {field!r}. Filterable: "
                     f"{', '.join(sorted({*allowed, *custom}))}")
        if op not in _TEXT_OPS | _NUM_OPS:
            raise HTTPException(400, f"unknown filter operator {op!r}")
        # A row the user has added but not filled in yet is not a
        # filter. Matches the grid, which also waits for a value.
        if op not in _NO_VALUE and (value is None or value == ""
                                    or (isinstance(value, list) and not value)):
            continue

        c = (custom[field](op, value) if field in custom
             else _clause(allowed[field], op, value, field))
        if c is None:
            raise HTTPException(
                400, f"operator {op!r} does not apply to {field!r}")
        clauses.append(c)

    if not clauses:
        return stmt
    return stmt.where(or_(*clauses) if logic.lower() == "or" else and_(*clauses))
