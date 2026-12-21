#!/usr/bin/env python3
"""Regenerate the vendored User-Agent pool from an upstream source.

The pool at ``backend/app/data/user_agents.txt`` is what a project
rotates through when `user_agent_random` is set (see
``backend/app/useragents.py``). It is vendored, not fetched at scan
time, so a scan never depends on a third-party endpoint being up.

This is the one thing that DOES reach out, and only when a person runs
it. It is not wired into the build or the app. Run it to refresh the
list when the common browsers have moved on:

    python scripts/refresh-user-agents.py                 # default source, top 200
    python scripts/refresh-user-agents.py --limit 100
    python scripts/refresh-user-agents.py --source <url-to-json-array>

Default source: microlinkhq/top-user-agents (MIT), a ranked JSON array
of the most common real browser User-Agents. See LICENSE-THIRD-PARTY.

Every candidate is held to the same rule as a typed `user_agent`: one
header line, no control bytes, at most 200 characters. A line that is
not is dropped here rather than vendored, because the data file is
input too and a CR in it is request splitting against the client.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

DEFAULT_SOURCE = (
    "https://raw.githubusercontent.com/microlinkhq/"
    "top-user-agents/master/src/index.json"
)
DATA = Path(__file__).resolve().parent.parent / "backend" / "app" / "data" / "user_agents.txt"
MAX_LEN = 200


def usable(ua: str) -> bool:
    return (
        bool(ua)
        and len(ua) <= MAX_LEN
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in ua)
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", default=DEFAULT_SOURCE,
                    help="URL of a JSON array of User-Agent strings")
    ap.add_argument("--limit", type=int, default=200,
                    help="keep at most this many (ranked order preserved)")
    args = ap.parse_args()

    with urllib.request.urlopen(args.source, timeout=30) as resp:  # noqa: S310
        data = json.load(resp)
    if not isinstance(data, list):
        print(f"source did not return a JSON array: {type(data).__name__}",
              file=sys.stderr)
        return 1

    out: list[str] = []
    seen: set[str] = set()
    for item in data:
        ua = (item or "").strip() if isinstance(item, str) else ""
        if not usable(ua) or ua in seen:
            continue
        seen.add(ua)
        out.append(ua)
        if len(out) >= args.limit:
            break

    if not out:
        print("source yielded no usable User-Agents; not overwriting",
              file=sys.stderr)
        return 1

    DATA.parent.mkdir(parents=True, exist_ok=True)
    DATA.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} user agents to {DATA.relative_to(Path.cwd())}"
          if DATA.is_relative_to(Path.cwd()) else
          f"wrote {len(out)} user agents to {DATA}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
