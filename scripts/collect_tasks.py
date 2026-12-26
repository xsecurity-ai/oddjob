#!/usr/bin/env python3
"""Save every failed Ghost task in a time window, with its detail, as JSON lines.

    export ODDJOB_URL=https://your-oddjob-host
    export ODDJOB_API_KEY=msk_...
    scripts/collect_tasks.py ACME --hours 72 --out failed.jsonl

An example of reading tasks in bulk: a thousand a request instead of one.
Standard library only. The key is read from the environment, so it is not in
your shell history or the process list. ODDJOB_CA_BUNDLE names a certificate
to trust, for a self-signed server.

- `failed.jsonl` has one task a line, in the shape of POST /api/ghosts/tasks/detail.
- `failed.jsonl.state` holds the window and the cursor. Run the same command
  again to continue where it stopped; use --restart to begin again.
- When all are saved, each is checked once more. Tasks that were run again or
  restarted since they were read are listed in `failed.jsonl.changed`.
- Told to slow down (429) or cut off, it waits as asked, or longer each time.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

RETRY = (429, 502, 503, 504)
TRIES = 8


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the key to wherever it points."""

    def redirect_request(self, *args, **kwargs):
        return None


class Oddjob:
    def __init__(self, base: str, key: str) -> None:
        self.base, self.key = base.rstrip("/"), key
        context = ssl.create_default_context(cafile=os.environ.get("ODDJOB_CA_BUNDLE") or None)
        self.http = urllib.request.build_opener(
            NoRedirect, urllib.request.HTTPSHandler(context=context))

    def post(self, path: str, body: dict) -> dict:
        wait = 1.0
        for attempt in range(1, TRIES + 1):
            asked = None
            request = urllib.request.Request(
                self.base + path, data=json.dumps(body).encode(), method="POST",
                headers={"Authorization": f"Bearer {self.key}",
                         "Content-Type": "application/json"})
            try:
                with self.http.open(request, timeout=120) as answer:
                    return json.load(answer)
            except urllib.error.HTTPError as e:
                if e.code not in RETRY:
                    raise SystemExit(f"{path}: HTTP {e.code} "
                                     f"{e.read(500).decode(errors='replace')}") from None
                problem, asked = f"HTTP {e.code}", e.headers.get("Retry-After")
            except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as e:
                problem = str(e)
            if attempt == TRIES:
                raise SystemExit(f"{path}: gave up after {TRIES} tries: {problem}. "
                                 "Run the same command to continue.")
            pause = float(asked) if asked and asked.isdigit() else wait
            print(f"  {problem}; waiting {pause:.0f}s", file=sys.stderr)
            time.sleep(pause + random.random() / 2)
            wait = min(wait * 2, 60)
        raise AssertionError("unreachable")


def save_state(path: Path, state: dict) -> None:
    # Replaced whole, so being stopped mid-write cannot leave half a file.
    partial = path.with_name(path.name + ".part")
    partial.write_text(json.dumps(state))
    partial.replace(path)


def collect(api: Oddjob, path: str, state: dict, state_file: Path, out: Path,
            limit: int) -> None:
    out.touch()
    with out.open("r+b") as f:
        # What was written after the last saved cursor is read again.
        f.truncate(state["bytes"])
        f.seek(state["bytes"])
        while not state["done"]:
            page = api.post(path, {**state["query"], "cursor": state["cursor"], "limit": limit})
            for row in page["items"]:
                f.write(json.dumps(row).encode() + b"\n")
            for bad in page["errors"]:
                print(f"  task {bad['id']}: {bad['error']}", file=sys.stderr)
            f.flush()
            os.fsync(f.fileno())
            state["bytes"] = f.tell()
            state["saved"] += len(page["items"])
            state["cursor"], state["done"] = page["next_cursor"], not page["has_more"]
            save_state(state_file, state)
            print(f"  {state['saved']} tasks saved", file=sys.stderr)


def changed(api: Oddjob, path: str, out: Path) -> list[dict]:
    """Tasks that are not what they were when they were saved."""
    was: dict[int, tuple] = {}
    with out.open() as f:
        for line in f:
            row = json.loads(line)
            was[row["id"]] = (row["state"], row["attempts"], row["updated_at"])
    ids, moved = list(was), []
    for start in range(0, len(ids), 5000):
        # No fields asked for: what identifies a row always comes.
        body = {"ids": ids[start:start + 5000], "fields": [], "limit": 1000, "cursor": None}
        while True:
            page = api.post(path, body)
            moved += [{"id": r["id"], "was": was[r["id"]],
                       "now": (r["state"], r["attempts"], r["updated_at"])}
                      for r in page["items"]
                      if (r["state"], r["attempts"], r["updated_at"]) != was[r["id"]]]
            moved += [{"id": i, "was": was[i], "now": None} for i in page["missing"]]
            if not page["has_more"]:
                break
            body["cursor"] = page["next_cursor"]
    return moved


def main() -> None:
    p = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    p.add_argument("project")
    p.add_argument("--hours", type=float, default=72, help="how far back (default 72)")
    p.add_argument("--state", default="failed", help="failed (default), complete, or all")
    p.add_argument("--time-field", default="finished", choices=("created", "started", "finished"))
    p.add_argument("--output-bytes", type=int, default=0,
                   help="also save this much of each task's raw output")
    p.add_argument("--limit", type=int, default=1000, help="tasks a request (default 1000)")
    p.add_argument("--out", type=Path, default=Path("tasks.jsonl"))
    p.add_argument("--restart", action="store_true", help="begin again, replacing --out")
    a = p.parse_args()
    base, key = os.environ.get("ODDJOB_URL"), os.environ.get("ODDJOB_API_KEY")
    if not base or not key:
        raise SystemExit("set ODDJOB_URL and ODDJOB_API_KEY")
    if urllib.parse.urlsplit(base).scheme not in ("http", "https"):
        raise SystemExit("ODDJOB_URL starts with https:// or http://")

    state_file = a.out.with_name(a.out.name + ".state")
    asked = [a.project, a.hours, a.state, a.time_field, a.output_bytes]
    if state_file.exists() and not a.restart:
        state = json.loads(state_file.read_text())
        if state["asked"] != asked:
            raise SystemExit(f"{state_file} is from a different run; use --restart or --out")
    else:
        if a.out.exists() and not a.restart:
            raise SystemExit(f"{a.out} exists; use --restart to replace it")
        a.out.write_bytes(b"")
        # The end is fixed now, so tasks that finish while this runs are left
        # for the next run instead of shifting this one.
        until = datetime.now(UTC)
        query = {"since": (until - timedelta(hours=a.hours)).isoformat(),
                 "until": until.isoformat(), "time_field": a.time_field}
        if a.state != "all":
            query["state"] = a.state
        if a.output_bytes:
            query |= {"include_output": True, "output_bytes": a.output_bytes}
        state = {"asked": asked, "query": query, "cursor": None, "bytes": 0, "saved": 0,
                 "done": False}
        save_state(state_file, state)

    api = Oddjob(base, key)
    path = "/api/ghosts/tasks/detail?" + urllib.parse.urlencode({"project": a.project})
    began = time.monotonic()
    collect(api, path, state, state_file, a.out, a.limit)
    moved = changed(api, path, a.out)
    a.out.with_name(a.out.name + ".changed").write_text(
        "".join(json.dumps(m) + "\n" for m in moved))
    print(f"{state['saved']} tasks from {state['query']['since']} to {state['query']['until']} "
          f"in {time.monotonic() - began:.1f}s; {len(moved)} changed since they were read")


if __name__ == "__main__":
    main()
