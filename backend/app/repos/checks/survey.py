"""Which checks apply to a repository, and to which lines of which files.

No model is involved: file names, linear-time patterns, and opengrep for the
few questions about syntax. `run` is the part that reads somebody else's
files, and happens in the worker process (`app/repos/worker.py`), under its
memory and time limits.
"""
from __future__ import annotations

import os
import time

from .. import codemap
from . import Check, compile_, glob_regex

#: Larger files are generated, or data.
FILE_CAP = 512 * 1024
#: Lines to start from, per check and file. More say nothing new.
MAX_LINES = 40


def _any(globs):
    return [compile_(glob_regex(g)) for g in globs]


def _lines(rx, body: bytes) -> list[int]:
    out, at, line = [], 0, 1
    for m in rx.finditer(body):
        line += body.count(b"\n", at, m.start())
        at = m.start()
        if not out or out[-1] != line:
            out.append(line)
        if len(out) >= MAX_LINES:
            break
    return out


def run(snapshot: str, files: list[str], checks: list[dict], seconds: float) -> dict:
    """-> {"hits": {slug: {path: [lines]}}, "skipped": {slug: why}, "read": n,
    "unread": n}. An empty list of lines means the whole file."""
    ends = time.monotonic() + seconds
    todo = []
    for c in checks:
        todo.append({
            "slug": c["slug"], "files": _any(c["files"]), "not": _any(c["not_files"]),
            "whole": not c["lines"] and not c["semgrep"], "semgrep": bool(c["semgrep"]),
            "lines": [compile_(x) for x in c["lines"]],
            "needs": [(compile_(r), _any(g), _any(n)) for r, g, n in c["needs"]],
            "met": not c["needs"], "seen": 0})
    hits: dict[str, dict[str, list[int]]] = {c["slug"]: {} for c in todo}
    syntax: dict[str, list[str]] = {}
    read = unread = 0
    for path in files:
        name = path.encode("utf-8", "replace")
        if codemap.vendored(path):
            continue
        mine, gates = [], []
        for c in todo:
            if any(g.match(name) for g in c["files"]) and not any(
                    g.match(name) for g in c["not"]):
                mine.append(c)
            if not c["met"]:
                gates += [(c, rx) for rx, g, n in c["needs"]
                          if any(x.match(name) for x in g) and not any(
                              x.match(name) for x in n)]
        if not mine and not gates:
            continue
        full = os.path.join(snapshot, "tree", path)
        if time.monotonic() > ends or os.path.getsize(full) > FILE_CAP:
            unread += 1
            continue
        with open(full, "rb") as fh:
            body = fh.read()
        if b"\0" in body[:8192]:
            continue
        read += 1
        for c, rx in gates:
            if not c["met"] and rx.search(body):
                c["met"] = True
        for c in mine:
            c["seen"] += 1
            if c["whole"]:
                hits[c["slug"]][path] = []
                continue
            if c["semgrep"]:
                syntax.setdefault(c["slug"], []).append(path)
            got = sorted({n for rx in c["lines"] for n in _lines(rx, body)})
            if got:
                hits[c["slug"]][path] = got[:MAX_LINES]
    skipped = {}
    for c in todo:
        slug = c["slug"]
        if not c["seen"]:
            skipped[slug] = "no files of the kind it reads"
        elif not c["met"]:
            skipped[slug] = "the repository does not use what it is about"
        elif not hits[slug] and not c["semgrep"]:
            skipped[slug] = "no line it would start from"
        if slug in skipped:
            hits.pop(slug)
            syntax.pop(slug, None)
    return {"hits": hits, "syntax": syntax, "skipped": skipped,
            "read": read, "unread": unread}


def spec(c: Check) -> dict:
    """The part of a check the worker needs, as JSON."""
    return {"slug": c.slug, "files": c.files, "not_files": c.not_files,
            "lines": [p.regex for p in c.lines], "semgrep": c.semgrep,
            "needs": [(p.regex, p.globs or c.files, p.not_globs) for p in c.needs]}
