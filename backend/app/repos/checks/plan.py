"""What one run would do: which check reads which lines, in what batches, and
roughly what that costs. Nothing here calls a model."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile
from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ... import assetscan
from ...models import Repository, RepositoryCheck
from .. import paths, service
from . import SEMGREP, BadCheck, Check, catalog, parse, prompts, survey

log = logging.getLogger(__name__)

SURVEY_SECONDS = 240.0
#: Whole when it is at most this long, else the lines around each start.
WHOLE_LINES = 300
AROUND = 40
BATCH_CHARS = 48_000
#: A conversation sends what it has read again with each request, and the
#: files it follows calls into. Measured on nothing: an allowance.
RESENT = 3
ANSWER = 1500
CHARS_PER_TOKEN = 3.5


async def for_project(session: AsyncSession, project_id: int
                      ) -> tuple[dict[str, Check], dict[str, str]]:
    """The checks this project runs, and why the others do not."""
    out, off = dict(catalog()), {}
    rows = (await session.execute(select(RepositoryCheck).where(
        RepositoryCheck.project_id == project_id))).scalars().all()
    for r in rows:
        if r.definition is None:
            if r.state == "off" and out.pop(r.slug, None):
                off[r.slug] = "switched off for this project"
        elif r.state == "on":
            try:
                out[r.slug] = parse(r.definition)
            except BadCheck as e:
                off[r.slug] = f"cannot be used: {e}"
        elif r.state == "off":
            off[r.slug] = "switched off for this project"
    return out, off


# ------------------------------------------------------------- opengrep
def _rule_ids(rule: str) -> set[str]:
    d = yaml.safe_load((SEMGREP / f"{rule}.yml").read_text(encoding="utf-8"))
    return {r["id"] for r in d["rules"]}


async def _syntax(repo: Repository, want: dict[str, list[str]],
                  checks: dict[str, Check]
                  ) -> tuple[dict[str, dict[str, list[int]]], set[str]]:
    """Lines the semgrep rules of `want` point at, and the checks whose rules
    did not run."""
    if not assetscan.available().get("opengrep"):
        return {}, set(want)
    files = sorted({p for ps in want.values() for p in ps})
    ids = {i: slug_rules for slug_rules in
           {r for s in want for r in checks[s].semgrep} for i in _rule_ids(slug_rules)}
    found: dict[tuple[str, str], set[int]] = {}
    with tempfile.TemporaryDirectory(prefix="oddjob-survey-") as d:
        def lay_out() -> None:
            for i, p in enumerate(files):
                body = paths.text(repo, p)
                if body is None:
                    continue
                # Names we choose; the ending decides which language it is.
                base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(p))[-60:]
                sub = Path(d) / str(i)
                sub.mkdir()
                (sub / (base.lstrip(".-") or "file")).write_text(
                    body, encoding="utf-8", errors="replace")
        await asyncio.to_thread(lay_out)
        argv = [assetscan.OPENGREP, "scan", "--json", "--no-git-ignore",
                f"--max-memory={assetscan.MAX_MEMORY_MB}", f"--jobs={assetscan.JOBS}",
                *(f"--config={SEMGREP / f'{r}.yml'}" for r in sorted(set(ids.values()))), d]
        rc, out, err = await assetscan._run(argv, b"", env=assetscan.OPENGREP_ENV)
        # One rule it cannot read makes it exit 2 and still run the others,
        # so the answer is judged by what it says and not by the code.
        try:
            doc = json.loads(out)
            results = doc.get("results") or []
        except ValueError:
            log.warning("source checks: opengrep rc=%s: %s", rc, err[-200:])
            return {}, set(want)
        broken = {ids.get(str(e.get("rule_id") or "").rsplit(".", 1)[-1])
                  for e in doc.get("errors") or [] if "Rule" in str(e.get("type"))}
        if broken := broken - {None}:
            log.warning("source checks: opengrep cannot read %s", sorted(broken))
        for r in results:
            rel = os.path.relpath(str(r.get("path") or ""), d).split(os.sep)[0]
            rule = ids.get(str(r.get("check_id") or "").rsplit(".", 1)[-1])
            line = (r.get("start") or {}).get("line")
            if rel.isdigit() and int(rel) < len(files) and rule and isinstance(line, int):
                found.setdefault((rule, files[int(rel)]), set()).add(line)
    hits: dict[str, dict[str, list[int]]] = {}
    for slug, ps in want.items():
        for p in ps:
            got = sorted({n for r in checks[slug].semgrep for n in found.get((r, p), ())})
            if got:
                hits.setdefault(slug, {})[p] = got[:survey.MAX_LINES]
    return hits, {s for s in want if broken & set(checks[s].semgrep)}


# ------------------------------------------------------------- batches
def excerpt(body: str, lines: list[int]) -> list[tuple[int, int]]:
    """1-based ranges of the file to show for these starting lines."""
    n = body.count("\n") + 1
    if not lines or n <= WHOLE_LINES:
        return [(1, min(n, 2000))]
    out: list[tuple[int, int]] = []
    for x in lines:
        a, b = max(1, x - AROUND), min(n, x + AROUND)
        if out and a <= out[-1][1] + 5:
            out[-1] = (out[-1][0], b)
        else:
            out.append((a, b))
    return out


def shown(path: str, body: str, lines: list[int]) -> str:
    """The numbered text of one file, as the model is given it."""
    rows = body.split("\n")
    out = [f"=== {path}" + (f" (start from line {', '.join(map(str, lines))})"
                            if lines else "")]
    last = 0
    for a, b in excerpt(body, lines):
        if a > last + 1 and last:
            out.append("...")
        out += [f"{i}: {rows[i - 1][:400]}" for i in range(a, min(b, len(rows)) + 1)]
        last = b
    if last < len(rows):
        out.append(f"... ({len(rows)} lines in all)")
    return "\n".join(out)


def _batches(repo: Repository, manifest: dict, check: Check,
             hits: dict[str, list[int]]) -> list[tuple[list, int]]:
    """[(files, characters)], files as [path, blob, lines]."""
    out: list[tuple[list, int]] = []
    batch: list = []
    size = 0
    for p in sorted(hits):
        body = paths.text(repo, p)
        if not body:
            continue
        n = min(len(shown(p, body, hits[p])), BATCH_CHARS)
        if batch and (len(batch) >= check.batch or size + n > BATCH_CHARS):
            out.append((batch, size))
            batch, size = [], 0
        batch.append([p, manifest[p][0], hits[p]])
        size += n
    if batch:
        out.append((batch, size))
    return out


def tokens(chars: int, check: Check) -> int:
    return int((chars + len(check.text) + len(prompts.FIND)) / CHARS_PER_TOKEN * RESENT
               + ANSWER)


async def make(session: AsyncSession, repo: Repository, *, passes: int,
               only: set[str] | None, seen: set[tuple[str, str, str]],
               slugs: set[str] | None = None) -> dict:
    """The units of a run. `seen` holds (check digest, path, blob) that an
    earlier run finished: the same words about the same text."""
    checks, skipped = await for_project(session, repo.project_id)
    if slugs is not None:
        checks = {k: v for k, v in checks.items() if k in slugs}
        skipped = {}
    manifest = await asyncio.to_thread(paths.manifest, repo)
    snap = await asyncio.to_thread(paths.snapshot_dir, repo)
    await session.commit()      # nothing is held open while files are read
    ans = await service.run_worker({
        "job": "survey", "snapshot": str(snap), "seconds": SURVEY_SECONDS,
        "only": sorted(only) if only is not None else None,
        "checks": [survey.spec(c) for c in checks.values()]}, SURVEY_SECONDS + 60)
    if ans.get("error"):
        raise paths.Gone(f"the repository could not be surveyed: {ans['error']}")
    hits, skipped = ans["hits"], {**skipped, **ans["skipped"]}
    if ans["syntax"]:
        got, unrun = await _syntax(repo, ans["syntax"], checks)
        for slug in ans["syntax"]:
            for p, lines in (got.get(slug) or {}).items():
                mine = hits[slug]
                mine[p] = sorted({*mine.get(p, ()), *lines})[:survey.MAX_LINES]
            if not hits[slug]:
                hits.pop(slug)
                skipped[slug] = ("it needs semgrep rules, which did not run on this server"
                                 if slug in unrun else "no line it would start from")
    units, reused = [], set()
    for slug in sorted(hits, key=lambda s: (checks[s].rank, s)):
        c = checks[slug]
        dg = prompts.digest(c)
        fresh = {}
        for p, lines in hits[slug].items():
            if (dg, p, manifest[p][0]) in seen:
                reused.add(p)
            else:
                fresh[p] = lines
        if not fresh:
            skipped[slug] = "every file it reads is unchanged since it last ran"
            continue
        for files, chars in await asyncio.to_thread(_batches, repo, manifest, c, fresh):
            units.append({"slug": slug, "digest": dg, "files": files,
                          "tokens": tokens(chars, c)})
    chosen = {f[0] for u in units for f in u["files"]}
    return {"units": units, "skipped": skipped, "estimate": {
        "checks": len({u["slug"] for u in units}), "checks_total": len(checks),
        "files": len(chosen), "files_total": len(manifest),
        "files_unchanged": len(reused - chosen), "files_too_large": ans["unread"],
        "conversations": len(units) * passes, "passes": passes,
        "tokens": sum(u["tokens"] for u in units) * passes}}
