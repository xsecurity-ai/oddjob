"""Full-collection pause with a warm web-observation cache (#565).

NOT a suite (it is not in runtests' SUITES and asserts nothing): a
measurement, run by hand, whose numbers are quoted in the PR for #565.

    cd backend && uv run python tests/gcheapbench.py              # 1M rows
    cd backend && uv run python tests/gcheapbench.py 400000       # N rows
    cd backend && uv run python tests/gcheapbench.py 1000000 freeze

Production's full (gen 2) collections grew to ~3 s once `webobscache` held
the largest project (~840k exchanges): a collection walks every TRACKED
object in the long-lived heap, and each held exchange was several of them.
This builds the cache the way a pass does -- `webobscache.parse_rows` over
production-shaped synthetic rows, the shape `webobscachetest.bytes_per_row`
measures -- holds N of them, and reports:

  * how many objects the collector tracks, in all and per held exchange;
  * the pause of an explicit full collection, median of five -- what every
    full collection costs, whichever allocation (in production, usually a
    dossier parse's burst) sets it off.

With `freeze`, `gc.freeze()` runs once the cache is warm, as
`ODDJOB_GC_FREEZE_AFTER_S` does, to compare against.

Synthetic, and says so: no client data, `*.acme.example` names only.
"""
from __future__ import annotations

import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import gc  # noqa: E402
import json  # noqa: E402
import statistics  # noqa: E402
import time  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

N = int(_sys.argv[1]) if len(_sys.argv) > 1 else 1_000_000
FREEZE = "freeze" in _sys.argv[2:]


def fp_extra(product, version):
    return json.dumps({"favicon": "acme", "fingerprints": {"rules": "r", "matches": [{
        "rule": "acme-rule", "tier": "strong", "product": product,
        "version": version, "version_kind": "exact",
        "label": f"{product}:{version}", "label_added": True,
        "evidence": [{"field": "body", "matcher": "acme", "snippet": "acme"}]}]}})


def nuclei_extra(product, version):
    return json.dumps({"nuclei": {"tech-detect:acme": {
        "template": "tech-detect", "name": "acme", "product": product, "version": version,
        "matched_at": "https://h1.acme.example/"}}})


def raw_rows(start: int, n: int):
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    out = []
    for i in range(start, start + n):
        url = (f"https://app{i % 3000}.sub{i % 17}.acme.example/api/v2/resource/"
               f"{10_000_000 + i}/items?page={i % 40}&sort=name")
        k = i % 3
        tech = (json.dumps(["nginx:1.24.0", f"Bootstrap:5.{i % 4}", "jQuery:3.6.0", "HSTS"])
                if k == 0 else json.dumps([f"fp{i % 30}:2.{i % 3}", "HSTS"]) if k == 1 else None)
        extra = (fp_extra(f"fp{i % 30}", f"2.{i % 3}") if k == 1
                 else nuclei_extra(f"nuc{i % 25}", f"3.{i % 5}") if k == 2 else None)
        out.append((t0 + timedelta(seconds=i), 1 + i % 3000, 10_000_000 + i, url, tech,
                    "httpx", t0 + timedelta(seconds=i, microseconds=1), extra))
    return out


def main():
    from app import webobscache as wc

    t = time.perf_counter()
    ent = wc._Entry()
    for i in range(0, N, wc.BATCH):
        ent.rows.update(wc.parse_rows(raw_rows(i, min(wc.BATCH, N - i))))
    wc._cache[1] = ent
    built = time.perf_counter() - t
    gc.collect()
    gc.collect()        # a second pass: what one collection untracks is gone now
    if FREEZE:
        gc.freeze()
    tracked = len(gc.get_objects())
    print(f"{N} held exchanges built in {built:.1f} s; "
          f"{tracked:,} tracked objects ({tracked / N:.2f} per exchange)"
          + (f", {gc.get_freeze_count():,} frozen" if FREEZE else ""))
    full = []
    for _ in range(5):
        t = time.perf_counter()
        gc.collect()
        full.append(time.perf_counter() - t)
    print(f"explicit full collection: median {statistics.median(full) * 1000:.0f} ms, "
          f"max {max(full) * 1000:.0f} ms")


if __name__ == "__main__":
    main()
