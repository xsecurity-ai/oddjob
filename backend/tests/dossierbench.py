"""Saturated-dossier parse cost and the event-loop lag it causes (#565).

NOT a suite (it is not in runtests' SUITES and asserts nothing): a
measurement, run by hand when dossier parsing is in question, whose numbers
are quoted in the PR that changed it.

    cd backend && uv run python tests/dossierbench.py          # everything
    cd backend && uv run python tests/dossierbench.py 5        # 5 s per lag run

What it measures, on ONE synthetic saturated dossier (evidence at the
10,000-entry cap, spread over a few thousand endpoints, built with the same
`add_observation` the import uses):

  1. **parse**: `Dossier.model_validate_json` of the stored document, and
     `_revalidate` (re-validate + serialise) -- the two CPU steps
     `import_inventory` runs per changed product. Median of several runs.
  2. **loop lag while 1-3 parses run concurrently**: a heartbeat on the
     event loop sleeps 5 ms and records how late each wake-up is, while K
     jobs each run parse + revalidate back to back for the run's duration
     through `software.parse_dossier` / `software.revalidate` (the entry
     points `import_inventory` uses) -- falling back to the pre-#565
     `asyncio.to_thread` calls when those do not exist, so the same file
     measures the code before and after. The loop is otherwise idle, as
     production's was in the stall lines: every late wake-up is time the
     loop thread spent waiting for the GIL.

Synthetic, and says so: no client data, `*.acme.example` names only.
"""
from __future__ import annotations

import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import statistics  # noqa: E402
import time  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

from app import software  # noqa: E402
from app.software import _OBSERVATION_LIST_CAP, Dossier, add_observation  # noqa: E402

DURATION = float(_sys.argv[1]) if len(_sys.argv) > 1 else 6.0
#: Every exchange URL is its own endpoint, so a product seen on many URLs
#: saturates with one deployment per evidence entry -- the heaviest shape.
ENDPOINTS = _OBSERVATION_LIST_CAP


def saturated() -> str:
    doc = Dossier(name="Saturated Product")
    seen: set[str] = set()
    deps: dict = {}
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    for j in range(_OBSERVATION_LIST_CAP):
        ep = f"https://h{j % ENDPOINTS}.acme.example/app/p{j}"
        # A fingerprint-rule detail is the longest the import writes
        # (`software.detections`): ~0.5-1 KB of rule, facts and snippets.
        detail = "\n".join([
            f"Fingerprint rule: nginx-server-header (strong tier, Oddjob ruleset) #{j}",
            "Product: nginx (F5)", f"Reported version: 1.{j % 7}.0",
            "Matched:", "  header.server ~ /nginx\\/([\\d.]+)/: nginx/1.25.3 " + "x" * 200,
            "Exchange sources: katana, gobuster",
            ("A rule match records what the response showed; it does not "
             "verify the product or its version.")])
        add_observation(doc, ep, f"1.{j % 7}.0", f"Fingerprint nginx · web exchange {j}",
                        t0 + timedelta(seconds=j), detail, seen_ev=seen, dep_by_ep=deps)
    return software._revalidate(doc)[1]


async def parse(raw: str) -> Dossier:
    fn = getattr(software, "parse_dossier", None)
    if fn is not None:
        return await fn(raw)
    return await asyncio.to_thread(Dossier.model_validate_json, raw)


async def revalidate(doc: Dossier):
    fn = getattr(software, "revalidate", None)
    if fn is not None:
        return await fn(doc)
    return await asyncio.to_thread(software._revalidate, doc)


async def lag_run(raw: str, k: int) -> dict:
    late: list[float] = []
    stop = False
    jobs_done = 0

    async def heartbeat():
        loop = asyncio.get_running_loop()
        while not stop:
            t = loop.time()
            await asyncio.sleep(0.005)
            late.append(loop.time() - t - 0.005)

    async def job():
        nonlocal jobs_done
        while not stop:
            d = await parse(raw)
            await revalidate(d)
            jobs_done += 1

    hb = asyncio.create_task(heartbeat())
    await asyncio.sleep(0.1)
    late.clear()
    tasks = [asyncio.create_task(job()) for _ in range(k)]
    await asyncio.sleep(DURATION)
    stop = True
    await asyncio.gather(*tasks)
    await hb
    late.sort()
    return {"k": k, "max": late[-1], "p99": late[int(len(late) * 0.99)],
            "p50": late[len(late) // 2], "parses": jobs_done}


def timed(fn, n=5) -> float:
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t)
    return statistics.median(out)


async def main():
    raw = saturated()
    doc = Dossier.model_validate_json(raw)
    print(f"saturated dossier: {len(raw) / 1e6:.1f} MB, {len(doc.evidence)} evidence, "
          f"{len(doc.deployments)} deployments")
    print(f"model_validate_json        {timed(lambda: Dossier.model_validate_json(raw)):.3f} s")
    print(f"_revalidate (validate+dump) {timed(lambda: software._revalidate(doc)):.3f} s")
    t = time.perf_counter()
    await parse(raw)
    print(f"parse via import path       {time.perf_counter() - t:.3f} s (first call)")
    for k in (1, 2, 3):
        r = await lag_run(raw, k)
        print(f"lag, {k} concurrent parse+revalidate jobs for {DURATION:.0f}s: "
              f"max {r['max'] * 1000:.0f} ms, p99 {r['p99'] * 1000:.0f} ms, "
              f"p50 {r['p50'] * 1000:.1f} ms, {r['parses']} parse+revalidate done")


if __name__ == "__main__":
    asyncio.run(main())
