"""GC pause and event-loop lag on a synthetic production-shaped heap (#559).

NOT a suite (it is not in runtests' SUITES and asserts nothing): a
measurement, run by hand when the GC settings are in question, whose
numbers are quoted in docs/observability.md.

    cd backend && uv run python tests/gcbench.py            # every mode
    cd backend && uv run python tests/gcbench.py freeze 30  # one mode, 30 s

Each mode runs in a FRESH interpreter, because gc.freeze() and the
thresholds are process-wide and one mode must not inherit another's heap.

The heap, built the way production's is:

  1. `import app.main` -- every module, route, pydantic model and the ORM
     metadata. This is all that exists when the lifespan finishes, so it is
     what ODDJOB_GC_FREEZE=1 freezes; step 2 happens AFTER the freeze, as
     the caches do in production.
  2. Long-lived caches of the shapes Oddjob holds: parsed web observations
     (small frozen dataclasses in tuples, as `webobscache.Row`), parsed
     dossier documents (nested dicts/lists, as `dossiercache`), and ORM
     instances (`Target`, each with its InstanceState and weakref -- the
     `_collection_gced` frames in the issue).

Then, for DURATION seconds, a request-shaped churn on the loop: each
"request" builds and drops ORM rows, dicts, lists and a few reference
cycles, yielding between requests, and every 2 s a fifth of the web cache
is rebuilt (the survivors are what make full collections come due) -- while a 10 ms ticker measures lag and
`stallwatch.GcMonitor` times every collection.

Synthetic, and says so: no client data, `*.acme.example` names only.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import pathlib
import subprocess
import sys
import time

BACKEND = pathlib.Path(__file__).resolve().parents[1]
MODES = {
    "default": {},
    "freeze": {"ODDJOB_GC_FREEZE": "1"},
    # The warm-up freeze: again once the caches below exist, as
    # ODDJOB_GC_FREEZE_AFTER_S does after the first worker cycles.
    "freeze+warm": {"ODDJOB_GC_FREEZE": "1", "ODDJOB_GC_FREEZE_AFTER_S": "1"},
    "threshold": {"ODDJOB_GC_THRESHOLD": "50000,20,20"},
    "freeze+threshold": {"ODDJOB_GC_FREEZE": "1",
                         "ODDJOB_GC_THRESHOLD": "50000,20,20"},
}
#: Cache sizes: a large engagement's order of magnitude, not a client's.
WEB_ROWS = 300_000
DOSSIERS = 4_000
ORM_ROWS = 60_000


@dataclasses.dataclass(frozen=True, slots=True)
class Obs:
    name: str
    kind: str
    source: str
    norm: tuple


@dataclasses.dataclass(slots=True)
class Row:
    stamp: float
    target_id: int
    url: str
    host: str
    port: int | None
    obs: tuple


def _child() -> None:
    sys.path.insert(0, str(BACKEND))
    os.environ.setdefault("ODDJOB_DATABASE_URL", "postgresql://acme:acme@127.0.0.1:1/acme")
    duration = float(os.environ.get("GCBENCH_SECONDS", "20"))
    import gc

    from app import gctune

    gctune.apply_threshold()
    import app.main  # noqa: F401  -- the startup heap
    from app.models import Target
    from app.stallwatch import GcMonitor
    frozen = gctune.freeze_after_startup() or 0

    # --- the long-lived caches, built after startup as in production ------
    caches: dict[str, object] = {}
    caches["web"] = [Row(stamp=float(i), target_id=i % 9000,
                         url=f"https://h{i % 9000}.acme.example/p{i}",
                         host=f"h{i % 9000}.acme.example", port=443,
                         obs=(Obs("nginx", "server", "header", ("nginx", f"1.25.{i % 7}")),
                              Obs("jquery", "library", "body", ("jquery", "3.6.0"))))
                     for i in range(WEB_ROWS)]
    caches["dossier"] = [json.loads(json.dumps({
        "product": f"product-{i}", "vendor": "ACME",
        "versions": [{"v": f"{i}.{j}", "cves": [f"CVE-2026-{i * 10 + j:05d}"],
                      "notes": ["synthetic"] * 3} for j in range(12)],
        "links": [{"url": f"https://docs.acme.example/{i}/{k}"} for k in range(6)],
    })) for i in range(DOSSIERS)]
    caches["orm"] = [Target(project_id=1, host=f"t{i}.acme.example") for i in range(ORM_ROWS)]
    if gctune.warm_freeze_delay() is not None:
        # The bench has no first worker cycle to wait for: the caches are
        # built, so this IS the warm-up point.
        gc.collect()
        gc.freeze()
        frozen = gc.get_freeze_count()
    tracked = len(gc.get_objects())

    mon = GcMonitor()

    async def main() -> dict:
        mon.install()
        lag_max = 0.0
        lags: list[float] = []
        stop = time.monotonic() + duration

        async def ticker():
            nonlocal lag_max
            loop = asyncio.get_running_loop()
            while time.monotonic() < stop:
                t = loop.time()
                await asyncio.sleep(0.01)
                lag = loop.time() - t - 0.01
                lags.append(lag)
                lag_max = max(lag_max, lag)

        async def refresh():
            # A cache refresh every 2 s: a fifth of the web rows re-parsed
            # and replaced, in slices as the real caches yield (#545). These
            # SURVIVE, which is what makes a full collection come due -- a
            # churn of short-lived garbage alone almost never triggers one.
            web = caches["web"]
            gen = 0
            while time.monotonic() < stop:
                await asyncio.sleep(2.0)
                gen += 1
                base = (gen % 5) * (WEB_ROWS // 5)
                for i in range(base, base + WEB_ROWS // 5):
                    web[i] = Row(stamp=float(gen), target_id=i % 9000,
                                 url=f"https://h{i % 9000}.acme.example/p{i}?g={gen}",
                                 host=f"h{i % 9000}.acme.example", port=443,
                                 obs=(Obs("nginx", "server", "header", ("nginx", f"1.25.{gen % 7}")),))
                    if i % 5000 == 0:
                        await asyncio.sleep(0)

        async def churn():
            n = 0
            while time.monotonic() < stop:
                # One "request": rows read and dropped, a response built,
                # and the reference cycles a framework leaves behind.
                rows = [Target(project_id=1, host=f"r{n}-{k}.acme.example") for k in range(40)]
                body = {"items": [{"id": k, "host": r.host, "tags": [k, str(k)]}
                                  for k, r in enumerate(rows)]}
                for _ in range(20):
                    a: list = [body]
                    a.append(a)
                del rows, body
                n += 1
                await asyncio.sleep(0)
            return n

        t = asyncio.get_running_loop().create_task(ticker())
        rf = asyncio.get_running_loop().create_task(refresh())
        requests = await churn()
        await t
        await rf
        lags.sort()
        return {"requests": requests, "lag_max_s": round(lag_max, 4),
                "lag_p99_s": round(lags[int(len(lags) * 0.99)], 4) if lags else None}

    out = asyncio.run(main())
    out.update(frozen=frozen, tracked_objects=tracked, threshold=gc.get_threshold(),
               collections=mon.collections, gc_total_s=round(mon.total_s, 3),
               gc_max_pause_s=round(mon.max_s, 4),
               gen2_pauses=len([1 for _a, _b, g, *_t in mon.recent if g == 2]))
    print("GCBENCH " + json.dumps(out), flush=True)


def _run(mode: str, seconds: float) -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in ("ODDJOB_GC_FREEZE", "ODDJOB_GC_THRESHOLD",
                        "ODDJOB_GC_FREEZE_AFTER_S")}
    env.update(MODES[mode], GCBENCH_CHILD="1", GCBENCH_SECONDS=str(seconds))
    r = subprocess.run([sys.executable, __file__], env=env, cwd=str(BACKEND),
                       capture_output=True, text=True, timeout=seconds + 300)
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("GCBENCH ")), None)
    if line is None:
        raise SystemExit(f"{mode}: no result\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return json.loads(line[len("GCBENCH "):])


if __name__ == "__main__":
    if os.environ.get("GCBENCH_CHILD"):
        _child()
        raise SystemExit(0)
    modes = [sys.argv[1]] if len(sys.argv) > 1 else list(MODES)
    secs = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
    print(f"{'mode':18} {'frozen':>8} {'tracked':>9} {'colls':>7} {'gc total':>9} "
          f"{'max pause':>10} {'gen2':>5} {'lag max':>8} {'lag p99':>8} {'requests':>9}")
    for m in modes:
        r = _run(m, secs)
        print(f"{m:18} {r['frozen']:>8} {r['tracked_objects']:>9} {r['collections']:>7} "
              f"{r['gc_total_s']:>8}s {r['gc_max_pause_s']:>9}s {r['gen2_pauses']:>5} "
              f"{r['lag_max_s']:>7}s {r['lag_p99_s']:>7}s {r['requests']:>9}", flush=True)
