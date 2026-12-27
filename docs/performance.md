# Performance

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · **Performance** |

<!-- /toc -->

Oddjob runs in one process with one event loop, so code that holds that loop
stops the app for everybody. This page is about finding such code, tuning garbage
collection and sizing the largest cache. For the database, see
[Tune it](postgresql.md#tune-it).

## The stall watchdog: which code held the loop

The lag gauge says THAT the loop stopped; `app/stallwatch.py` says WHERE. It
needs no OTel and is always on: a thread compares a heartbeat the loop stamps
four times a second, and once a stall passes `ODDJOB_STALL_LOG_S` (default
2 s) it logs one line, then an `unblocked after` line with the total.

```
event loop blocked for 1.1s task=Task-12 coro=app.automation.Worker._loop
  app=app.automation.Worker._loop > app.automation.Worker._cycle > app.automation.run_once
      > app.automation.snapshot > app.vulnfeed.suspected_cves
  gc=1 collection(s) 0.92s (longest gen2 0.92s on loop)
  threads=[asyncio_0: webobscache.py:198 in parse_rows > ...] +3 idle
  at: <app frames, then the innermost library frames>
event loop unblocked after 1.1s task=Task-12 coro=app.automation.Worker._loop gc=1 collection(s) 0.92s (longest gen2 0.92s on loop)
```

(One physical line each in the log; wrapped here.) The fields:

- `coro=` the task's coroutine, **module-qualified** — several classes are
  called `Worker`. `task=<none: callback>` means no task was running: a
  transport callback, or the loop parked while something else held the GIL.
- `route=` for a request: the method and the matched **route template**
  (`GET /api/projects/{code}/targets/{host}`), parked by the innermost
  `RouteTag` middleware. Never the concrete path, which carries hostnames;
  before routing it reads `<unrouted>`.
- `app=` Oddjob's own frames, outermost first, as `module.function`.
- `gc=` the collections (≥ 5 ms) that overlapped the stall, timed through
  `gc.callbacks`, with the generation and the **thread that triggered** the
  longest. A collection holds the GIL for its whole walk, so it stops the
  loop whichever thread's allocation set it off — an `asyncio.to_thread`
  parse as easily as the loop. When `gc=` covers most of the stall, the
  stack shows only where the triggering allocation happened to be.
- `threads=` what every OTHER busy thread was running when the stall was
  seen (idle pool workers and waiting timers are only counted). When the
  loop's own frame is somewhere arbitrary — an `ssl` read,
  `run_until_complete` — the GIL was most likely held here: a long C call
  (one huge `json.loads`, a pydantic-core validation, a regex over a big
  blob) or a collection on that thread. The watchdog cannot run while the
  GIL is held either, so this is a sample taken just after it came back.

Code locations only: frame locals are never read.

## Cyclic GC: measured, and tuning behind switches

A full (generation 2) collection walks every tracked container in the
process and holds the GIL throughout. With the large parses sliced (#511,
#545) it is what is left: the issue that added this (#559) saw 1–2 s lag
maxima with stacks ending in `weakref` callbacks and `ssl` reads.

`tests/gcbench.py` measures it on a synthetic heap of production's shape —
`import app.main`, then ~2.1 M tracked objects of web-observation rows,
dossier documents and ORM rows, a request-shaped churn on the loop, and a
fifth of the web cache rebuilt every 2 s — for each setting, each in a
fresh interpreter, 60 s per mode. Run on **the production interpreter**:
CPython 3.14.8 from the pinned Chainguard base image, in a Linux container
(`docker run` of that image with the backend's locked dependencies):

| Mode | Frozen | Still tracked | Collections | GC total | **Worst pause** | Full (gen2) ≥5 ms | **Lag max** | Lag p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| default (thresholds 2000,10,10) | 0 | 2.22 M | 27,250 | 8.2 s | **0.255 s** | 10 | **0.247 s** | 9 ms |
| `ODDJOB_GC_FREEZE=1` (startup) | 421 k | 1.80 M | 28,841 | 7.8 s | **0.176 s** | 14 | **0.167 s** | 9 ms |
| freeze + warm-up freeze (`ODDJOB_GC_FREEZE_AFTER_S`) | 2.22 M | 0 | 26,671 | 8.6 s | 0.181 s | 20 | 0.179 s | 13 ms |
| `ODDJOB_GC_THRESHOLD=50000,20,20` | 0 | 2.22 M | 961 | 11.8 s | 0.494 s | 1 | 0.488 s | 24 ms |
| freeze + threshold | 421 k | 1.80 M | 993 | 11.2 s | 0.225 s | 1 | 0.217 s | 21 ms |

"Still tracked" is what a full collection walks when the churn starts; the
cache rebuilds then add survivors, so every mode still has full
collections to do. One run per mode: treat differences under ~10% as noise.

Read it as:

- **Freezing at startup cut the worst pause by about 30%** (0.255 s to
  0.176 s, lag max 0.247 s to 0.167 s) with no rise in total GC time: the
  modules, routes, models and ORM metadata are never walked again.
- **The warm-up freeze bought nothing further on 3.14.8** in this run
  (0.181 s), although on CPython 3.13 the same bench halved the pause
  (0.288 s to 0.125 s). The caches are rebuilt continuously, so what it
  freezes is soon replaced by unfrozen survivors. It stays available, off.
- **Raising the thresholds made it worse.** Far fewer collections, but
  each walks a much larger young generation; total GC time rose ~45% and
  the one full collection that still came due was the longest pause
  measured (0.49 s). Not recommended on the evidence.
- None of this changes what a coroutine that never yields does. Read the
  stall line first.

**Which collector you have depends on the 3.14 patch release.** The
pinned production image (3.14.8) has the classic three-generation
collector: `gc.get_threshold()` is `(2000, 10, 10)`, a set reads back as
set, and `gc.callbacks` report generations 0, 1 and 2 (2 = full). Some
earlier 3.14 builds (3.14.4, which CI happens to use) carry the
incremental collector instead: the third threshold is ignored and reads
back as `0`, automatic collections report generation 1 (young plus one
increment of the old generation), and only an explicit `gc.collect()`
reports 2. `gc=` and `oddjob.gc.pause.max` time whatever runs, so they
are right on both; `ODDJOB_GC_THRESHOLD` means less on the incremental
one. Check `python -c "import gc; print(gc.get_threshold())"` in the
image before tuning.

**What a full collection walks is the lever that needed no setting
(#565).** Once the exposure web-pass cache held the largest project
(~840 k exchanges, #563), production's full collections grew to ~3 s,
each set off by whichever thread allocated next — usually a dossier
parse. A collection walks every *tracked* object, and CPython stops
tracking an exact `tuple` whose items are all atomic (str, int, float,
None, datetime) the first time a collection sees it; dataclass and class
instances, NamedTuples, lists and dicts stay tracked for as long as they
are held. So `webobscache` holds each exchange as a tuple of atoms, and
the ranking cache's per-endpoint `sources` / `conflicting_versions` are
tuples. `tests/gcheapbench.py` holds 1 M exchanges, production-shaped,
and times an explicit full collection (CPython 3.14.8, Linux container):

| Held as | Tracked objects | Per exchange | Full collection |
| --- | ---: | ---: | ---: |
| `Row`/`WebObs` dataclasses (before) | 4.47 M | 4.47 | 290 ms |
| atom tuples (#565) | 0.13 M | ~0 | 33 ms |

What is left (~0.13 M) is the imported application itself, which
`ODDJOB_GC_FREEZE=1` takes out of every full collection. **Keep the
rows atomic:** one list, object or `Normalized` inside a held row makes
every row tracked again.

**Recommended:** `ODDJOB_GC_FREEZE=1`. `ODDJOB_GC_FREEZE_AFTER_S` is now
optional: with the caches untracked, a warm-up freeze has little left to
take out of the walk (the same bench, frozen once warm: 0 tracked,
0 ms). If you set it, `900` is the value to use, after the first
exposure pass and software refresh have warmed the caches. It costs
little: a frozen object is still freed by reference counting when it is
dropped, and only a reference *cycle* that becomes garbage after the
freeze is kept until exit. Watch the RSS gauge after you turn it on.

The switches, all defaulting to the interpreter's own behavior:

| Variable | Default | Meaning |
| --- | --- | --- |
| `ODDJOB_GC_FREEZE` | `0` | `1` = `gc.collect()` then `gc.freeze()` at the end of startup. Frozen objects are never walked again; a frozen reference cycle that later becomes garbage is kept until exit, which is why it is done at fixed points and not periodically. |
| `ODDJOB_GC_FREEZE_AFTER_S` | *(unset)* | With `ODDJOB_GC_FREEZE=1`: one more collect-and-freeze this many seconds after startup, once the first worker cycles have built the caches (e.g. `600`). |
| `ODDJOB_GC_THRESHOLD` | *(unset)* | `a[,b[,c]]` for `gc.set_threshold` (e.g. `50000,20,20`). Unset = the interpreter's. Invalid (or a first value of 0, which would disable collection) is warned about and ignored. |

## Exposure web-pass cache

The software exposure ranking keeps every project's detection-bearing web
exchanges parsed in memory (`app/webobscache.py`), so a rebuild reads only
what changed. The budget is `ODDJOB_WEBOBS_CACHE_ROWS` exchanges across all
projects, least recently read project evicted first.

**What it costs, measured:** about **734 bytes per held exchange** (tracemalloc
around the real parse path on production-shaped synthetic rows, CPython 3.14;
`tests/webobscachetest.py` re-measures it and fails if it drifts more than 50%
above that). So 1M rows is about 0.73 GB, and the default of 1.25M rows is
about 0.92 GB at worst. Raise it for a bigger estate at roughly 0.75 KB a row.

**A project larger than the whole budget is not cached** -- it would evict
everything else and still not fit -- so its exposure web pass is a full read
on every rebuild, which on a large project is tens of seconds of database time
up to once a minute while scanners write. That is never silent:

- one WARNING per project per process: `webobscache: project <id> has <n>
  detection-bearing web exchanges, more than the whole cache budget of <b>
  (ODDJOB_WEBOBS_CACHE_ROWS); its exposure web pass is read in full on every
  rebuild. Holding it would take about <m> MB: raise ODDJOB_WEBOBS_CACHE_ROWS
  above <n> to cache it.`
- `web_cache.over_budget` / `web_cache.rows` in the project's exposure response
  (`GET /api/software/exposure`);
- `exposure_web_cache` in site health (`budget_rows`, `held_rows`,
  `projects_held`, `over_budget_projects`).
