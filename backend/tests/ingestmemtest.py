"""A crawl import costs memory in proportion to the crawl, not the project (#470).

Under a fleet of ghosts posting results, the single-worker app climbed
to ~40 GB at 100% CPU for half a minute and then let it all go. The
operation that did it was `scans._assets`, which every crawl result with
a single script reference runs: to upsert a handful of assets it loaded

    select(WebAsset).where(project_id == ...)          -- every column

i.e. EVERY asset the engagement had ever recorded, `body` included --
and `body` is the fetched bundle, up to `max_asset_body` (5 MB) each,
filled in over time by the asset worker. Then every `WebAssetRef` in the
project as an ORM object, for a set of (asset, page) pairs. The cost of
one small crawl result grew with the size of the whole engagement, and
was paid again on the next result.

What is asserted here, against a real Postgres:

1. With the project holding a few hundred fetched assets whose bodies
   add up to far more than the bound, importing a crawl that names five
   assets allocates a small fraction of that (tracemalloc peak). Before
   the fix the peak was at least the sum of every stored body.
2. The rows that land are the same as before: a known asset is updated
   in place (name/version/sha filled in, not duplicated), new ones are
   created, a reference is written once per (asset, page), and
   `seen_on` counts pages, not imports.
3. Re-importing the same crawl writes nothing new.
4. The per-host fingerprint readers (`skillhints`, `traps`,
   `orchestrator`), which the software worker runs for every target a
   fingerprint sweep touches, read three columns of each web row and not
   its captured request/response bodies -- and still see the same
   signals.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import tracemalloc
import urllib.error
import urllib.request

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "MEM", "name": "Ingest memory"}, token=admin)
st, _ = call("/api/targets?project=MEM", "POST", {"host": "www.acme.example"},
             token=admin)
check("target created", st in (200, 201), st)

from sqlalchemy import func, select  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.models import Project, WebAsset, WebAssetRef  # noqa: E402
from app.routers import scans  # noqa: E402

#: What the project already holds: SEEDED fetched assets of BODY bytes
#: each. 400 x 256 KB = 100 MB of bodies, which is the thing the old
#: query detoasted and built Python strings from on every crawl import.
SEEDED = 400
BODY = 256 * 1024
#: The bound the import must stay under. A crawl naming five assets with
#: small bodies needs a few MB at most; the old path needed >= 100 MB.
BOUND = 24 * 1024 * 1024

with connect() as con:
    pid = con.execute("SELECT id FROM projects WHERE code = 'MEM'").fetchone()[0]
    con.execute(
        "INSERT INTO web_assets (project_id, url, host, kind, third_party, "
        " sha256, bytes, body, seen_on, created_at, updated_at) "
        "SELECT %s, 'https://cdn.acme.example/lib/' || g || '.js', "
        " 'cdn.acme.example', 'script', false, md5(g::text), %s, "
        # md5-seeded, not repeat('x'): a run of one byte compresses to
        # nothing in TOAST, and the fetch should cost what a real bundle
        # does on the wire.
        " (SELECT string_agg(md5(g::text || i::text), '') "
        "    FROM generate_series(1, %s) i), "
        " 1, now(), now() FROM generate_series(1, %s) g",
        (pid, BODY, BODY // 32, SEEDED))
    # One existing reference, so the dedup of (asset, page) is exercised
    # against a row that was there before this import.
    con.execute(
        "INSERT INTO web_asset_refs (asset_id, page_url, page_url_hash) "
        "SELECT id, 'https://www.acme.example/', %s FROM web_assets "
        "WHERE project_id = %s AND url = 'https://cdn.acme.example/lib/1.js'",
        (__import__("app.weburl", fromlist=["url_key"]).url_key(
            "https://www.acme.example/"), pid))
    total = con.execute("SELECT sum(length(body)) FROM web_assets "
                        "WHERE project_id = %s", (pid,)).fetchone()[0]
check("seeded bodies exceed the bound several times over",
      total >= 4 * BOUND, f"{total / 1e6:.0f} MB")

PAGE = "https://www.acme.example/"
PAGE2 = "https://www.acme.example/about"
crawl = json.dumps({
    "sites": ["https://www.acme.example/"], "depth": 1,
    "urls": [PAGE],
    "pages": [{"url": PAGE, "method": "GET", "status": 200, "title": "ACME"}],
    "assets": [
        # Known, already referenced from PAGE: nothing new for that pair,
        # but the name/version are filled in because the row lacks them.
        {"url": "https://cdn.acme.example/lib/1.js", "page": PAGE,
         "kind": "script", "name": "lib", "version": "1.0.0"},
        # Known, referenced from a NEW page: a ref is written.
        {"url": "https://cdn.acme.example/lib/2.js", "page": PAGE2,
         "kind": "script"},
        # New assets.
        {"url": "https://cdn.acme.example/new/a.js", "page": PAGE,
         "kind": "script", "sha256": "ab" * 32, "bytes": 12,
         "body": "var a = 1;\n"},
        {"url": "https://www.acme.example/static/app.css", "page": PAGE,
         "kind": "style"},
        {"url": "https://cdn.acme.example/new/b.js", "page": PAGE2,
         "kind": "script"},
    ],
})


async def run_import():
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "MEM"))).scalar_one()
        tracemalloc.start()
        tracemalloc.reset_peak()
        res = await scans._run(s, pr, crawl, "crawl", "test", mode="strict")
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return res, peak


async def snapshot():
    async with SessionLocal() as s:
        n_assets = (await s.execute(select(func.count()).select_from(WebAsset)
                                    .where(WebAsset.project_id == pid))).scalar_one()
        n_refs = (await s.execute(
            select(func.count()).select_from(WebAssetRef).join(
                WebAsset, WebAsset.id == WebAssetRef.asset_id)
            .where(WebAsset.project_id == pid))).scalar_one()
        one = (await s.execute(select(WebAsset.name, WebAsset.version,
                                      WebAsset.seen_on, WebAsset.bytes)
                               .where(WebAsset.project_id == pid,
                                      WebAsset.url == "https://cdn.acme.example/lib/1.js")
                               )).one()
        two = (await s.execute(select(WebAsset.seen_on).where(
            WebAsset.project_id == pid,
            WebAsset.url == "https://cdn.acme.example/lib/2.js"))).scalar_one()
        new = (await s.execute(select(WebAsset.body, WebAsset.sha256).where(
            WebAsset.project_id == pid,
            WebAsset.url == "https://cdn.acme.example/new/a.js"))).one()
        return n_assets, n_refs, one, two, new


res, peak = asyncio.run(run_import())
print(f"  info  tracemalloc peak for one crawl import: {peak / 1e6:.1f} MB "
      f"(project holds {total / 1e6:.0f} MB of asset bodies)")
check("the import succeeded", not res.needs_decision and not res.errors,
      res.model_dump_json()[:300])
check("peak allocation is bounded by the crawl, not the project",
      peak < BOUND, f"{peak / 1e6:.1f} MB >= {BOUND / 1e6:.0f} MB")

n_assets, n_refs, one, two, new = asyncio.run(snapshot())
check("three new assets, known ones not duplicated",
      n_assets == SEEDED + 3, n_assets)
# 1 pre-existing + (2.js, PAGE2) + a.js + app.css + b.js = 5
check("one reference per new (asset, page) pair", n_refs == 5, n_refs)
check("a known asset is filled in, not replaced",
      one.name == "lib" and one.version == "1.0.0" and one.bytes == BODY, one)
check("an already-referenced pair does not bump seen_on", one.seen_on == 1, one.seen_on)
check("a new page referencing a known asset bumps seen_on", two == 2, two)
check("a new asset's body and hash are stored",
      new.body == "var a = 1;\n" and new.sha256 == "ab" * 32, new)

res2, peak2 = asyncio.run(run_import())
n_assets2, n_refs2, one2, two2, _ = asyncio.run(snapshot())
check("re-importing the same crawl writes nothing new",
      (n_assets2, n_refs2, one2.seen_on, two2) == (n_assets, n_refs, 1, 2),
      (n_assets2, n_refs2, one2.seen_on, two2))
check("and stays bounded the second time", peak2 < BOUND, f"{peak2 / 1e6:.1f} MB")


# -- 4. the per-host fingerprint readers ------------------------------------
#: Exchanges on one host, each with a RESP-byte response: a crawled site.
EXCHANGES = 300
RESP = 256 * 1024
with connect() as con:
    tid = con.execute("SELECT id FROM targets WHERE project_id = %s AND "
                      "host = 'www.acme.example'", (pid,)).fetchone()[0]
    con.execute(
        "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, "
        " scheme, port, path, method, status_code, title, webserver, crawled, "
        " has_login, truncated, response, created_at, updated_at) "
        "SELECT %s, 'https://www.acme.example/p/' || g, md5('u' || g), "
        " md5('x' || g), 'https', 443, '/p/' || g, 'GET', 200, "
        " CASE WHEN g = 1 THEN 'Jenkins' END, 'nginx', true, false, false, "
        " (SELECT string_agg(md5(g::text || i::text), '') "
        "    FROM generate_series(1, %s) i), now(), now() "
        "FROM generate_series(1, %s) g",
        (tid, RESP // 32, EXCHANGES))

from app import orchestrator, skillhints, traps  # noqa: E402


async def signals_peak(fn):
    async with SessionLocal() as s:
        tracemalloc.start()
        tracemalloc.reset_peak()
        out = await fn(s, tid)
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return out, peak


for name, fn in (("skillhints", skillhints._signals),
                 ("traps", traps._signals),
                 ("orchestrator", orchestrator._signals)):
    out, peak = asyncio.run(signals_peak(fn))
    check(f"{name}: reading a crawled host's signals skips the bodies",
          peak < BOUND, f"{peak / 1e6:.1f} MB for "
          f"{EXCHANGES * RESP / 1e6:.0f} MB of responses")
    blob = json.dumps(out, default=lambda x: sorted(x) if isinstance(x, set) else str(x))
    check(f"{name}: and still sees the title and server",
          "jenkins" in blob.lower() and "nginx" in blob.lower(), blob[:200])

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
