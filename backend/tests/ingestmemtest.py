"""A ghost result costs memory in proportion to itself, not the project (#470).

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
5. One large crawl result costs about 1 MB over the parsed document to
   write, first time or re-crawled, and lands the same rows.
6. Parsing a result happens off the event loop, and a concurrent ticker
   sees the loop stall for a fraction of what an inline parse costs.
7. A ghost result over `ODDJOB_MAX_RESULT_BYTES` is not kept: its task is
   failed with the reason recorded, signed and sealed agents included.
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
         "kind": "script", "name": "acmewidgets", "version": "1.0.0"},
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
      one.name == "acmewidgets" and one.version == "1.0.0" and one.bytes == BODY, one)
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

# -- 5. one large crawl result ------------------------------------------------
# What was left after #505 scaled with the size of ONE result:
#
# * `_run` measured the result with `len(text.encode())` on every import,
#   a second full copy of the document (98 MB here) to answer a question
#   that only arises when the parse came back empty. Now asked only then.
# * `_weburl` matched an exchange already on file by loading the whole
#   row, bodies included, and compared the bodies in Python: a re-crawl
#   pulled the entire crawl back out of Postgres and decoded it on the
#   event loop. Now the bodies are deferred and compared by digest in SQL.
#
# Ruled out by measurement, and asserted so it stays true: the one-
# transaction ingest does NOT keep every written row in memory until its
# commit. The session autoflushes before each query, and the identity map
# holds clean rows weakly, so a re-crawl that updates every row peaks at
# about what a crawl that changes nothing does.
#
# Asserted as well: the rows land exactly as before, and an exchange whose
# stored body differs from the capture (the replay route keys rows on a
# Date-stable hash, so this happens) is still overwritten.
from app import importers  # noqa: E402
from app.models import WebAddress  # noqa: E402

BIG_HOST = "big.acme.example"
BIG_PAGES = 1500
BIG_BODY = 64 * 1024
st, _ = call("/api/targets?project=MEM", "POST", {"host": BIG_HOST}, token=admin)
check("large-crawl target created", st in (200, 201), st)


def _big_body(i: int) -> str:
    # Distinct per page and not a run of one byte, so neither Python nor
    # TOAST gets to share or compress it away.
    seed = __import__("hashlib").sha256(str(i).encode()).hexdigest()
    return "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + seed * (BIG_BODY // 64)


def _crawl_doc(tech: list[str] | None = None) -> str:
    return json.dumps({
        "sites": [f"https://{BIG_HOST}/"], "depth": 2,
        "urls": [f"https://{BIG_HOST}/p/{i}" for i in range(BIG_PAGES)],
        "pages": [{"url": f"https://{BIG_HOST}/p/{i}", "method": "GET",
                   "status": 200, "title": f"Page {i}", "server": "nginx",
                   **({"tech": tech} if tech else {}),
                   "request": f"GET /p/{i} HTTP/1.1\r\nHost: {BIG_HOST}\r\n\r\n",
                   "response": _big_body(i)} for i in range(BIG_PAGES)],
    })


#: The same crawl twice: as first seen, and again later with a technology
#: detected on every page. The second changes every row (a tech union)
#: without changing any exchange -- a changed row is one the session must
#: hold until it is written, which is when a loaded body stayed alive.
big_doc = _crawl_doc()
big_doc_tech = _crawl_doc(["nginx"])
BIG_TOTAL = BIG_PAGES * BIG_BODY


#: Wall time of the last `big_import`, for the info line.
big_secs = [0.0]


async def big_import(doc=None):
    doc = doc or big_doc
    # Parsed BEFORE tracemalloc starts: the parsed document is the result
    # itself, which the caller holds anyway. What is measured is what the
    # write costs on top of it.
    parsed = importers.parse(doc, "crawl", target_host=BIG_HOST)
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "MEM"))).scalar_one()
        tracemalloc.start()
        tracemalloc.reset_peak()
        t0 = __import__("time").perf_counter()
        res = await scans._run(s, pr, doc, "crawl", "test", mode="strict",
                               target_host=BIG_HOST, parsed=parsed)
        big_secs[0] = __import__("time").perf_counter() - t0
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return res, peak


async def big_rows():
    async with SessionLocal() as s:
        n = (await s.execute(select(func.count()).select_from(WebAddress)
                             .where(WebAddress.url.like(f"https://{BIG_HOST}/%")))).scalar_one()
        r7 = (await s.execute(select(WebAddress.response, WebAddress.title)
                              .where(WebAddress.url == f"https://{BIG_HOST}/p/7"))).one()
        return n, r7


res, peak1 = asyncio.run(big_import())
print(f"  info  first import of a {BIG_TOTAL / 1e6:.0f} MB crawl: "
      f"peak {peak1 / 1e6:.1f} MB")
check("the first import of a large crawl is bounded too", peak1 < BOUND,
      f"{peak1 / 1e6:.1f} MB")
check("the large crawl imported", res.urls_created == BIG_PAGES and not res.errors,
      (res.urls_created, res.errors[:3]))
n, r7 = asyncio.run(big_rows())
check("one row per page", n == BIG_PAGES, n)
check("and a row holds its own body and title",
      r7.response == _big_body(7) and r7.title == "Page 7", r7.title)

res, peak2 = asyncio.run(big_import(big_doc_tech))
print(f"  info  re-crawl that updates every row: peak {peak2 / 1e6:.1f} MB, "
      f"{big_secs[0]:.1f}s ({BIG_TOTAL / 1e6:.0f} MB of bodies on file)")
check("a re-crawl that updates every row does not hold their bodies",
      peak2 < BOUND, f"{peak2 / 1e6:.1f} MB >= {BOUND / 1e6:.0f} MB")
check("and updates each row in place",
      res.urls_created == 0 and res.urls_updated == BIG_PAGES,
      (res.urls_created, res.urls_updated))
res, peak3 = asyncio.run(big_import(big_doc_tech))
check("the same crawl a third time writes nothing",
      res.urls_created == 0 and res.urls_updated == 0 and peak3 < BOUND,
      (res.urls_created, res.urls_updated, f"{peak3 / 1e6:.1f} MB"))
n2, r7 = asyncio.run(big_rows())
check("still one row per page, body intact", n2 == BIG_PAGES
      and r7.response == _big_body(7), n2)
with connect() as con:
    tech7 = con.execute("SELECT tech FROM web_addresses WHERE url = %s",
                        (f"https://{BIG_HOST}/p/7",)).fetchone()[0]
check("with the technology recorded", "nginx" in (tech7 or ""), tech7)

# A stored body that differs under the same exchange hash: the database
# says "not equal", the row is loaded and overwritten exactly as before.
with connect() as con:
    con.execute("UPDATE web_addresses SET response = 'stale' WHERE url = %s",
                (f"https://{BIG_HOST}/p/7",))
res, _ = asyncio.run(big_import(big_doc_tech))
_, r7 = asyncio.run(big_rows())
check("a stored body that differs is still replaced by the capture",
      r7.response == _big_body(7) and res.urls_updated == 1,
      (r7.response[:20], res.urls_updated))


# -- 6. parsing off the event loop -------------------------------------------
# `importers.parse` is pure CPU over one string. Inline, the single event
# loop of a single-worker server served nothing else -- not a heartbeat,
# not a page -- until the largest result in flight had been read.
import threading  # noqa: E402
import time  # noqa: E402

LOOP_THREAD = threading.get_ident()
parsed_on: list[int] = []
_real_parse = importers.parse


def _spy_parse(*a, **kw):
    parsed_on.append(threading.get_ident())
    return _real_parse(*a, **kw)


async def _ticker(stop: asyncio.Event, lags: list[float]):
    # How late a 5 ms sleep wakes up is how long the loop was not ours.
    while not stop.is_set():
        t0 = time.perf_counter()
        await asyncio.sleep(0.005)
        lags.append(time.perf_counter() - t0 - 0.005)


async def max_lag(coro_fn) -> float:
    stop, lags = asyncio.Event(), []
    tk = asyncio.create_task(_ticker(stop, lags))
    await asyncio.sleep(0.02)
    lags.clear()
    await coro_fn()
    stop.set()
    await tk
    return max(lags) if lags else 0.0


# Many small records (forms, endpoints, tech), so most of the parse is
# per-record Python, as a real crawl's is.
lag_doc = json.dumps({
    "sites": ["https://www.acme.example/"], "depth": 2,
    "urls": [f"https://www.acme.example/q/{i}" for i in range(20000)],
    "pages": [{"url": f"https://www.acme.example/q/{i}?x={i}", "method": "GET",
               "status": 200, "title": f"Q{i}", "server": "nginx",
               "tech": ["nginx"], "endpoint": f"/api/v{i % 3}/x",
               "forms": [{"action": "/s", "method": "POST", "parameters": ["a"]}],
               "form_types": [{"type": "search"}],
               "response": "HTTP/1.1 200 OK\r\n\r\n" + "<a href=/q/1>x</a>" * 50}
              for i in range(20000)],
})


async def lag_inline():
    async def go():
        importers.parse(lag_doc, "crawl", target_host="www.acme.example")
    return await max_lag(go)


async def lag_threaded():
    async def go():
        await asyncio.to_thread(importers.parse, lag_doc, "crawl",
                                target_host="www.acme.example")
    return await max_lag(go)


async def run_spied():
    importers.parse = _spy_parse
    try:
        async with SessionLocal() as s:
            pr = (await s.execute(select(Project).where(Project.code == "MEM"))).scalar_one()
            await scans._run(s, pr, crawl, "crawl", "test", mode="strict")
    finally:
        importers.parse = _real_parse


asyncio.run(run_spied())
check("scans._run parses in a worker thread, not on the loop",
      parsed_on and all(t != LOOP_THREAD for t in parsed_on), parsed_on)
inline = min(asyncio.run(lag_inline()) for _ in range(2))
threaded = min(asyncio.run(lag_threaded()) for _ in range(2))
print(f"  info  event-loop max lag while parsing a "
      f"{len(lag_doc) / 1e6:.0f} MB crawl: inline {inline * 1e3:.0f} ms, "
      f"threaded {threaded * 1e3:.0f} ms")
# Not zero: the one `json.loads` of the whole document is a single C call
# that holds the GIL. Everything after it yields every few ms.
check("parsing in a thread keeps the loop responsive",
      threaded < inline * 0.75, f"{threaded * 1e3:.0f} ms vs {inline * 1e3:.0f} ms")


# -- 7. a ghost result over the size limit ------------------------------------
# The route had no limit: the whole body was buffered, unsealed (a second
# copy), parsed (a third) and stored. runtests sets ODDJOB_MAX_RESULT_BYTES
# to 1 MiB for this suite. Over it, the body is counted and hashed as it
# streams and NOT kept; the task is failed with the reason recorded on it,
# and not requeued -- the same task would produce the same result.
import base64 as _b64  # noqa: E402
import hashlib  # noqa: E402
import secrets  # noqa: E402

from cryptography.hazmat.primitives import hashes as _hashes  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: E402
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

LIMIT = 1024 * 1024


def post_raw(path, data, headers, chunked=False):
    if chunked:
        # An iterable body and no Content-Length: urllib sends it chunked,
        # which is the case the server cannot size up front.
        blob = data
        data = (blob[i:i + 65536] for i in range(0, len(blob), 65536))
    r = urllib.request.Request(BASE + path, method="POST", data=data)
    r.add_header("Content-Type", "application/json")
    for k, v in headers.items():
        r.add_header(k, v)
    if not chunked:
        r.add_header("Content-Length", str(len(data)))
    try:
        with urllib.request.urlopen(r, timeout=120) as x:
            return x.status, x.read(), x.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def task_row(tid):
    with connect() as con:
        return con.execute("SELECT status, error, output, agent_id FROM agent_tasks "
                           "WHERE id = %s", (tid,)).fetchone()


# A legacy (key-only) agent: the bearer key authenticates it, no body hash.
st, en = call("/api/ghosts?project=MEM", "POST", {"name": "cap-legacy"}, token=admin)
LKEY, LAID = en["callback_key"], en["agent"]["id"]


def legacy_task():
    st, t = call(f"/api/ghosts/{LAID}/tasks?project=MEM", "POST",
                 {"kind": "nmap", "args": {"targets": ["www.acme.example"]}},
                 token=admin)
    return t["id"]


def result_body(size):
    return json.dumps({"status": "done", "output": "x" * size, "exit_code": 0}).encode()


tid = legacy_task()
st, _, _ = post_raw(f"/api/ghosts/tasks/{tid}/result", result_body(LIMIT // 2),
                    {"X-Ghost-Key": LKEY}, chunked=True)
row = task_row(tid)
check("a chunked result under the limit is passed through whole",
      st == 200 and row[0] == "done" and len(row[2] or "") == LIMIT // 2,
      (st, row[0], len(row[2] or "")))

for chunked in (False, True):
    tid = legacy_task()
    st, body, _ = post_raw(f"/api/ghosts/tasks/{tid}/result",
                           result_body(LIMIT + LIMIT // 2),
                           {"X-Ghost-Key": LKEY}, chunked=chunked)
    row = task_row(tid)
    how = "chunked" if chunked else "with a Content-Length"
    check(f"an oversized result ({how}) is answered, not dropped",
          st == 200, (st, body[:200]))
    check(f"and fails the task with the reason recorded ({how})",
          row[0] == "failed" and "result too large" in (row[1] or "")
          and "ODDJOB_MAX_RESULT_BYTES" in (row[1] or ""), row[:2])
    check(f"and stores none of it, and does not requeue it ({how})",
          row[2] is None and row[3] == LAID, (row[2] is None, row[3]))

tid = legacy_task()
st, body, _ = post_raw(f"/api/ghosts/tasks/{tid}/result",
                       result_body(LIMIT * 5), {"X-Ghost-Key": LKEY})
check("a body far past the limit is cut off with 413",
      st == 413 and b"result too large" in body, (st, body[:160]))

# A signed and SEALED agent, as every current ghost is. The signature
# covers the hash of the sealed envelope, which is all the server keeps of
# an oversized one -- so the agent is still authenticated, and a forged
# signature is still refused.
spriv = Ed25519PrivateKey.generate()
spub = _b64.b64encode(spriv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
kpriv = X25519PrivateKey.generate()
kpub = _b64.b64encode(kpriv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
st, en = call("/api/ghosts?project=MEM", "POST", {"name": "cap-sealed"}, token=admin)
SAID = en["agent"]["id"]
st, claimed = call("/api/ghosts/enroll", "POST",
                   {"enroll_token": en["enroll_token"], "public_key": spub,
                    "kex_public_key": kpub})
check("a sealing agent enrolled", st == 200 and claimed.get("sealing") is True,
      (st, str(claimed)[:120]))
SKEY = HKDF(algorithm=_hashes.SHA256(), length=32, salt=None,
            info=b"oddjob/drone seal v1").derive(kpriv.exchange(
                X25519PublicKey.from_public_bytes(
                    _b64.b64decode(claimed["server_kex_public_key"]))))


def sealed_post(path, plain: bytes, forge=False):
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(12)
    bind = "\n".join(["v1", "req", str(SAID), "POST", path, ts, nonce]).encode()
    n = os.urandom(12)
    wire = _b64.b64encode(n + ChaCha20Poly1305(SKEY).encrypt(n, plain, bind))
    digest = hashlib.sha256(wire + (b"tampered" if forge else b"")).hexdigest()
    msg = "\n".join(["POST", path, digest, ts, nonce]).encode()
    st, body, hdrs = post_raw(path, wire, {
        "X-Ghost-Agent": str(SAID), "X-Ghost-Timestamp": ts, "X-Ghost-Nonce": nonce,
        "X-Ghost-Signature": _b64.b64encode(spriv.sign(msg)).decode(),
        "X-Ghost-Sealed": "v1"})
    return st, body, hdrs, ts, nonce


st, t = call(f"/api/ghosts/{SAID}/tasks?project=MEM", "POST",
             {"kind": "nmap", "args": {"targets": ["www.acme.example"]}}, token=admin)
STID = t["id"]
path = f"/api/ghosts/tasks/{STID}/result"
st, body, _, _, _ = sealed_post(path, result_body(LIMIT + LIMIT // 2), forge=True)
check("an oversized sealed result with a bad signature is refused",
      st == 401 and task_row(STID)[0] != "failed", (st, task_row(STID)[0]))
st, body, hdrs, ts, nonce = sealed_post(path, result_body(LIMIT + LIMIT // 2))
row = task_row(STID)
check("an oversized sealed result from the real agent fails its task",
      st == 200 and row[0] == "failed" and "result too large" in (row[1] or ""),
      (st, row[:2]))
opened = None
try:
    rb = _b64.b64decode(body)
    opened = json.loads(ChaCha20Poly1305(SKEY).decrypt(
        rb[:12], rb[12:], "\n".join(["v1", "res", str(SAID), "POST", path,
                                     ts, nonce]).encode()))
except Exception as e:  # noqa: BLE001
    opened = repr(e)
check("and the agent gets a sealed reply it can open",
      hdrs.get("X-Ghost-Sealed") == "v1" and isinstance(opened, dict), str(opened)[:120])

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
