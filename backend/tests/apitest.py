"""End-to-end API check for Oddjob."""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8000")
ok = fail = 0

def check(label, cond, extra=""):
    global ok, fail
    if cond: ok += 1; print(f"  PASS  {label} {extra}")
    else:    fail += 1; print(f"  FAIL  {label} {extra}")

# Filled in by the setup call below. Every request carries it: the API has
# no anonymous surface left apart from signing in.
TOKEN = None

def call(path, method="GET", body=None):
    req = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")

TOKEN = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]

# --- SSE listener running in the background --------------------------------
events = []
def listen():
    try:
        ereq = urllib.request.Request(BASE + "/api/events")
        ereq.add_header("Authorization", f"Bearer {TOKEN}")
        with urllib.request.urlopen(ereq, timeout=25) as r:
            for line in r:
                s = line.decode(errors="replace").strip()
                if s.startswith("data:"):
                    events.append(s[5:].strip())
    except Exception:
        pass
t = threading.Thread(target=listen, daemon=True); t.start()
time.sleep(1.0)

print("\n== bulk import ==")
payload = {
  "project": "APITEST", "project_name": "API test",
  "targets": [
    {"host": "web01.example.com", "ip_address": "10.0.0.5", "hacked": True, "os": "Ubuntu 24.04"},
    {"host": "db01.example.com",  "ip_address": "10.0.0.6"},
    {"host": "10.0.0.7",          "ip_address": "10.0.0.7", "notes": "bare IP asset"},
  ],
  "services": [
    {"host": "web01.example.com", "port": 443, "protocol": "tcp", "state": "open",
     "name": "https", "banner": "nginx/1.27.1"},
    {"host": "web01.example.com", "port": 22, "protocol": "tcp", "state": "open",
     "name": "ssh", "banner": "OpenSSH_9.6p1"},
    {"host": "web01.example.com", "port": 3306, "protocol": "tcp", "state": "closed",
     "name": "mysql"},
    {"host": "db01.example.com",  "port": 5432, "protocol": "tcp", "state": "open",
     "name": "postgresql", "banner": "PostgreSQL 16.4"},
    {"host": "10.0.0.7",          "port": 161, "protocol": "udp", "state": "open",
     "name": "snmp", "banner": "public"},
  ],
  "vulns": [
    {"host": "web01.example.com", "title": "RCE in upload handler", "severity": "critical",
     "external_id": "X-1"},
    {"host": "web01.example.com", "title": "Outdated TLS", "severity": "high", "external_id": "X-2"},
    {"host": "web01.example.com", "title": "Verbose banner", "severity": "low", "external_id": "X-3"},
    {"host": "db01.example.com",  "title": "Default creds", "severity": "critical", "external_id": "X-4"},
    {"host": "orphan.example.com","title": "found via autocreate", "severity": "info"},
  ],
  "pocs": [
    {"host": "web01.example.com", "title": "poc-rce", "status": "confirmed", "exit_code": 0},
    {"host": "db01.example.com",  "title": "poc-creds", "status": "unconfirmed", "exit_code": 2},
  ],
}
st, r1 = call("/api/bulk", "POST", payload)
check("bulk returns 200", st == 200, f"status={st}")
print("   created:", r1["created"], "\n   updated:", r1["updated"],
      "\n   skipped:", r1["skipped"], "\n   errors:", r1["errors"], f"({r1['elapsed_ms']}ms)")
check("4 targets created (3 declared + 1 autocreated orphan)", r1["created"]["targets"] == 4)
check("5 services created", r1["created"]["services"] == 5)
check("5 vulns created", r1["created"]["vulns"] == 5)
check("2 pocs created", r1["created"]["pocs"] == 2)

print("\n== idempotency: same payload again ==")
st, r2 = call("/api/bulk", "POST", payload)
check("nothing created on re-run", sum(r2["created"].values()) == 0, str(r2["created"]))
check("rows accounted as updated/skipped (15 declared)",
      sum(r2["updated"].values()) + sum(r2["skipped"].values()) == 15,
      f"updated={r2['updated']} skipped={r2['skipped']}")

print("\n== targets + derived counts ==")
st, tg = call("/api/targets")
check("targets total == 4", tg["total"] == 4, f"got {tg['total']}")
web = next(t for t in tg["items"] if t["host"] == "web01.example.com")
check("web01 total_vulns == 3", web["total_vulns"] == 3, f"got {web['total_vulns']}")
check("web01 criticals == 1", web["total_criticals"] == 1, f"got {web['total_criticals']}")
check("web01 highs == 1", web["total_highs"] == 1, f"got {web['total_highs']}")
check("web01 pocs == 1", web["total_pocs"] == 1, f"got {web['total_pocs']}")
check("web01 open ports == 2 (3306 closed excluded)", web["total_ports"] == 2, f"got {web['total_ports']}")
check("web01 hacked flag true", web["hacked"] is True)

print("\n== ports view is open-only ==")
st, pt = call("/api/ports")
check("4 open ports (closed 3306 excluded)", pt["total"] == 4, f"got {pt['total']}")
check("no closed row present", all(p["state"] == "open" for p in pt["items"]))
st, sv = call("/api/services")
check("services view shows all 5 incl. closed", sv["total"] == 5, f"got {sv['total']}")

print("\n== search / sort ==")
st, s1 = call("/api/services?q=openssh")
check("full search finds banner text", s1["total"] == 1 and s1["items"][0]["port"] == 22)
st, s2 = call("/api/services?q=5432")
check("search matches numeric port as text", s2["total"] == 1)
st, s3 = call("/api/targets?sort=total_vulns&order=desc")
check("sort by derived count works", s3["items"][0]["host"] == "web01.example.com",
      f"first={s3['items'][0]['host']}")
st, s4 = call("/api/targets?q=bare+IP")
check("search hits notes column", s4["total"] == 1)
st, s5 = call("/api/targets?sort=nope")
check("bad sort field -> 422", s5 is not None and st == 422, f"status={st}")
# Nullable columns must sort NULLs last in both directions. Postgres' default
# puts them first for ASC, so a grid of mostly-populated values with a few
# gaps reads as "the sort is broken" -- the gaps float to the top.
st, s6 = call("/api/targets?sort=os&order=asc")
_os_asc = [t["os"] for t in s6["items"]]
check("ASC sort puts null os last",
      all(x is None for x in _os_asc[_os_asc.index(None):]) if None in _os_asc else True,
      f"order={_os_asc}")
st, s7 = call("/api/targets?sort=os&order=desc")
_os_desc = [t["os"] for t in s7["items"]]
check("DESC sort puts null os last",
      all(x is None for x in _os_desc[_os_desc.index(None):]) if None in _os_desc else True,
      f"order={_os_desc}")

print("\n== single mutation fires SSE ==")
before = len(events)
st, _ = call("/api/targets/APITEST/db01.example.com", "PATCH", {"hacked": True})
check("patch ok", st == 200)
time.sleep(1.2)
check("SSE event received", len(events) > before, f"{len(events)-before} new event(s)")
if len(events) > before:
    print("   last event:", events[-1][:120])

print("\n== health reports connection-pool state ==")
# Not an assertion about SSE: FastAPI has released dependencies before
# sending the response since 0.106, so a stream does not hold its
# session. This is here because the number is the only way to see a
# process hoarding connections — a stale server left running after a
# restart, or a transaction nobody closed — which otherwise presents as
# the database being slow.
st, h = call("/api/health")
check("health is served", st == 200 and h.get("ok") is True, str(h)[:80])
check("and reports the pool", isinstance(h.get("db_pool"), dict)
      and "checked_out" in h["db_pool"], str(h.get("db_pool")))

print("\n== cascade delete ==")
st, _ = call("/api/targets/APITEST/web01.example.com", "DELETE")
check("delete 204", st == 204, f"status={st}")
st, sv2 = call("/api/services?host=web01.example.com")
check("services cascaded away", sv2["total"] == 0, f"got {sv2['total']}")
st, st2 = call("/api/stats")
check("stats reflect delete", st2["targets"] == 3, f"targets={st2['targets']}")

print("\n== unknown api path 404s as JSON ==")
st, body = call("/api/definitely-not-a-thing")
check("404 not HTML", st == 404, f"status={st}")

print("\n== a trailing slash on an api path is SERVED, not redirected ==")
# `/api/ghosts/?project=X` read as "no such endpoint" while
# `/api/ghosts` worked: the SPA catch-all matched first and swallowed
# the redirect FastAPI would otherwise have issued.
#
# Redirecting was the obvious fix and it was wrong. What produced the
# slashed URL was a proxy emitting a 301 -- and a 301 is PERMANENT, so
# browsers cache it and keep replaying it after the proxy is fixed.
# Answering with a redirect back gives the browser two redirects
# pointing at each other, which is ERR_TOO_MANY_REDIRECTS and reaches
# a fetch() as "Failed to fetch". Serving the path leaves nothing to
# loop against.
import urllib.request as _ur  # noqa: E402

_noredir = _ur.build_opener(type("NoRedirect", (_ur.HTTPRedirectHandler,), {
    "redirect_request": lambda *a, **k: None})())


def _raw_status(path):
    rq = urllib.request.Request(BASE + path)
    rq.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with _noredir.open(rq, timeout=20) as r:
            return r.status, r.headers.get("Location")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location")


_st, _loc = _raw_status("/api/stats/")
check("a slashed api path is served directly", _st == 200, f"status={_st}")
check("and does NOT redirect — a cached 301 pointing the other way "
      "would make that an infinite loop", _loc is None, str(_loc))

_st, _ = _raw_status("/api/stats/?project=APITEST")
check("the query string survives the rewrite", _st == 200, f"status={_st}")

# Still 404 when there is genuinely nothing there.
st, _ = call("/api/definitely-not-a-thing/")
check("a slashed path that does not exist still 404s", st == 404,
      f"status={st}")
# The gate matches exact paths, so normalising has to happen OUTSIDE it
# or a slashed public path is refused before it is ever routed.
st, _ = call("/api/auth/setup-required/")
check("and the gatekeeper sees the normalised path too", st == 200,
      f"status={st}")

print("\n== the frontend calls routes the server actually serves ==")
# Written after the same bug escaped three times in one rename.
#
# `drone` became `ghost` across 118 files, but every API path reads
# `/api/agents/...` — neither word appears in it, so the sweep had
# nothing to match. The server's routes moved and three callers did
# not: the Go client, the frontend, and (nearly) the MCP server. Each
# side's own tests passed, because each side was internally consistent.
#
# Nothing short of comparing the two could have caught it, so this
# compares them: every `/api/<thing>` the frontend calls must be a
# prefix the server really serves.
import pathlib as _pl  # noqa: E402
import re as _re  # noqa: E402

_api_ts = (_pl.Path(__file__).resolve().parents[2]
           / "frontend" / "src" / "lib" / "api.ts")
if not _api_ts.exists():
    check("the frontend api client is where this expects", False, str(_api_ts))
else:
    _used = sorted({m.group(1) for m in
                    _re.finditer(r"[`'\"](/api/[a-z0-9_-]+)", _api_ts.read_text())})
    check("the frontend's API prefixes were found", len(_used) >= 8,
          f"{len(_used)}: {_used[:6]}")

    _st, _spec = call("/openapi.json")
    _served = sorted({"/" + "/".join(p.split("/")[1:3])
                      for p in (_spec or {}).get("paths", {})
                      if p.startswith("/api/")})
    check("the server's route list was read", _st == 200 and len(_served) >= 8,
          f"status={_st}, {len(_served)} prefixes")

    _missing = [p for p in _used if p not in _served]
    check("every prefix the frontend calls is one the server serves",
          not _missing,
          f"not served: {_missing}; server has {_served}" if _missing else
          f"{len(_used)} prefixes all served")

print("\n== the findings rolled up two ways ==")
# Both tabs on the Vulns page are a GROUP BY on the server: a project
# with 23,000 findings cannot be grouped in the browser.
#
# Asserted against the FLAT list rather than against the fixture, and
# deliberately. Earlier tests in this file add and delete findings, so
# a hardcoded expectation here would be testing the order of this
# file. Comparing the two views tests the thing that has to hold --
# that they describe the same findings.
st, _flat = call("/api/vulns?project=APITEST&limit=1000")
_items = (_flat or {}).get("items", [])
_want_host = {}
for _v in _items:
    _d = _want_host.setdefault(_v["host"], {"total": 0, "critical": 0, "high": 0,
                                            "medium": 0, "low": 0, "info": 0})
    _d["total"] += 1
    if _v["severity"] in _d:
        _d[_v["severity"]] += 1

st, _btr = call("/api/vulns/by-target?project=APITEST")
_bt = (_btr or {}).get("items", [])
check("by-target returns a row per host carrying a finding",
      st == 200 and len(_bt) == len(_want_host),
      f"status={st} rollup={len(_bt) if st == 200 else _bt} flat={len(_want_host)}")
_by = {r["host"]: r for r in _bt}
check("...and every per-severity count matches the flat list",
      all(all(_by[h][k] == v for k, v in d.items()) for h, d in _want_host.items()),
      {h: (_by.get(h), d) for h, d in _want_host.items()})
# A zero is an answer, not an absence: the column has to carry it.
check("...with the severities a host has none of reported as 0",
      all(isinstance(r["info"], int) for r in _bt), _bt[:1])
check("busiest host first",
      [r["total"] for r in _bt] == sorted((r["total"] for r in _bt), reverse=True),
      [r["total"] for r in _bt])

st, _bvr = call("/api/vulns/by-title?project=APITEST")
_bv = (_bvr or {}).get("items", [])
check("by-title returns a row per distinct finding",
      st == 200 and len(_bv) == len({v["title"] for v in _items}),
      f"status={st} {len(_bv) if st == 200 else _bv}")
check("...and the per-title totals add up to the findings",
      sum(r["total"] for r in _bv) == len(_items),
      (sum(r["total"] for r in _bv), len(_items)))

# The case the rollup exists for: one finding across several hosts,
# reported at two severities because two scanners disagreed.
_hosts = sorted(_want_host)
st, _ = call("/api/vulns?project=APITEST", "POST",
             {"host": _hosts[0], "title": "Shared finding", "severity": "high",
              "external_id": "ROLL-1"})
check("a shared finding is created on one host", st == 201, st)
st, _ = call("/api/vulns?project=APITEST", "POST",
             {"host": _hosts[1], "title": "Shared finding", "severity": "medium",
              "external_id": "ROLL-2"})
check("...and on a second, at a different severity", st == 201, st)
st, _bv2r = call("/api/vulns/by-title?project=APITEST")
_bv2 = (_bv2r or {}).get("items", [])
_sh = [r for r in _bv2 if r["title"] == "Shared finding"]
# Unique on (title, severity): two scanners disagreeing about the same
# thing are TWO rows. Rolling them into one forces a choice between
# reporting the worst -- which overstates the other -- and a cell that
# cannot be sorted or counted.
check("a title at two severities is two rows", len(_sh) == 2, _sh)
check("...one per severity", sorted(r["severity"] for r in _sh)
      == ["high", "medium"], _sh)
check("...each counting only its own host",
      all(r["hosts"] == 1 for r in _sh), _sh)
check("the rollup says whether it was cut short",
      _bv2r.get("truncated") is False, _bv2r.get("truncated"))

# The expansion fetch. `title` is EXACT: `q` is a substring search and
# would also match a different finding whose title contains this one.
st, _exact = call("/api/vulns?project=APITEST&title=Shared%20finding")
check("an exact title filter returns every host carrying it",
      st == 200 and _exact["total"] == 2, f"status={st} {_exact.get('total')}")
# What an expanded row actually fetches: one severity's hosts, not
# both. The row says 1 host, so the detail must show 1.
st, _one = call("/api/vulns?project=APITEST&title=Shared%20finding&severity=high")
check("...and narrowing to one severity returns only that row's hosts",
      st == 200 and _one["total"] == 1, f"status={st} {_one.get('total')}")
check("...and nothing else",
      {i["title"] for i in _exact["items"]} == {"Shared finding"},
      {i["title"] for i in _exact["items"]})

print("\n== credentials on a target ==")
# web01 was deleted in the cascade section above; bring it back for this one.
st, _ = call("/api/targets?project=APITEST", "POST", {"host": "web01.example.com"})
check("re-created web01 for the credential checks", st == 201, st)
# A credential filed under the target's own name applies without any
# row; one filed elsewhere applies only when assigned. The detail
# endpoint is what the host modal renders, so it must show both.
st, c1 = call("/api/credentials?project=APITEST", "POST",
              {"host": "web01.example.com", "username": "admin",
               "secret": "pw-1", "kind": "password"})
check("credential filed under the target's name is created", st == 201, st)
st, c2 = call("/api/credentials?project=APITEST", "POST",
              {"host": "elsewhere.example.com", "username": "svc",
               "secret": "tok-2", "kind": "token"})
check("credential filed under another name is created", st == 201, st)

st, det = call("/api/targets/APITEST/web01.example.com/detail")
_creds = (det or {}).get("credentials", [])
_ids = {c["id"] for c in _creds}
check("detail lists the credential filed under its own name",
      st == 200 and c1["id"] in _ids, _ids)
check("...and not one that is neither assigned nor named to it",
      st == 200 and c2["id"] not in _ids, _ids)

st, r = call("/api/credentials/targets/APITEST/web01.example.com", "PUT",
             {"credential_ids": [c2["id"]]})
check("assigning a credential to the target succeeds", st == 200, st)
st, det = call("/api/targets/APITEST/web01.example.com/detail")
_ids = {c["id"] for c in (det or {}).get("credentials", [])}
check("the assigned credential now appears on the target",
      st == 200 and c2["id"] in _ids, _ids)
check("...alongside the one named to it", c1["id"] in _ids, _ids)

# Replace semantics: sending an empty set unassigns everything.
st, r = call("/api/credentials/targets/APITEST/web01.example.com", "PUT",
             {"credential_ids": []})
check("clearing the assignment succeeds", st == 200, st)
st, det = call("/api/targets/APITEST/web01.example.com/detail")
_ids = {c["id"] for c in (det or {}).get("credentials", [])}
check("unassigned is gone; named-to-it survives without a row",
      st == 200 and c2["id"] not in _ids and c1["id"] in _ids, _ids)

# A credential that does not exist cannot be assigned here.
st, r = call("/api/credentials/targets/APITEST/web01.example.com", "PUT",
             {"credential_ids": [999999]})
check("an unknown credential id is refused", st == 404, st)

print("\n== target ranking (GET /api/targets/rank) ==")
# The one ranking rule (app/ranking.py), behind the endpoint the MCP
# server wraps. A project of its own: the sections above delete and
# re-add APITEST hosts. Relative order rather than exact scores, so a
# weight tweak does not mean rewriting this -- what must hold is that
# the rule's evidence is honoured.
st, _ = call("/api/bulk", "POST", {
    "project": "RANKAPI", "project_name": "Ranking",
    "targets": [
        {"host": "web.acme.example", "ip_address": "198.51.100.20", "hacked": True},
        {"host": "db.acme.example", "ip_address": "198.51.100.21"},
        {"host": "quiet.acme.example", "ip_address": "198.51.100.22"},
    ],
    "services": [
        {"host": "web.acme.example", "port": 443, "protocol": "tcp",
         "state": "open", "name": "https"},
        {"host": "web.acme.example", "port": 22, "protocol": "tcp",
         "state": "open", "name": "ssh"},
        {"host": "db.acme.example", "port": 5432, "protocol": "tcp",
         "state": "open", "name": "postgresql"},
    ],
    "vulns": [
        {"host": "web.acme.example", "title": "RCE", "severity": "critical",
         "external_id": "R-1"},
        {"host": "web.acme.example", "title": "Old TLS", "severity": "high",
         "external_id": "R-2"},
        {"host": "db.acme.example", "title": "Default creds",
         "severity": "critical", "external_id": "R-3"},
    ],
})
check("ranking fixture imported", st == 200, st)
st, rk = call("/api/targets/rank?project=RANKAPI&limit=500")
check("rank returns 200", st == 200, st)
_hosts = [i["host"] for i in rk["items"]] if st == 200 else []
check("total is the number ranked, before paging",
      st == 200 and rk["total"] == len(_hosts) == 3, rk.get("total"))
_by = {i["host"]: i for i in rk.get("items", [])}
check("two criticals and a foothold outrank one critical",
      _hosts.index("web.acme.example") < _hosts.index("db.acme.example"), _hosts)
check("one critical outranks nothing recorded",
      _hosts.index("db.acme.example") < _hosts.index("quiet.acme.example"), _hosts)
_w = _by.get("web.acme.example", {})
check("every row says why", all(i["why"] for i in rk["items"]))
check("the foothold is said plainly",
      any("foothold" in x for x in _w.get("why", [])), _w.get("why"))
check("findings are broken down by severity",
      _w.get("findings_by_severity", {}).get("critical", 0) >= 1, _w)
check("web surface is counted", _w.get("web_services", 0) >= 1, _w)
check("scores are non-increasing down the list",
      all(a["score"] >= b["score"] for a, b in zip(rk["items"], rk["items"][1:], strict=False)))

st, p1 = call("/api/targets/rank?project=RANKAPI&limit=1&offset=1")
check("paging is applied AFTER ranking",
      st == 200 and len(p1["items"]) == 1 and p1["items"][0]["host"] == _hosts[1]
      and p1["total"] == rk["total"], p1)

st, rw = call("/api/targets/rank?project=RANKAPI&kind=web&limit=500")
_wh = [i["host"] for i in rw["items"]] if st == 200 else []
check("kind=web keeps hosts with web surface", "web.acme.example" in _wh, _wh)
check("...and drops ones with none", "db.acme.example" not in _wh, _wh)
check("...without re-weighting them",
      st == 200 and all(i["score"] == _by[i["host"]]["score"] for i in rw["items"]))
check("an unknown kind is refused",
      call("/api/targets/rank?project=RANKAPI&kind=bogus")[0] == 422)
check("a project is required",
      call("/api/targets/rank")[0] == 422)
check("an unknown project is a 404",
      call("/api/targets/rank?project=NOSUCH")[0] == 404)

# Parity: the in-process agent tool and the endpoint are one rule, so
# they must produce the same order. This is the drift the old
# AGENT_ONLY waiver warned about, asserted rather than promised.
import asyncio as _aio  # noqa: E402

from sqlalchemy import select as _sel  # noqa: E402

from app.agent.tools import build as _build  # noqa: E402
from app.db import SessionLocal as _SL  # noqa: E402
from app.models import Project as _P  # noqa: E402
from app.models import User as _U  # noqa: E402


async def _agent_rank(kind):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == "RANKAPI"))).scalar_one()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tool = {t.name: t for t in _build(s, pr, u, False)}["rank_targets"]
        return await tool.fn(limit=100, kind=kind)

_ar = _aio.run(_agent_rank("all"))
check("the agent's rank_targets gives the endpoint's order",
      [(i["host"], i["score"]) for i in _ar["targets"]]
      == [(i["host"], i["score"]) for i in rk["items"]][:100],
      [i["host"] for i in _ar["targets"]][:5])
_aw = _aio.run(_agent_rank("web"))
check("...and the same web view", [i["host"] for i in _aw["targets"]] == _wh[:100])

print(f"\n{'='*52}\n  {ok} passed, {fail} failed\n{'='*52}")
