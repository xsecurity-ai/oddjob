"""Collateral damage: discovered-but-out-of-scope assets, and their evidence.

The feature records what a lookup or an asset scan SAW and the scope list
refused — a reverse-lookup name the scope bars, a forward address outside
it, a vendor bucket named in a page bundle — so an operator can judge it
rather than have it vanish into one API response.

This suite drives the three things that can go wrong:

  the writer      `remember` upserts on (project, kind, value) and counts
                  repeat sightings rather than duplicating them
  the read        `GET /api/collateral` re-checks scope LIVE, so a value
                  moved in-scope leaves the view and a newly barred one
                  flips its "Explicitly Out of Scope" without a rescan
  the evidence    the row points back at the DNS task output or the page
                  file + offset it was read from, which the view opens

Plus one end-to-end: a reverse lookup whose answer the scope list refuses
must land here, not only in the apply report.
"""
# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio as _aio
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c:
        ok += 1
        print(f"  PASS  {l} {e}")
    else:
        fail += 1
        print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if key:
        r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]

# A project whose scope admits *.acme.example, bars *.evil.example
# explicitly, and bars one IP range explicitly. That gives all three
# verdicts a value can have: ALLOWED, BARRED (matched an out entry),
# OUTSIDE (matched no in entry).
call("/api/projects", "POST",
     {"code": "COLL", "name": "Collateral", "client": "ACME",
      "scope": ["*.acme.example", "!*.evil.example", "!203.0.113.0/24"]},
     token=admin)

from sqlalchemy import select as _sel  # noqa: E402

from app import collateral as _coll  # noqa: E402
from app.agent.tools import build as _build  # noqa: E402
from app.db import SessionLocal as _SL  # noqa: E402
from app.models import AgentTask as _AT  # noqa: E402
from app.models import DiscoveredAsset as _DA  # noqa: E402
from app.models import Project as _P  # noqa: E402
from app.models import User as _U  # noqa: E402
from app.models import WebAsset as _WA  # noqa: E402
from app.models import WebAssetFile as _WF  # noqa: E402


async def _pid(code="COLL"):
    async with _SL() as sx:
        return (await sx.execute(
            _sel(_P).where(_P.code == code))).scalars().first().id


PID = _aio.run(_pid())


# ===================================================================
print("\n-- the writer: remember() upserts and counts --")
# ===================================================================
async def _seed():
    async with _SL() as sx:
        await _coll.remember(sx, PID, "fqdn", "lead.other.example",
                             source="reverse_ip", reason="outside",
                             seen_near="198.51.100.7")
        await _coll.remember(sx, PID, "fqdn", "lead.other.example",
                             source="reverse_ip", reason="outside",
                             seen_near="198.51.100.9")
        await _coll.remember(sx, PID, "fqdn", "", source="reverse_ip")
        await sx.commit()
        rows = (await sx.execute(
            _sel(_DA).where(_DA.project_id == PID,
                            _DA.kind == "fqdn"))).scalars().all()
        return rows


_rows = _aio.run(_seed())
_lead = [r for r in _rows if r.value == "lead.other.example"]
check("one row for the asset, not one per sighting", len(_lead) == 1,
      f"rows={[r.value for r in _rows]}")
check("times_seen counts the repeat", _lead and _lead[0].times_seen == 2,
      str(_lead[0].times_seen if _lead else None))
check("an empty value writes nothing",
      not any(r.value == "" for r in _rows))
check("value_hash is sha256-shaped and stable",
      _coll.value_hash("a.b") == _coll.value_hash("a.b")
      and len(_coll.value_hash("a.b")) == 64)
check("source_label is human", _coll.source_label("reverse_ip") == "Reverse-IP lookup"
      and _coll.source_label("asset") == "Found in a page asset")


# ===================================================================
print("\n-- the read: verdicts are live, not the stored flag --")
# ===================================================================
async def _seed_three():
    async with _SL() as sx:
        # barred flag stored WRONG on purpose: the GET must recompute it.
        await _coll.remember(sx, PID, "fqdn", "x.evil.example",
                             source="reverse_ip", barred=False,
                             reason="stored-wrong")
        await _coll.remember(sx, PID, "ip", "203.0.113.9",
                             source="nslookup", barred=False)
        await _coll.remember(sx, PID, "fqdn", "promote.other.example",
                             source="reverse_ip", barred=True)
        await sx.commit()


_aio.run(_seed_three())

st, page = call("/api/collateral?project=COLL&limit=200", token=admin)
check("GET /api/collateral answers", st == 200 and "items" in page, str(page)[:200])
by_val = {r["value"]: r for r in page["items"]}
check("the explicit out-of-scope name is barred=true (recomputed live)",
      by_val.get("x.evil.example", {}).get("barred") is True,
      str(by_val.get("x.evil.example")))
check("the merely-outside name is barred=false",
      by_val.get("promote.other.example", {}).get("barred") is False,
      str(by_val.get("promote.other.example")))
check("the IP in the barred range is barred=true",
      by_val.get("203.0.113.9", {}).get("barred") is True,
      str(by_val.get("203.0.113.9")))
check("each row carries a human source label",
      by_val.get("203.0.113.9", {}).get("source_label") == "DNS resolution",
      str(by_val.get("203.0.113.9")))

st, only_ip = call("/api/collateral?project=COLL&kind=ip", token=admin)
check("kind=ip narrows to addresses",
      only_ip["items"] and all(r["kind"] == "ip" for r in only_ip["items"]),
      str([r["value"] for r in only_ip["items"]]))

st, q = call("/api/collateral?project=COLL&q=evil", token=admin)
check("q filters on the value substring",
      [r["value"] for r in q["items"]] == ["x.evil.example"],
      str([r["value"] for r in q["items"]]))

# readonly is enough to read it; no project at all is refused.
st, _ = call("/api/collateral", token=admin)
check("a project is required", st == 422, str(st))


# ===================================================================
print("\n-- the read drops a value once it is in scope --")
# ===================================================================
call("/api/projects/COLL/scope", "POST",
     {"lines": ["promote.other.example"], "included": True}, token=admin)
st, page2 = call("/api/collateral?project=COLL&limit=200", token=admin)
vals2 = {r["value"] for r in page2["items"]}
check("a value added to the in-scope list leaves the view",
      "promote.other.example" not in vals2, str(sorted(vals2)))
check("the others are untouched", "x.evil.example" in vals2)


# ===================================================================
print("\n-- the evidence: DNS blob and page file, with the match --")
# ===================================================================
async def _seed_evidence():
    async with _SL() as sx:
        t = _AT(project_id=PID, kind="reverse_ip", status="done",
                args="{}",
                output="198.51.100.7 PTR dns-lead.other.example.\nnoise")
        sx.add(t)
        a = _WA(project_id=PID, url="https://app.acme.example/main.js")
        sx.add(a)
        await sx.flush()
        body = "x".join(["pad"] * 2000) + " cfg='bucket.evil.example/x' " + \
               "y".join(["pad"] * 2000)
        off = body.find("bucket.evil.example")
        wf = _WF(asset_id=a.id, project_id=PID, origin="fetch",
                 path="main.js", body=body)
        sx.add(wf)
        await sx.flush()
        await _coll.remember(sx, PID, "fqdn", "dns-lead.other.example",
                             source="reverse_ip", task_id=t.id,
                             seen_near="198.51.100.7")
        await _coll.remember(sx, PID, "cloud", "bucket.evil.example",
                             source="asset", provider="aws",
                             file_id=wf.id, asset_id=a.id,
                             asset_url=a.url, file_path="main.js",
                             page_url="https://app.acme.example/",
                             match_offset=off, match_text="bucket.evil.example")
        await sx.commit()


_aio.run(_seed_evidence())
st, page3 = call("/api/collateral?project=COLL&limit=200", token=admin)
ids = {r["value"]: r["id"] for r in page3["items"]}
check("the DNS-backed and asset-backed rows report has_evidence",
      all(r["has_evidence"] for r in page3["items"]
          if r["value"] in ("dns-lead.other.example", "bucket.evil.example")),
      str([(r["value"], r["has_evidence"]) for r in page3["items"]]))

st, ev = call(f"/api/collateral/{ids['dns-lead.other.example']}/evidence"
              "?project=COLL", token=admin)
check("DNS evidence returns the task output with the name in it",
      st == 200 and ev["evidence_kind"] == "dns"
      and "dns-lead.other.example" in (ev["text"] or ""), str(ev)[:200])

st, ev2 = call(f"/api/collateral/{ids['bucket.evil.example']}/evidence"
               "?project=COLL", token=admin)
check("asset evidence windows on the match and names the file",
      st == 200 and ev2["evidence_kind"] == "asset"
      and "bucket.evil.example" in (ev2["text"] or "")
      and ev2["match_text"] == "bucket.evil.example"
      and ev2["file_path"] == "main.js", str(ev2)[:220])
check("the window is a slice, not the whole padded file",
      ev2["text"] is not None and len(ev2["text"]) < 9000, str(len(ev2["text"] or "")))

# A second project cannot read COLL's evidence by id.
call("/api/projects", "POST",
     {"code": "COLL2", "name": "Other", "client": "ACME"}, token=admin)
st, _ = call(f"/api/collateral/{ids['bucket.evil.example']}/evidence"
             "?project=COLL2", token=admin)
check("evidence is refused across projects", st == 404, str(st))


# ===================================================================
print("\n-- end to end: a refused reverse lookup lands here --")
# ===================================================================
st, ag = call("/api/ghosts?project=COLL", "POST", {"name": "scanner"},
              token=admin)
AKEY, AAID = ag["callback_key"], ag["agent"]["id"]
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "privileged": True}, key=AKEY)
# An in-scope name whose forward lookup answers with an address in the
# explicitly barred range. The address is refused — it never becomes an
# address on the target — and must be recorded as collateral, barred.
call("/api/targets?project=COLL", "POST", {"host": "host.acme.example"},
     token=admin)
st, t = call(f"/api/ghosts/{AAID}/tasks?project=COLL", "POST",
             {"kind": "nslookup", "args": {"targets": ["host.acme.example"]}},
             token=admin)
call("/api/ghosts/heartbeat", "POST", {}, key=AKEY)
call(f"/api/ghosts/tasks/{t['id']}/result", "POST",
     {"status": "done", "exit_code": 0,
      "output": json.dumps([{"query": "host.acme.example",
                             "a": ["203.0.113.50"], "aaaa": []}])},
     key=AKEY)
call("/api/enumerate/auto?project=COLL", "POST", {}, token=admin)
st, page4 = call("/api/collateral?project=COLL&q=203.0.113.50", token=admin)
_hit = next((r for r in page4["items"] if r["value"] == "203.0.113.50"), None)
check("the forward-lookup refusal was recorded as collateral, barred",
      _hit is not None and _hit["kind"] == "ip" and _hit["barred"] is True,
      f"items={[r['value'] for r in page4['items']]}")


# ===================================================================
print("\n-- the agent tool sees the same rows --")
# ===================================================================
async def _agent_list():
    async with _SL() as sx:
        pr = (await sx.execute(
            _sel(_P).where(_P.code == "COLL"))).scalars().first()
        u = (await sx.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(sx, pr, u, False)}
        return await tools["list_collateral"].fn(kind="ip")


_al = _aio.run(_agent_list())
check("list_collateral returns the project's out-of-scope IPs",
      isinstance(_al, dict) and any(
          i.get("value") == "203.0.113.9" for i in _al.get("items", [])),
      str(_al)[:200])


print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
