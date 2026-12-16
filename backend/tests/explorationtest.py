"""The exploration graph, first slice: fact write-back and the coverage ledger.

Covers the one wired seam (`logbook.create` emits a `fact` node anchored
to the touched target, for success AND failure), the coverage endpoint's
three-state folding (untouched / unscanned / clean / findings, with the
pre-feature FindingSweep and PortScanCoverage tables folded in so an
already-scanned host does not read as untouched), the in-scope
denominator coming from the scope document, and cross-project isolation
on the read -- the ACL it shares verbatim with explore.py.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8097")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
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


def qs(**kw):
    return "?" + urllib.parse.urlencode({k: v for k, v in kw.items() if v is not None})


def user(name, project, role):
    call("/api/users", "POST", {"username": name, "password": f"{name}-password-1"},
         token=admin)
    if project:
        call(f"/api/projects/{project}/acl", "POST", {"username": name, "role": role},
             token=admin)
    return call("/api/auth/login", "POST",
                {"username": name, "password": f"{name}-password-1"})[1]["access_token"]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code, client in (("EXPA", "Acme"), ("EXPB", "Falcon")):
    call("/api/projects", "POST", {"code": code, "name": code, "client": client},
         token=admin)

# A host added BEFORE any scope list exists: it stays a target but reads
# OUTSIDE once the list lands, which is exactly how the coverage
# denominator must treat it -- present in the project, not in scope.
OUT = "legacy.other.example"
call("/api/targets?project=EXPA", "POST", {"host": OUT}, token=admin)

st, r = call("/api/projects/EXPA/scope", "POST", {"lines": ["*.acme.example"]},
             token=admin)
check("set up: an in-scope wildcard is accepted", st == 200, f"{st} {r}")

CLEAN = "clean.acme.example"
AMBER = "amber.acme.example"
DARK = "dark.acme.example"
SWEPT = "swept.acme.example"
SCANNED = "scanned.acme.example"
for h in (CLEAN, AMBER, DARK, SWEPT, SCANNED):
    st, _ = call("/api/targets?project=EXPA", "POST", {"host": h}, token=admin)
    check(f"set up: {h} added (in scope by the wildcard)", st == 201, f"{st} {_}")
st, _ = call("/api/targets?project=EXPA", "POST", {"host": "elsewhere.example"},
             token=admin)
check("a host outside the wildcard is refused, so the scope list is in force",
      st == 422, st)

writer = user("expwriter", "EXPA", "user")
reader = user("expreader", "EXPA", "readonly")
outsider = user("expoutsider", "EXPB", "user")

print("\n== write-back: a logbook entry becomes a fact node ==")
st, e_ok = call(f"/api/targets/EXPA/{CLEAN}/logbook", "POST",
                {"action": "Default creds on admin panel", "outcome": "success",
                 "technique": "auth", "port": 443,
                 "url": "https://clean.acme.example/admin"}, token=writer)
check("a logbook entry is written", st == 201 and e_ok.get("id"), f"{st} {e_ok}")
st, e_bad = call(f"/api/targets/EXPA/{AMBER}/logbook", "POST",
                 {"action": "SQLi on /search", "outcome": "inconclusive",
                  "technique": "sqli"}, token=writer)
check("an inconclusive attempt is written too", st == 201, f"{st} {e_bad}")


async def _facts():
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import ExplorationAnchor, ExplorationNode, Project, Target
    out = {}
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "EXPA"))).scalar_one()
        tgt = {t.host: t for t in (await s.execute(select(Target).where(
            Target.project_id == pr.id))).scalars().all()}
        n = (await s.execute(select(ExplorationNode).where(
            ExplorationNode.logbook_id == e_ok["id"]))).scalar_one_or_none()
        out["node"] = None if n is None else (
            n.node_type, n.outcome, n.source, n.actor, n.project_id == pr.id)
        if n is not None:
            a = (await s.execute(select(ExplorationAnchor).where(
                ExplorationAnchor.node_id == n.id))).scalars().all()
            out["anchor"] = [(x.target_id == tgt[CLEAN].id, x.endpoint,
                              x.endpoint_hash is not None) for x in a]
        # The inconclusive attempt is also a fact, carrying its outcome.
        n2 = (await s.execute(select(ExplorationNode).where(
            ExplorationNode.logbook_id == e_bad["id"]))).scalar_one_or_none()
        out["amber_node"] = None if n2 is None else (n2.node_type, n2.outcome)
        out["ids"] = {h: t.id for h, t in tgt.items()}
    return out

f = asyncio.run(_facts())
check("the success entry emitted one fact node, assistant-source off a manual write",
      f["node"] is not None and f["node"][0] == "fact"
      and f["node"][1] == "success" and f["node"][4], f["node"])
check("...anchored to the touched target, with the url snapshotted and hashed",
      f.get("anchor") == [(True, "https://clean.acme.example/admin", True)],
      f.get("anchor"))
check("a failed/inconclusive attempt is a fact too, carrying its outcome",
      f["amber_node"] == ("fact", "inconclusive"), f["amber_node"])


async def _sweeps(ids):
    """Fold-in fixtures: a FindingSweep (looked for findings, none) and a
    PortScanCoverage row (ports scanned), on hosts with no lineage."""
    from datetime import datetime

    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import FindingSweep, PortScanCoverage, Project
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "EXPA"))).scalar_one()
        s.add(FindingSweep(project_id=pr.id, target_id=ids[SWEPT],
                           scanner="nuclei",
                           at=datetime(2026, 1, 1, tzinfo=UTC)))
        s.add(PortScanCoverage(target_id=ids[SCANNED], protocol="tcp",
                               technique="syn", port_lo=1, port_hi=1024))
        await s.commit()

asyncio.run(_sweeps(f["ids"]))

print("\n== the coverage ledger ==")
st, cov = call("/api/exploration/coverage" + qs(project="EXPA"), token=reader)
check("a readonly user may read coverage", st == 200, f"{st} {cov}")
states = {r["host"]: r for r in (cov or {}).get("rows", [])}
check("the in-scope denominator is the five scoped hosts, not the OUTSIDE one",
      cov["total_in_scope"] == 5 and OUT not in states, f"{cov.get('total_in_scope')} {list(states)}")
check("a conclusive fact reads clean (0), with its fact counted",
      states.get(CLEAN, {}).get("state") == "clean"
      and states[CLEAN]["facts"] == 1 and states[CLEAN]["findings"] == 0, states.get(CLEAN))
check("...and carries a last_fact_at timestamp",
      states.get(CLEAN, {}).get("last_fact_at"), states.get(CLEAN))
check("an only-inconclusive fact reads unscanned (amber)",
      states.get(AMBER, {}).get("state") == "unscanned", states.get(AMBER))
check("a host with nothing at all reads untouched",
      states.get(DARK, {}).get("state") == "untouched"
      and states[DARK]["facts"] == 0, states.get(DARK))
check("a pre-feature FindingSweep folds in as clean, not untouched",
      states.get(SWEPT, {}).get("state") == "clean", states.get(SWEPT))
check("a pre-feature PortScanCoverage folds in as unscanned, not untouched",
      states.get(SCANNED, {}).get("state") == "unscanned", states.get(SCANNED))
check("tested vs untested: four touched, one dark",
      cov["tested"] == 4 and cov["untested"] == 1, f"{cov['tested']}/{cov['untested']}")

print("\n== cross-project isolation ==")
st, _ = call("/api/exploration/coverage" + qs(project="EXPA"), token=outsider)
check("an outsider cannot read another engagement's coverage (404)", st == 404, st)
# EXPB has its own host and its own fact; it must not see EXPA's.
call("/api/targets?project=EXPB", "POST", {"host": "b1.falcon.example"}, token=admin)
call("/api/targets/EXPB/b1.falcon.example/logbook", "POST",
     {"action": "recon", "outcome": "success"}, token=outsider)
st, covb = call("/api/exploration/coverage" + qs(project="EXPB"), token=outsider)
hostsb = {r["host"] for r in (covb or {}).get("rows", [])}
check("EXPB's ledger holds only EXPB's host, none of EXPA's",
      st == 200 and hostsb == {"b1.falcon.example"}, f"{st} {hostsb}")
st, _ = call("/api/exploration/coverage", token=reader)
check("coverage requires a project (422 without one)", st == 422, st)

# ====================================================================
# Slice 2: finding/intent/goal nodes, edges, and the frontier endpoint
# ====================================================================
print("\n== slice 2: a hand-filed finding becomes a finding node ==")
FIND = "finding.acme.example"
call("/api/targets?project=EXPA", "POST", {"host": FIND}, token=admin)
st, v = call("/api/vulns" + qs(project="EXPA"), "POST",
             {"host": FIND, "title": "RCE in file upload", "severity": "high"},
             token=writer)
check("a finding is filed over HTTP", st == 201 and v.get("id"), f"{st} {v}")


async def _finding_node(vuln_id):
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import ExplorationAnchor, ExplorationNode, Project, Target
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "EXPA"))).scalar_one()
        tgt = (await s.execute(select(Target).where(
            Target.project_id == pr.id, Target.host == FIND))).scalar_one()
        n = (await s.execute(select(ExplorationNode).where(
            ExplorationNode.vuln_id == vuln_id))).scalar_one_or_none()
        anc = []
        if n is not None:
            anc = (await s.execute(select(ExplorationAnchor).where(
                ExplorationAnchor.node_id == n.id))).scalars().all()
        return (None if n is None else (n.node_type, n.project_id == pr.id),
                [a.target_id == tgt.id for a in anc])

node, anc = asyncio.run(_finding_node(v["id"]))
check("filing a finding emitted one finding node in the same project",
      node == ("finding", True), node)
check("...anchored to the host it was filed against", anc == [True], anc)

st, cov2 = call("/api/exploration/coverage" + qs(project="EXPA"), token=reader)
fr = {r["host"]: r for r in (cov2 or {}).get("rows", [])}
check("the finding host now reads 'findings' in coverage, with a count",
      fr.get(FIND, {}).get("state") == "findings"
      and fr[FIND]["findings"] >= 1, fr.get(FIND))


# Seed the goal/intent layer directly (as the agent's add_exploration_step
# would), so the frontier has open and concluded intents to rank. Three
# intents: IO open and anchored under a goal, IH open and standalone, ID
# concluded by a derived_from edge to a fact.
OPENH = "openintent.acme.example"
for h in (OPENH,):
    call("/api/targets?project=EXPA", "POST", {"host": h}, token=admin)


async def _seed_frontier():
    from datetime import datetime

    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import (
        ExplorationAnchor,
        ExplorationEdge,
        ExplorationNode,
        Project,
        Target,
    )
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "EXPA"))).scalar_one()
        tgt = {t.host: t.id for t in (await s.execute(select(Target).where(
            Target.project_id == pr.id))).scalars().all()}

        def node(nt, title, outcome=None, when=None):
            n = ExplorationNode(project_id=pr.id, node_type=nt, title=title,
                                source="assistant", outcome=outcome)
            if when is not None:
                n.created_at = when
                n.updated_at = when
            s.add(n)
            return n

        goal = node("goal", "own the estate")
        io = node("intent", "try SQLi on the login form",
                  when=datetime(2026, 2, 1, tzinfo=UTC))
        ih = node("intent", "enumerate SMB shares",
                  when=datetime(2026, 2, 5, tzinfo=UTC))
        idone = node("intent", "brute the SSH service",
                     when=datetime(2026, 2, 3, tzinfo=UTC))
        fact = node("fact", "SSH brute ran", outcome="failure")
        await s.flush()
        # goal spawns the two open intents; idone is concluded by a fact.
        s.add(ExplorationEdge(project_id=pr.id, src_id=goal.id, dst_id=io.id,
                              edge_type="spawns"))
        s.add(ExplorationEdge(project_id=pr.id, src_id=idone.id, dst_id=fact.id,
                              edge_type="derived_from"))
        # io is anchored to a host; ih is deliberately unanchored.
        s.add(ExplorationAnchor(project_id=pr.id, node_id=io.id,
                                target_id=tgt[OPENH]))
        await s.commit()
        return {"io": io.id, "ih": ih.id, "idone": idone.id}

seeded = asyncio.run(_seed_frontier())

print("\n== the frontier endpoint ==")
st, fro = call("/api/exploration/frontier" + qs(project="EXPA"), token=reader)
check("a readonly user may read the frontier", st == 200, f"{st} {fro}")
opens = {i["node_id"]: i for i in (fro or {}).get("open_intents", [])}
check("the two unconcluded intents are open; the concluded one is not",
      seeded["io"] in opens and seeded["ih"] in opens
      and seeded["idone"] not in opens, list(opens))
check("an open intent carries its anchored host and spawning goal",
      opens.get(seeded["io"], {}).get("host") == OPENH
      and opens[seeded["io"]].get("goal_title") == "own the estate",
      opens.get(seeded["io"]))
check("a standalone open intent has null host and null goal",
      opens.get(seeded["ih"], {}).get("host") is None
      and opens[seeded["ih"]].get("goal_title") is None, opens.get(seeded["ih"]))
order = [i["node_id"] for i in fro["open_intents"]]
check("open intents are ranked oldest-first (io before ih)",
      order.index(seeded["io"]) < order.index(seeded["ih"]), order)

ua = {a["host"]: a for a in fro["untested_assets"]}
check("a dark host is an untested asset, reason 'never explored'",
      ua.get(DARK, {}).get("reason") == "never explored"
      and ua[DARK]["intents"] == 0, ua.get(DARK))
check("a host carrying only an intent is still untested (no fact/finding)",
      ua.get(OPENH, {}).get("intents") == 1, ua.get(OPENH))
check("a scanned-but-unprobed host reads 'scanned, not probed'",
      ua.get(SCANNED, {}).get("reason") == "scanned, not probed"
      and ua[SCANNED]["scanned"] is True, ua.get(SCANNED))
check("the finding host is NOT an untested asset", FIND not in ua, list(ua))
check("the clean host (a conclusive fact) is NOT an untested asset",
      CLEAN not in ua, list(ua))
# Dark (never explored) ranks before scanned-but-unprobed.
u_order = [a["host"] for a in fro["untested_assets"]]
check("genuinely dark assets rank above merely scanned ones",
      u_order.index(DARK) < u_order.index(SCANNED), u_order)

stale = {f["host"]: f for f in fro["stale_facts"]}
check("a host with only inconclusive facts is a stale fact",
      AMBER in stale and stale[AMBER]["inconclusive_facts"] == 1, list(stale))
check("the clean host is not stale (its fact was conclusive)",
      CLEAN not in stale, list(stale))
check("the frontier reports per-list totals",
      set(fro["counts"]) == {"open_intents", "untested_assets", "stale_facts"},
      fro.get("counts"))

print("\n== frontier scoping / isolation ==")
st, _ = call("/api/exploration/frontier" + qs(project="EXPA"), token=outsider)
check("an outsider cannot read another engagement's frontier (404)",
      st == 404, st)
st, _ = call("/api/exploration/frontier", token=reader)
check("the frontier requires a project (422 without one)", st == 422, st)
st, frob = call("/api/exploration/frontier" + qs(project="EXPB"), token=outsider)
frob_hosts = {a["host"] for a in (frob or {}).get("untested_assets", [])}
check("EXPB's frontier holds only EXPB's hosts, none of EXPA's",
      st == 200 and all(h.endswith(".falcon.example") for h in frob_hosts)
      and not any(h.endswith(".acme.example") for h in frob_hosts),
      f"{st} {frob_hosts}")

print("\n== the lineage graph endpoint ==")
st, lin = call("/api/exploration/lineage" + qs(project="EXPA", host=OPENH),
               token=reader)
check("a readonly user may read a host's lineage", st == 200, f"{st} {lin}")
check("the open intent's node appears in its host lineage",
      any(n["id"] == seeded["io"] for n in (lin or {}).get("nodes", [])),
      [n["id"] for n in (lin or {}).get("nodes", [])])
check("its anchors resolve the host",
      any(a["host"] == OPENH for a in lin["anchors"]), lin.get("anchors"))
# The whole-project graph carries the cross-node edges (the goal is not
# anchored to OPENH, so the spawns edge only shows when both ends are in).
st, linall = call("/api/exploration/lineage" + qs(project="EXPA"), token=reader)
check("the project graph carries the spawns edge from the goal",
      st == 200 and any(e["edge_type"] == "spawns"
                        and e["dst_id"] == seeded["io"]
                        for e in linall["edges"]), linall.get("edges"))
st, _ = call("/api/exploration/lineage" + qs(project="EXPA"), token=outsider)
check("an outsider cannot read another engagement's lineage (404)",
      st == 404, st)
st, lin_un = call("/api/exploration/lineage"
                  + qs(project="EXPA", host="nope.acme.example"), token=reader)
check("an unknown host yields an empty graph, not an error",
      st == 200 and lin_un["nodes"] == [], f"{st} {lin_un}")

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
