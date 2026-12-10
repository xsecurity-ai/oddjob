"""Leads: what later stages learned, fed back into earlier ones.

app/leads.py has the design. What is asserted here:

  * the API files, normalises, de-duplicates and decides leads, and an
    agent's suggestion waits for a person unless the project says not to;
  * the standing orders re-run a subject they have ALREADY worked with
    only the accepted words it has not been sent -- never the base list
    again, never a proposed or rejected word, never twice;
  * a guessed zone still has to clear scope;
  * a Ghost too old to understand a lead re-run is not handed one.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request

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


from sqlalchemy import select, update  # noqa: E402

from app import leads as L  # noqa: E402
from app.automation import Snapshot, plan, run_once  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Agent, AgentTask, Project  # noqa: E402
from app.routers.agents import _too_old  # noqa: E402

admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "LEAD", "name": "Leads"}, token=admin)
call("/api/projects/LEAD/scope", "POST", {"lines": ["*.acme.example"]}, token=admin)
st, t = call("/api/targets?project=LEAD", "POST", {"host": "www.acme.example"},
             token=admin)
call("/api/web?project=LEAD", "POST",
     {"target_id": t["id"], "url": "https://www.acme.example/",
      "status_code": 200}, token=admin)

print("\n--- the API ---")
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "path_word", "values": ["/fms-api", "fms-api", "codename",
                                              "../etc", "a b"]}, token=admin)
check("an operator's leads are accepted and normalised",
      st == 200 and sorted(r["value"] for r in j["created"]) == ["codename", "fms-api"]
      and all(r["status"] == "accepted" and r["source"] == "operator"
              for r in j["created"]), str(j)[:300])
check("unusable values are refused with a reason, the rest still filed",
      set(j["refused"]) == {"../etc", "a b"}, str(j.get("refused")))
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "path_word", "values": ["fms-api"]}, token=admin)
check("a duplicate comes back as existing, unchanged",
      st == 200 and not j["created"] and j["existing"][0]["value"] == "fms-api",
      str(j)[:200])
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "name_label", "values": ["Staging."], "propose": True,
              "note": "seen on the blog"}, token=admin)
label_id = (j.get("created") or [{}])[0].get("id")
check("an agent's suggestion waits for a person",
      st == 200 and j["created"][0]["status"] == "proposed"
      and j["created"][0]["value"] == "staging"
      and j["created"][0]["source"] == "agent", str(j)[:200])
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "name_label", "values": ["x"], "host": "www.acme.example"},
             token=admin)
check("only path words can be narrowed to a host", st == 422, st)
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "name_label", "values": ["15", "1990", "api.2024"]},
             token=admin)
check("a purely numeric name label is refused, not filed",
      st == 200 and not j["created"]
      and set(j["refused"]) == {"15", "1990", "api.2024"}, str(j)[:300])
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "path_word", "values": ["x"], "host": "nope.acme.example"},
             token=admin)
check("a host the engagement does not have is refused", st == 404, st)
st, j = call("/api/leads?project=LEAD", "POST",
             {"kind": "bogus", "values": ["x"]}, token=admin)
check("an unknown kind is refused", st == 422, st)

print("\n--- the planner, as a pure function ---")
u1, u2 = "https://a.acme.example/", "https://b.acme.example/"
snap = Snapshot(auto_web="gobuster", web_urls={u1, u2},
                tasked={("gobuster", u1)},
                leads={"path_word": {None: {"x", "y"},
                                     "a.acme.example": {"only-a"}}},
                lead_covered={("gobuster", u1): {"x"}})
c = [x for x in plan(snap) if x.policy == "leads"]
check("an origin already swept is re-run with only the unsent words",
      len(c) == 1 and c[0].subject == u1
      and c[0].args.get("lead_words") == ["only-a", "y"]
      and c[0].args.get("lead_words_only") is True, c)
check("an origin not swept yet gets its base run, not a lead re-run",
      any(x.subject == u2 and x.policy == "auto_web" for x in plan(snap))
      and not any(x.subject == u2 and x.policy == "leads" for x in plan(snap)))
snap.auto_web = "crawl"
check("with brute force off nothing reads path words",
      not [x for x in plan(snap) if x.policy == "leads"])

print("\n--- name labels go under ZONES, never under every host ---")
# The flood: Kitchen Sink enumerate hands every host to amass as well
# as its apex, so `tasked`/`searched` are full of hostnames. Two
# numeric labels read as "a naming scheme" then went under each one.
flood = Snapshot(
    auto_amass=True,
    targets=[("apps.acme.example", True), ("rpr.acme.example", True),
             ("api.alt.www4.acme.example", True)],
    tasked={("amass", "acme.example"), ("amass", "apps.acme.example"),
            ("amass", "rpr.acme.example"),
            ("amass", "api.alt.www4.acme.example")},
    searched={"www4.acme.example"},
    leads={"name_label": {None: {"15", "1990", "staging"}}})
c = [x for x in plan(flood) if x.policy == "leads"]
check("one re-run, under the zone, not one per enumerated host",
      [(x.subject, x.args.get("brute_words")) for x in c]
      == [("acme.example", ["staging"])], [(x.subject, x.args) for x in c])
check("a numeric label already accepted before the rule is never sent",
      not any(w in ("15", "1990") for x in c
              for w in x.args.get("brute_words") or []), c)
flood.leads = {"name_label": {None: {"15", "1990"}}}
check("with only numeric labels, nothing is re-run at all",
      not [x for x in plan(flood) if x.policy == "leads"])
check("usable_label: names yes, numbers no",
      L.usable_label("staging") and L.usable_label("api2")
      and L.usable_label("v2.dev") and not L.usable_label("15")
      and not L.usable_label("api.1990") and not L.usable_label(""))

print("\n--- end to end through the standing orders ---")


def lead_tasks(rows):
    return [(k, json.loads(a)) for k, a in rows
            if L.is_lead_task(k, json.loads(a))]


async def cycle(pr_code: str):
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == pr_code))).scalar_one()
        n = await run_once(s, pr)
        rows = (await s.execute(select(AgentTask.kind, AgentTask.args).where(
            AgentTask.project_id == pr.id,
            AgentTask.status == "queued"))).all()
        # Everything that was queued is now "run": the next cycle sees
        # it as tasked, exactly as it would after a Ghost reported.
        await s.execute(update(AgentTask).where(
            AgentTask.project_id == pr.id,
            AgentTask.status == "queued").values(status="done"))
        await s.commit()
        return n, rows


async def e2e():
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "LEAD"))).scalar_one()
        s.add(Agent(project_id=pr.id, name="lead-ghost", status="online",
                    callback_key_hash="y" * 64))
        await s.commit()
    call("/api/projects/LEAD", "PATCH",
         {"auto_web": "gobuster", "auto_amass": True}, token=admin)

    n, rows = await cycle("LEAD")
    base = [(k, json.loads(a)) for k, a in rows]
    check("the first cycle is the base sweep: no lead re-runs yet",
          any(k == "gobuster" for k, _ in base) and not lead_tasks(rows), n)

    n, rows = await cycle("LEAD")
    lt = lead_tasks(rows)
    check("the next cycle re-runs the swept origin with the accepted words only",
          len(lt) == 1 and lt[0][0] == "gobuster"
          and lt[0][1]["lead_words"] == ["codename", "fms-api"]
          and lt[0][1]["lead_words_only"] is True
          and lt[0][1]["targets"] == ["https://www.acme.example/"], lt)
    check("a proposed name label is not used",
          not any(k == "amass" for k, _ in lt), lt)
    check("and it is counted under its own policy", n.get("leads") == 1, n)

    n, rows = await cycle("LEAD")
    check("with nothing new learned, nothing is re-run", not lead_tasks(rows), n)

    call(f"/api/leads/{label_id}?project=LEAD", "PATCH", {"status": "accepted"},
         token=admin)
    call("/api/leads?project=LEAD", "POST",
         {"kind": "path_word", "values": ["new-one"]}, token=admin)
    st, j = call("/api/leads?project=LEAD", "POST",
                 {"kind": "path_word", "values": ["nope-word"], "propose": True},
                 token=admin)
    call(f"/api/leads/{j['created'][0]['id']}?project=LEAD", "PATCH",
         {"status": "rejected"}, token=admin)
    n, rows = await cycle("LEAD")
    lt = dict(lead_tasks(rows))
    check("a new word is sent alone, never the words already sent",
          lt.get("gobuster", {}).get("lead_words") == ["new-one"], lt)
    check("a rejected word is never sent",
          "nope-word" not in json.dumps(lt), lt)
    check("an accepted name label is tried under the enumerated zone",
          lt.get("amass", {}).get("brute_words") == ["staging"]
          and lt.get("amass", {}).get("brute_only") is True
          and lt.get("amass", {}).get("domain") == "acme.example", lt)

    call("/api/leads?project=LEAD", "POST",
         {"kind": "root", "values": ["somebody-else.example"]}, token=admin)
    n, rows = await cycle("LEAD")
    check("a root lead outside the scope is never enumerated",
          not any("somebody-else" in a for _, a in rows), rows)

    call("/api/projects/LEAD", "PATCH", {"leads_auto_accept": True}, token=admin)
    st, j = call("/api/leads?project=LEAD", "POST",
                 {"kind": "term", "values": ["Project Falcon"], "propose": True},
                 token=admin)
    check("with auto-accept on, a suggestion is accepted",
          j["created"][0]["status"] == "accepted", str(j)[:200])
    st, pr_out = call("/api/projects/LEAD", token=admin)
    check("the switch reads back", pr_out.get("leads_auto_accept") is True,
          pr_out.get("leads_auto_accept"))

    # The backlog cap. A new zone is owed amass, and would be queued --
    # unless the project is already holding AUTO_BACKLOG_CAP of them.
    from app.automation import AUTO_BACKLOG_CAP
    call("/api/leads?project=LEAD", "POST",
         {"kind": "root", "values": ["capped.acme.example"]}, token=admin)
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "LEAD"))).scalar_one()
        s.add_all([AgentTask(project_id=pr.id, kind="amass", status="queued",
                             args=json.dumps({"domain": f"b{i}.acme.example"}))
                   for i in range(AUTO_BACKLOG_CAP)])
        await s.commit()
        n = await run_once(s, pr)
        fresh = (await s.execute(select(AgentTask.id).where(
            AgentTask.project_id == pr.id, AgentTask.kind == "amass",
            AgentTask.args.like('%capped.acme.example%')))).all()
    check(f"no new amass while {AUTO_BACKLOG_CAP} are already queued",
          not fresh and not n.get("auto_amass"), n)
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == "LEAD"))).scalar_one()
        one = (await s.execute(select(AgentTask).where(
            AgentTask.project_id == pr.id, AgentTask.kind == "amass",
            AgentTask.status == "queued").limit(1))).scalar_one()
        one.status = "done"
        await s.commit()
        n = await run_once(s, pr)
        fresh = (await s.execute(select(AgentTask.id).where(
            AgentTask.project_id == pr.id, AgentTask.kind == "amass",
            AgentTask.args.like('%capped.acme.example%')))).all()
    check("...and it is topped back up as the backlog drains",
          len(fresh) == 1 and n.get("auto_amass") == 1, n)


asyncio.run(e2e())

print("\n--- an old Ghost is not handed a lead re-run ---")
lead = AgentTask(kind="gobuster", args=json.dumps(
    {"targets": ["https://a/"], "lead_words": ["x"], "lead_words_only": True}))
plain = AgentTask(kind="gobuster", args=json.dumps({"targets": ["https://a/"]}))
old, new, dev = (Agent(version="0.4.15"), Agent(version="0.4.19"),
                 Agent(version="dev"))
check("an older build is held back from it", _too_old(old, lead))
check("a current build takes it", not _too_old(new, lead))
check("a hand-built one is trusted", not _too_old(dev, lead))
check("an ordinary task is unaffected", not _too_old(old, plain))
check("versions compare as numbers", L.version_ok("0.4.100") and
      not L.version_ok("0.3.99") and L.version_ok("v1.0.0"))

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
