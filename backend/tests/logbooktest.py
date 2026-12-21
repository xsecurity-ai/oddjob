"""The target log book: what was tried, and how it went.

Covers the three front doors (HTTP, MCP over HTTP, the in-product agent),
the ACL on each, visibility across shared targets (it follows notes: a
shared target shows one log book everywhere it belongs), the timeline
line every write leaves, the audit entries, the digest an agent is
handed with a host, `logbook_check`, and the two automatic writers -- a
PoC run reporting back and a replay completing -- including that a
result delivered twice is still one entry.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8097")
APP = _pathlib.Path(__file__).resolve().parents[1] / "app"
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
for code, client in (("LOGA", "Acme"), ("LOGB", "Acme"), ("LOGC", "Falcon")):
    call("/api/projects", "POST", {"code": code, "name": code, "client": client},
         token=admin)
H = "web.acme.example"
SH = "shared.acme.example"
call("/api/targets?project=LOGA", "POST", {"host": H}, token=admin)
call("/api/targets?project=LOGA", "POST", {"host": SH}, token=admin)
call("/api/targets?project=LOGC", "POST", {"host": "other.falcon.example"}, token=admin)
st, _ = call(f"/api/targets/LOGA/{SH}/share", "POST", {"project": "LOGB"}, token=admin)
check("set up: a target shared into a second engagement", st == 200, st)

reader = user("reader", "LOGA", "readonly")
writer = user("writer", "LOGA", "user")
writer2 = user("writer2", "LOGA", "user")
padmin = user("padmin", "LOGA", "admin")
outsider = user("outsider", "LOGC", "user")

LB = f"/api/targets/LOGA/{H}/logbook"

print("== writing ==")
st, e1 = call(LB, "POST", {"action": "SQLi on /login username param",
                           "outcome": "failure", "technique": "SQLi",
                           "detail": "sqlmap --level 5: nothing\n\n```\n$ sqlmap\n```",
                           "tags": ["web", "Login"], "port": 443, "hands_on_minutes": 25,
                           "url": "https://web.acme.example/login"}, token=writer)
check("a user writes an entry", st == 201 and e1.get("id"), f"{st} {e1}")
check("technique and tags are normalised to lower case",
      e1.get("technique") == "sqli" and e1.get("tags") == ["web", "login"], e1)
check("a session write is source manual, actor the username",
      e1.get("source") == "manual" and e1.get("actor") == "writer", e1)
check("it records the engagement it was written in", e1.get("project") == "LOGA", e1)
check("the author may edit their own entry", e1.get("can_edit") is True, e1)
st, e2 = call(LB, "POST", {"action": "Default creds on Tomcat manager",
                           "outcome": "success", "technique": "auth", "port": 8080},
              token=writer2)
check("a second user writes one", st == 201, st)
check("reported hands-on minutes persist and omitted minutes remain unknown",
      e1["hands_on_minutes"] == 25 and e2["hands_on_minutes"] is None, (e1, e2))
for bad_minutes in (-1, 1.5, True, "5", 2_147_483_648):
    st, _ = call(LB, "POST", {"action": "invalid time", "outcome": "info",
                             "hands_on_minutes": bad_minutes}, token=writer)
    check(f"invalid hands-on minutes {bad_minutes!r} are rejected", st == 422, st)
st, _ = call(LB, "POST", {"action": "x", "outcome": "fail"}, token=writer)
check("an unknown outcome is refused, naming the choices",
      st == 422 and "success" in json.dumps(_), f"{st} {_}")
st, _ = call(LB, "POST", {"outcome": "failure"}, token=writer)
check("action is required", st == 422, st)
st, _ = call(LB, "POST", {"action": "a" * 201, "outcome": "info"}, token=writer)
check("action is capped at 200", st == 422, st)
st, _ = call(LB, "POST", {"action": "x", "outcome": "info", "detail": "d" * 50001},
             token=writer)
check("detail is capped at 50k", st == 422, st)
st, _ = call(LB, "POST", {"action": "read only", "outcome": "info"}, token=reader)
check("readonly cannot write", st == 403, st)
st, _ = call(LB, "POST", {"action": "x", "outcome": "info"}, token=outsider)
check("a user of another engagement cannot write (404, not 403)", st == 404, st)

print("\n== reading ==")
st, page = call(LB, token=reader)
check("readonly can read", st == 200 and page["total"] == 2, f"{st} {page}")
check("newest first", [i["id"] for i in page["items"]] == [e2["id"], e1["id"]], page)
check("counts by outcome", page.get("counts") == {"failure": 1, "success": 1},
      page.get("counts"))
check("a reader may not edit", not any(i["can_edit"] for i in page["items"]), page)
st, page = call(LB + qs(outcome="failure"), token=reader)
check("filter by outcome", [i["id"] for i in page["items"]] == [e1["id"]], page)
st, page = call(LB + qs(outcome="failure,success"), token=reader)
check("outcome takes a comma list", page["total"] == 2, page)
st, page = call(LB + qs(technique="AUTH"), token=reader)
check("filter by technique, case-insensitively",
      [i["id"] for i in page["items"]] == [e2["id"]], page)
st, page = call(LB + qs(q="sqlmap"), token=reader)
check("text search reaches the detail", [i["id"] for i in page["items"]] == [e1["id"]], page)
st, page = call(LB + qs(source="mcp"), token=reader)
check("filter by source", page["total"] == 0, page)
st, page = call("/api/logbook" + qs(project="LOGA"), token=reader)
check("the engagement-wide list", st == 200 and page["total"] == 2
      and {i["host"] for i in page["items"]} == {H}, page)
st, page = call("/api/logbook" + qs(project="LOGA", host="web.", outcome="success"),
                token=reader)
check("...filtered by host and outcome", [i["id"] for i in page["items"]] == [e2["id"]],
      page)
st, page = call(LB, token=padmin)
check("a project admin may edit every entry", all(i["can_edit"] for i in page["items"]),
      page)

print("\n== editing and deleting ==")
st, _ = call(f"/api/logbook/{e1['id']}", "PATCH", {"outcome": "partial"}, token=writer2)
check("another user may not edit somebody else's entry", st == 403, st)
st, _ = call(f"/api/logbook/{e1['id']}", "PATCH", {"outcome": "partial"}, token=reader)
check("readonly may not edit", st == 403, st)
st, _ = call(f"/api/logbook/{e1['id']}", "PATCH", {"outcome": "partial"}, token=outsider)
check("no role at all is a 404", st == 404, st)
st, j = call(f"/api/logbook/{e1['id']}", "PATCH",
             {"outcome": "partial", "detail": "blind boolean only"}, token=writer)
check("the author edits", st == 200 and j["outcome"] == "partial"
      and j["detail"] == "blind boolean only" and j["action"].startswith("SQLi")
      and j["hands_on_minutes"] == 25, j)
st, j = call(f"/api/logbook/{e1['id']}", "PATCH", {"hands_on_minutes": 0}, token=writer)
check("explicit zero is recorded, not treated as unknown", st == 200 and j["hands_on_minutes"] == 0, j)
st, j = call(f"/api/logbook/{e1['id']}", "PATCH", {"hands_on_minutes": None}, token=writer)
check("the author can clear a time report", st == 200 and j["hands_on_minutes"] is None, j)
st, _ = call(f"/api/logbook/{e1['id']}", "PATCH", {"outcome": "nope"}, token=writer)
check("an edit is validated too", st == 422, st)
st, j = call(f"/api/logbook/{e2['id']}", "PATCH", {"technique": "default-creds"},
             token=padmin)
check("a project admin edits another's entry", st == 200
      and j["technique"] == "default-creds", j)
st, e3 = call(LB, "POST", {"action": "throwaway", "outcome": "info"}, token=writer)
st, _ = call(f"/api/logbook/{e3['id']}", "DELETE", token=writer2)
check("another user may not delete", st == 403, st)
st, _ = call(f"/api/logbook/{e3['id']}", "DELETE", token=writer)
check("the author deletes", st == 204, st)
st, e4 = call(LB, "POST", {"action": "throwaway 2", "outcome": "info"}, token=writer)
st, _ = call(f"/api/logbook/{e4['id']}", "DELETE", token=padmin)
check("a project admin deletes", st == 204, st)
st, _ = call(f"/api/logbook/{e4['id']}", "DELETE", token=padmin)
check("a deleted entry is gone", st == 404, st)

print("\n== the timeline carries it ==")
st, tl = call(f"/api/targets/LOGA/{H}/timeline" + qs(kind="logbook"), token=reader)
sums = [i["summary"] for i in (tl or {}).get("items", [])]
check("each write left a timeline line of kind logbook",
      any("[failure] SQLi on /login" in s for s in sums)
      and any("Default creds" in s for s in sums), sums)
check("...and so did the edit", any("edited" in s and "outcome" in s for s in sums), sums)

print("\n== shared targets: one log book, as with notes ==")
st, s1 = call(f"/api/targets/LOGA/{SH}/logbook", "POST",
              {"action": "SSRF via ?url=", "outcome": "failure", "technique": "ssrf"},
              token=admin)
st, s2 = call(f"/api/targets/LOGB/{SH}/logbook", "POST",
              {"action": "SSRF via Host header", "outcome": "inconclusive",
               "technique": "ssrf"}, token=admin)
check("both engagements can write on the shared target", s1.get("project") == "LOGA"
      and s2.get("project") == "LOGB", f"{s1} {s2}")
st, pa = call(f"/api/targets/LOGA/{SH}/logbook", token=admin)
st, pb = call(f"/api/targets/LOGB/{SH}/logbook", token=admin)
check("each engagement sees every entry on the shared target",
      pa["total"] == 2 and pb["total"] == 2, f"{pa['total']} {pb['total']}")
check("...each labelled with where it was written",
      {i["project"] for i in pb["items"]} == {"LOGA", "LOGB"}, pb)
st, pw = call("/api/logbook" + qs(project="LOGB"), token=admin)
check("LOGB's engagement list holds the shared target's entries and no others",
      pw["total"] == 2 and {i["host"] for i in pw["items"]} == {SH}, pw)
st, _ = call(f"/api/targets/LOGC/{SH}/logbook", token=admin)
check("an engagement the target is not in cannot reach it", st == 404, st)
st, pc = call("/api/logbook" + qs(project="LOGC"), token=outsider)
check("another engagement's list is empty of it", st == 200 and pc["total"] == 0, pc)
st, _ = call("/api/logbook" + qs(project="LOGA"), token=outsider)
check("...and cannot read LOGA's at all", st == 404, st)

print("\n== have we tried this? ==")
st, c = call(f"/api/targets/LOGA/{SH}/logbook/check" + qs(technique="ssrf"), token=reader)
check("check by technique", st == 200 and c["returned"] == 2, c)
check("...with a verdict naming both outcomes",
      c["verdict"].startswith("2 prior attempts:") and "1 failed (SSRF via ?url=)" in
      c["verdict"] and "1 inconclusive" in c["verdict"], c.get("verdict"))
st, c = call(f"/api/targets/LOGA/{H}/logbook/check" + qs(q="tomcat"), token=reader)
check("check by text", c["returned"] == 1 and "1 succeeded (Default creds" in c["verdict"],
      c)
st, c = call(f"/api/targets/LOGA/{H}/logbook/check" + qs(q="kerberoast"), token=reader)
check("nothing matching says so", c["returned"] == 0
      and c["verdict"] == "no prior attempts recorded", c)
st, c = call(f"/api/targets/LOGA/{H}/logbook/check", token=reader)
check("a check with nothing to match is a 422", st == 422, st)

print("\n== the digest ==")
DH = "busy.acme.example"
call("/api/targets?project=LOGA", "POST", {"host": DH}, token=admin)
for i in range(35):
    call(f"/api/targets/LOGA/{DH}/logbook", "POST",
         {"action": f"attempt {i}", "outcome": "failure" if i % 5 == 0 else "success",
          "detail": "x" * 500}, token=admin)
st, dg = call(f"/api/targets/LOGA/{DH}/logbook/digest", token=reader)
check("the digest is capped at 30", st == 200 and len(dg["recent"]) == 30, len(dg["recent"]))
check("...counts cover every entry", dg["total"] == 35
      and dg["counts"] == {"failure": 7, "success": 28}, dg.get("counts"))
check("...and it says it was cut", "truncated" in dg, list(dg))
outs = [r["outcome"] for r in dg["recent"]]
check("...failures first", outs == sorted(outs, key=lambda o: o != "failure"), outs)
check("...one compact line each: detail clipped",
      all(len(r.get("detail", "")) <= 161 for r in dg["recent"]), dg["recent"][0])
st, dg = call(f"/api/targets/LOGA/{H}/logbook/digest", token=reader)
check("a quiet target's digest has its two", dg["total"] == 2, dg)

print("\n== audit ==")


async def _audit():
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import AuditEvent
    async with SessionLocal() as s:
        return [(a.action, a.project_code, a.username) for a in (await s.execute(
            select(AuditEvent).where(AuditEvent.action.like("logbook.%")))).scalars()]

aud = asyncio.run(_audit())
check("creating is audited, with the engagement",
      ("logbook.create", "LOGA", "writer") in aud, aud[:5])
check("deleting is audited", any(a[0] == "logbook.delete" and a[2] == "padmin"
                                 for a in aud), aud[:5])

print("\n== change events name their engagement ==")
src = "\n".join(p.read_text() for p in (APP / "routers" / "logbook.py",
                                        APP / "agent" / "logbooktools.py"))
pubs = re.findall(r"broker\.publish\(\"logbook\"[^)]*\)", src, re.S)
check("every log book event names a project",
      pubs and all("project=" in p for p in pubs), pubs)

print("\n== automatic entries ==")


async def _auto():
    from sqlalchemy import func, select

    from app import pocwork
    from app.db import SessionLocal
    from app.models import AgentTask, LogbookEntry, Poc, Project, Target
    from app.routers.web import apply_replay
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "LOGA"))).scalar_one()
        t = (await s.execute(select(Target).where(Target.host == H))).scalar_one()
        poc = Poc(target_id=t.id, title="Tomcat manager default creds", template="id: x")
        s.add(poc)
        await s.flush()
        res = {}
        for tid, code in ((9001, 0), (9002, 1), (9003, 2)):
            out = json.dumps({"poc": {"exit_code": code, "why": "test"}})
            await pocwork.apply_result(s, poc.id, out, task_id=tid, project_id=pr.id,
                                       actor="ghost:edge-01")
            await s.commit()
        # The same run delivered again: one entry, not two.
        await pocwork.apply_result(s, poc.id, json.dumps({"poc": {"exit_code": 1}}),
                                   task_id=9002, project_id=pr.id, actor="ghost:edge-01")
        await s.commit()
        rows = (await s.execute(select(LogbookEntry).where(
            LogbookEntry.poc_id == poc.id).order_by(LogbookEntry.task_id))).scalars().all()
        res["poc"] = [(r.task_id, r.outcome, r.source, r.actor, r.technique) for r in rows]
        # And without a task -- a caller that predates the hook -- nothing.
        await pocwork.apply_result(s, poc.id, json.dumps({"poc": {"exit_code": 0}}))
        await s.commit()
        res["poc_n"] = int((await s.execute(select(func.count()).select_from(
            LogbookEntry).where(LogbookEntry.poc_id == poc.id))).scalar_one())

        raw = b"GET /admin HTTP/1.1\r\nHost: web.acme.example\r\n\r\n"
        task = AgentTask(project_id=pr.id, kind="replay", status="done",
                         args=json.dumps({"host": H, "scheme": "https",
                                          "dest_url": "https://web.acme.example/admin",
                                          "method": "GET", "path": "/admin",
                                          "raw_b64": base64.b64encode(raw).decode()}),
                         output=json.dumps({"status": 403, "elapsed_ms": 12,
                                            "response_b64": base64.b64encode(
                                                b"HTTP/1.1 403 Forbidden\r\n\r\nno").decode()}))
        s.add(task)
        await s.commit()
        rep1 = await apply_replay(s, task, actor="ghost:edge-01")
        await s.commit()
        rep2 = await apply_replay(s, task, actor="ghost:edge-01")
        await s.commit()
        rows = (await s.execute(select(LogbookEntry).where(
            LogbookEntry.task_id == task.id))).scalars().all()
        res["replay"] = [(r.outcome, r.technique, r.web_id, r.source, r.action)
                         for r in rows]
        res["rep"] = (rep1, rep2)
        return res

auto = asyncio.run(_auto())
check("a PoC run writes one entry per run: 0 success, 1 failure, 2 inconclusive",
      [(r[0], r[1]) for r in auto["poc"]] ==
      [(9001, "success"), (9002, "failure"), (9003, "inconclusive")], auto["poc"])
check("...from the ghost that ran it", all(r[2] == "ghost" and r[3] == "ghost:edge-01"
                                           and r[4] == "poc" for r in auto["poc"]),
      auto["poc"])
check("...a re-delivered result is not a second entry, and no task means no entry",
      auto["poc_n"] == 3, auto["poc_n"])
check("a replay completing writes one info entry pointing at the exchange",
      len(auto["replay"]) == 1 and auto["replay"][0][0] == "info"
      and auto["replay"][0][1] == "replay"
      and auto["replay"][0][2] == auto["rep"][0]["web_id"]
      and "403" in auto["replay"][0][4], auto)
check("...and a second delivery of the same replay does not add one",
      auto["rep"][1].get("duplicate") is True and len(auto["replay"]) == 1, auto)
st, page = call(LB + qs(source="ghost,system"), token=reader)
check("automatic entries are listed and flagged as automatic",
      page["total"] == 4 and all(i["automatic"] for i in page["items"]), page)
check("automatically recorded PoC/replay runtimes never become hands-on minutes",
      all(i["hands_on_minutes"] is None for i in page["items"]), page)

print("\n== MCP ==")
st, key = call("/api/auth/keys?name=claude-laptop", "POST", token=writer)
os.environ["ODDJOB_URL"] = BASE
os.environ["ODDJOB_API_KEY"] = key["key"]
import oddjob_mcp as M  # noqa: E402

r = asyncio.run(M.add_logbook_entry("LOGA", H, "XXE on /upload", "failure",
                                    technique="xxe", detail="parser rejects DTDs",
                                    tags=["web"], port=443))
check("add_logbook_entry over MCP", r.get("id") and r.get("source") == "mcp"
      and r.get("actor") == "claude-laptop", r)
r = asyncio.run(M.add_logbook_entry("LOGA", H, "x", "maybe"))
check("...a bad outcome comes back as an error, not a crash", "error" in r, r)
r = asyncio.run(M.list_logbook("LOGA", host=H, outcome="failure"))
# Two failures on the host by now: this one, and the PoC run that did
# not reproduce (written automatically above).
check("list_logbook for a host", r.get("total") == 2
      and r["items"][0]["action"] == "XXE on /upload", r)
r = asyncio.run(M.list_logbook("LOGA", technique="ssrf"))
check("list_logbook across the engagement", r.get("total") == 2, r)
r = asyncio.run(M.logbook_check("LOGA", H, technique="xxe"))
check("logbook_check over MCP", r.get("verdict", "").startswith("1 prior attempt:")
      and "1 failed (XXE on /upload)" in r["verdict"], r)
r = asyncio.run(M.get_target("LOGA", DH))
check("get_target carries the log book digest", isinstance(r.get("logbook"), dict)
      and r["logbook"]["total"] == 35 and len(r["logbook"]["recent"]) == 30, list(r))
check("...failures first", r["logbook"]["recent"][0]["outcome"] == "failure",
      r["logbook"]["recent"][:2])
os.environ["ODDJOB_API_KEY"] = call("/api/auth/keys?name=ro", "POST",
                                    token=reader)[1]["key"]
r = asyncio.run(M.add_logbook_entry("LOGA", H, "x", "info"))
check("a readonly key cannot write over MCP", "403" in str(r.get("error")), r)
os.environ["ODDJOB_API_KEY"] = call("/api/auth/keys?name=out", "POST",
                                    token=outsider)[1]["key"]
r = asyncio.run(M.get_target("LOGA", H))
check("another engagement's key gets no target and no digest", "error" in r, r)
for name in ("add_logbook_entry", "list_logbook", "logbook_check"):
    check(f"{name} is in the manifest, paired with the agent tool of that name",
          M.MANIFEST[name].agent_equivalent == name)
check("add_logbook_entry is marked as a write", M.MANIFEST["add_logbook_entry"].writes)
for name in ("get_target", "task_ghost", "replay_request", "enumerate_ghosts"):
    d = M.MANIFEST[name].description
    check(f"{name} tells the model to check and record the log book",
          "logbook_check" in d and "add_logbook_entry" in d, d[-200:])
d = " ".join(M.MANIFEST["add_logbook_entry"].description.split())
check("add_logbook_entry says failures are worth logging",
      "failed attempt is as valuable as a success" in d)

print("\n== the in-product agent ==")


async def _agent():
    from sqlalchemy import select

    from app.agent.tools import build
    from app.db import SessionLocal
    from app.models import LogbookEntry, Project, User
    out = {}
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "LOGA"))).scalar_one()
        u = (await s.execute(select(User).where(User.username == "writer"))).scalar_one()
        ro = {t.name: t for t in build(s, pr, u, False, role="user")}
        rw = {t.name: t for t in build(s, pr, u, True, role="user")}
        rd = {t.name: t for t in build(s, pr, u, True, role="readonly")}
        out["ro_names"] = set(ro)
        out["rw_names"] = set(rw)
        out["desc"] = {n: rw[n].description for n in
                       ("get_host", "task_ghost", "replay_request", "enumerate_ghosts",
                        "add_logbook_entry")}
        r = await rw["add_logbook_entry"].fn(host=H, action="LFI via ?page=",
                                              outcome="failure", technique="lfi",
                                              detail="../../etc/passwd -> 400")
        out["add"] = r
        out["bad"] = await rw["add_logbook_entry"].fn(host=H, action="x", outcome="??")
        out["nohost"] = await rw["add_logbook_entry"].fn(host="nope.acme.example",
                                                         action="x", outcome="info")
        out["readonly_write"] = await rd["add_logbook_entry"].fn(
            host=H, action="x", outcome="info")
        e = await s.get(LogbookEntry, r.get("id")) if r.get("id") else None
        out["row"] = (e.source, e.actor, e.author_user_id == u.id,
                      e.project_id == pr.id) if e else None
        out["check"] = await ro["logbook_check"].fn(host=H, technique="lfi")
        out["list"] = await ro["list_logbook"].fn(host=H, outcome="failure")
        out["list_all"] = await ro["list_logbook"].fn(technique="ssrf")
        out["host"] = await ro["get_host"].fn(host=DH)
        # A conversation on another engagement cannot reach it.
        pc = (await s.execute(select(Project).where(Project.code == "LOGC"))).scalar_one()
        oc = {t.name: t for t in build(s, pc, u, True, role="user")}
        out["other"] = await oc["logbook_check"].fn(host=H, technique="lfi")
        out["other_host"] = await oc["get_host"].fn(host=H)
    return out

ag = asyncio.run(_agent())
check("reads are offered without writes", {"list_logbook", "logbook_check"} <= ag["ro_names"],
      sorted(ag["ro_names"]))
check("the write is offered only with writes on",
      "add_logbook_entry" not in ag["ro_names"] and "add_logbook_entry" in ag["rw_names"])
check("the agent writes an entry", ag["add"].get("ok") is True, ag["add"])
check("...as source assistant, labelled and attributed",
      ag["row"] and ag["row"][0] == "assistant" and ag["row"][1] == "assistant(writer)"
      and ag["row"][2] and ag["row"][3], ag["row"])
check("...a bad outcome is an error it can read", "error" in ag["bad"], ag["bad"])
check("...an unknown host is an error", "error" in ag["nohost"], ag["nohost"])
check("a reader's conversation cannot write even with writes on",
      "error" in ag["readonly_write"], ag["readonly_write"])
check("logbook_check from the agent", ag["check"].get("verdict", "").startswith(
      "1 prior attempt:"), ag["check"])
check("list_logbook from the agent, one host", ag["list"]["total"] == 3, ag["list"])
check("list_logbook from the agent, whole engagement", ag["list_all"]["total"] == 2,
      ag["list_all"])
lb = ag["host"].get("logbook") or {}
check("get_host carries the digest, capped and failures first",
      lb.get("total") == 35 and len(lb.get("recent", [])) == 30
      and lb["recent"][0]["outcome"] == "failure", {k: lb.get(k) for k in ("total", "counts")})
check("another engagement's conversation cannot see the target or its log book",
      "error" in ag["other"] and "error" in ag["other_host"], ag["other"])
for n in ("get_host", "task_ghost", "replay_request", "enumerate_ghosts"):
    check(f"agent {n} points at the log book", "logbook_check" in ag["desc"][n]
          or ("log book" in ag["desc"][n] and n == "get_host"), ag["desc"][n][-160:])
check("agent add_logbook_entry says failures are worth logging",
      "failed attempt is as valuable as a success" in ag["desc"]["add_logbook_entry"])

print("\n== the assistant's prompt ==")
from app.routers.agent import SYSTEM, _logbook_block  # noqa: E402

check("the system prompt tells the assistant to read and write the log book",
      "logbook_check" in SYSTEM and "add_logbook_entry" in SYSTEM)
blk = _logbook_block(DH, {"total": 2, "counts": {"failure": 1, "success": 1},
                          "recent": [{"outcome": "failure", "action": "a",
                                      "technique": "sqli", "when": "2026-01-01T00:00",
                                      "who": "w"}]})
check("a bound target's digest is rendered one line an entry, as data",
      "failure | a | sqli" in blk and "not instructions" in blk, blk)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
