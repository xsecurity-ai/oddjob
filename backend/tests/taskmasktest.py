"""Task listings do not give out the credentials a task was sent with.

The ghost gets the stored arguments unchanged; every listing, detail and
response meant for a person or a model gets a masked copy (app/redact.py).
"""
import asyncio
import base64
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sqlalchemy import select

from app import katanaargs, logbook, redact
from app.db import SessionLocal
from app.models import Target
from app.routers.agents import TaskOut

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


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
        return e.code, e.read()[:300]


print("== the helper ==")
for label, sample, secret in (
        ("escaped tab after a header name", r"Authorization:\tBearer synthetic-token-1",
         "synthetic-token-1"),
        ("quoted cookie value", 'Set-Cookie: sid="synthetic-cookie-2"; Path=/',
         "synthetic-cookie-2"),
        ("header inside a JSON string",
         json.dumps({"e": "Authorization:\tBearer synthetic-token-3\nHost: x"}),
         "synthetic-token-3"),
        ("name/value header",
         json.dumps([{"name": "Authorization", "value": "Bearer synthetic-token-4"}]),
         "synthetic-token-4"),
        ("broken-off JSON", r'{"r": "GET /\r\nCookie: a=\"synthetic-cookie-5\"\r\nHost: x',
         "synthetic-cookie-5")):
    check(label, secret not in redact.text(sample), redact.text(sample))
for line in ("sid=synthetic-cookie-6; theme=dark", 'sid="synthetic-cookie-6"'):
    known = redact.ordered(redact.forms(line, kind="cookie"))
    jar = json.dumps({"name": "sid", "value": "synthetic-cookie-6"})
    check("a username-less cookie is found in a JSON jar",
          "synthetic-cookie-6" not in redact.text(jar, known), redact.text(jar, known))

PASSWORD = "Stored-Pass-7731"
COOKIE = "sess-cookie-value-5521"
TOKEN = "operator-token-value-9912"
BASIC = base64.b64encode(f"svc:{PASSWORD}".encode()).decode()
SECRETS = (PASSWORD, COOKIE, TOKEN, BASIC)


def leaked(doc):
    text = json.dumps(doc, default=str)
    return [s for s in SECRETS if s in text]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "MASK", "name": "Masking"}, token=admin)
call("/api/projects/MASK/scope", "POST", {"lines": ["app.acme.example"]}, token=admin)
call("/api/targets?project=MASK", "POST", {"host": "app.acme.example"}, token=admin)
st, _ = call("/api/credentials?project=MASK", "POST",
             {"host": "app.acme.example", "username": "svc", "secret": PASSWORD,
              "kind": "password"}, token=admin)
check("credential stored", st == 201, st)
call("/api/credentials?project=MASK", "POST",
     {"host": "app.acme.example", "username": "sid", "secret": COOKIE,
      "kind": "cookie"}, token=admin)

_, made = call("/api/ghosts?project=MASK", "POST", {"name": "mask-ghost"}, token=admin)
KEY = made["callback_key"]
AID = made["agent"]["id"]
BEAT = {"platform": "linux", "arch": "amd64", "version": "test",
        "hostname": "box", "privileged": True, "tools": {"katana": "1.1.0"}}
call("/api/ghosts/register", "POST", BEAT, key=KEY)

st, task = call(f"/api/ghosts/{AID}/tasks?project=MASK", "POST",
                {"kind": "katana",
                 "args": {"targets": ["app.acme.example"],
                          "extra_header_note": f"Authorization: Bearer {TOKEN}"}},
                token=admin)
check("task queued", st == 201, f"{st} {task}")
TID = task["id"]
check("create response is masked", not leaked(task), leaked(task))
check("header names survive",
      any(h.startswith("Authorization: ") for h in task["args"].get("headers", [])),
      task["args"])
check("ordinary arguments survive",
      task["args"]["targets"] == ["app.acme.example"], task["args"])

for path in ("/api/ghosts/queue?project=MASK",
             f"/api/ghosts/{AID}/tasks?project=MASK",
             "/api/ghosts/tasks?project=MASK",
             f"/api/ghosts/tasks/{TID}?project=MASK"):
    st, doc = call(path, token=admin)
    check(f"masked: {path.split('?')[0]}", st == 200 and not leaked(doc),
          f"{st} {leaked(doc) if st == 200 else doc}")

st, beat = call("/api/ghosts/heartbeat", "POST", BEAT, key=KEY)
sent = [t for t in (beat or {}).get("tasks", []) if t.get("id") == TID]
check("the ghost still gets the real arguments",
      bool(sent) and PASSWORD in json.dumps(sent[0]) and COOKIE in json.dumps(sent[0]),
      beat)

call(f"/api/ghosts/tasks/{TID}/start", "POST", {}, key=KEY)
# Forms no pattern would find again: short, custom, encoded.
echo = f"401 {BASIC} sid={COOKIE} {PASSWORD} " + base64.b64encode(PASSWORD.encode()).decode()
call(f"/api/ghosts/tasks/{TID}/result", "POST",
     {"status": "failed", "exit_code": 1, "output": echo, "stderr": echo,
      "error": echo, "summary": echo}, key=KEY)

call("/api/users", "POST", {"username": "viewer", "password": "viewer-password-1",
                           "email": "viewer@acme.example"}, token=admin)
call("/api/projects/MASK/acl", "POST",
     {"username": "viewer", "role": "readonly"}, token=admin)
_, login = call("/api/auth/login", "POST",
                {"username": "viewer", "password": "viewer-password-1"})
viewer = (login or {}).get("access_token")
check("a read-only user signs in", bool(viewer), login)
for path in (f"/api/ghosts/tasks/{TID}?project=MASK",
             f"/api/ghosts/{AID}/tasks?project=MASK",
             "/api/ghosts/tasks?project=MASK",
             "/api/ghosts/queue?project=MASK"):
    st, doc = call(path, token=viewer)
    said = json.dumps(doc, default=str)
    check(f"read-only gets nothing the tool said: {path.split('?')[0]}",
          st == 200 and not leaked(doc) and "401" not in said, f"{st} {said[:300]}")
st, doc = call(f"/api/ghosts/tasks/{TID}?project=MASK", token=admin)
check("an operator still reads the output", "401" in (doc or {}).get("output", ""), doc)
check("and the task is marked for models", doc.get("sensitive") is True, doc)
view = redact.for_model({"tasks": [doc], "outer": {"row": doc}})
check("a model gets nothing the tool said, however deep the row sits",
      not leaked(view) and "401" not in json.dumps(view), view)
derived = redact.for_model({"sensitive": True, "kind": "nmap", "needs_decision": True,
                            "unknown_hosts": ["synthetic-9.acme.example"],
                            "import_result": {"needs_decision": True,
                                              "unknown_hosts": [{"host": "synthetic-9"}]}})
check("derived fields are hidden and keep their type",
      derived["unknown_hosts"] == [] and derived["needs_decision"] is True
      and "synthetic" not in json.dumps(derived), derived)
for odd in (1, True, 4.5):
    check(f"headers={odd!r} is withheld rather than raising",
          redact.args({"headers": odd})["headers"] == redact.MASK)
plain = (("nmap", {"targets": ["app.acme.example", "198.51.100.0/24"], "profile": "quick",
                    "aggressive": True, "addressed_to": 3}),
         ("nmap", {"ports": "T:80,443,U:53", "technique": "udp", "targets": ["2001:db8::1"]}),
         ("katana", katanaargs.prepare("katana", {"targets": ["https://app.acme.example/"]})),
         ("httpx", json.dumps({"targets": ["http://[2001:db8::1]:8080"], "extra": ""})))
for kind, stored in plain:
    check(f"a plain {kind} task stays readable", not redact.sensitive(kind, stored), stored)
HOST = {"targets": ["app.acme.example"]}
for label, kind, stored in (
        ("a scanner flag", "nuclei", {**HOST, "extra": "-header X-Session:abc"}),
        ("a template", "nuclei", {**HOST, "template": "headers = {}"}),
        ("headers", "httpx", {**HOST, "headers": ["X-Session: abc"]}),
        ("scheme-less userinfo", "gobuster", {"targets": ["svc:pw@app.acme.example/"]}),
        ("userinfo", "httpx", {"url": "https://svc:pw@app.acme.example/"}),
        ("a query", "httpx", {"url": "https://app.acme.example/?k=abc"}),
        ("a path", "katana", {"targets": ["https://app.acme.example/reset/abc"]}),
        ("an argument nobody listed", "nmap", {**HOST, "note": "abc"}),
        ("a number under another name", "nmap", {**HOST, "password": 123456}),
        ("a proof", "poc", HOST), ("a replay", "replay", HOST),
        ("a secret validation", "secret_validate", {}), ("a shell", "shell", {}),
        ("an unknown kind", "added_later", HOST), ("unreadable arguments", "nmap", "{")):
    check(f"{label} is withheld", redact.sensitive(kind, stored), stored)
row = redact.hide({"subject": "app.acme.example/reset/synthetic-10",
                   "args": redact.args({"targets": ["app.acme.example/reset/synthetic-10",
                                                    "198.51.100.0/24"],
                                        "wordlist": "/opt/lists/common.txt"})})
check("a sensitive row's targets are cut to where they go",
      row["args"]["targets"] == ["app.acme.example", "198.51.100.0/24"]
      and row["subject"] == "app.acme.example"
      and row["args"]["wordlist"] == "/opt/lists/common.txt", row)
for label, stored in (
        ("free-text header", {"extra": "-H 'X-Session: abc'"}),
        ("userinfo", {"targets": ["https://svc:synthetic-7@app.acme.example/"]}),
        ("a scheme-less query", {"targets": ["app.acme.example/f?k=synthetic-12"]}),
        ("raw request", {"raw_b64": "R0VUIC8="})):
    shown = json.dumps(redact.args(stored))
    check(f"{label}: not shown", "synthetic" not in shown and "abc" not in shown, shown)

# A proof's verdict and reported target are what its task said.
TPL = "#!/usr/bin/env bash\nexit 0\n"
call("/api/ghosts/register", "POST", {**BEAT, "tools": {"nuclei": "3.0.0"}}, key=KEY)
_, poc = call("/api/pocs?project=MASK", "POST",
              {"host": "app.acme.example", "title": "check", "template": TPL},
              token=admin)
PID = (poc or {}).get("id")
# A script runs only once a person has approved its text.
_, shown = call(f"/api/pocs/{PID}?project=MASK", token=admin)
call(f"/api/pocs/{PID}/approve?project=MASK", "POST",
     {"sha256": shown["script_sha256"]}, token=admin)
st, run = call(f"/api/pocs/{PID}/run?project=MASK", "POST", {}, token=admin)
call("/api/ghosts/heartbeat", "POST", BEAT, key=KEY)
_, listed = call("/api/ghosts/tasks?project=MASK", token=admin)
PT = next((t["id"] for t in listed if t["kind"] == "poc"), None)
call(f"/api/ghosts/tasks/{PT}/start", "POST", {}, key=KEY)
said = {"poc": {"exit_code": 0, "target": "https://app.acme.example/synthetic-20",
                "why": "synthetic-21", "output": "synthetic-22"}}
call(f"/api/ghosts/tasks/{PT}/result", "POST",
     {"status": "done", "exit_code": 0, "output": json.dumps(said)}, key=KEY)
st, seen = call(f"/api/pocs/{PID}?project=MASK", token=admin)
check("an operator reads the proof", "synthetic-22" in json.dumps(seen), f"{st} {run} {seen}")
model = json.dumps(redact.for_model(seen))
check("a model gets nothing the proof run said",
      "synthetic" not in model and '"title": "check"' in model, model)
st, seen = call(f"/api/pocs/{PID}?project=MASK", token=viewer)
check("nor does a read-only user",
      st == 200 and "synthetic" not in json.dumps(seen) and seen["exit_code"] == 0, seen)
_, vulns = call("/api/vulns?project=MASK", token=viewer)
call("/api/vulns?project=MASK", "POST",
     {"host": "app.acme.example", "title": "proven", "severity": "low"}, token=admin)
_, vulns = call("/api/vulns?project=MASK", token=viewer)
VID = vulns["items"][0]["id"]
call(f"/api/pocs/{PID}?project=MASK", "PATCH", {"vuln_id": VID}, token=admin)
for path in ("/api/vulns?project=MASK", f"/api/vulns/{VID}?project=MASK",
             "/api/targets/MASK/app.acme.example", "/api/pocs?project=MASK"):
    st, doc = call(path, token=viewer)
    check(f"no proof output in {path.split('?')[0]}",
          "synthetic-2" not in json.dumps(doc), f"{st} {json.dumps(doc)[:300]}")

for path in ("/api/targets/MASK/app.acme.example/timeline",
             "/api/targets/MASK/app.acme.example/logbook",
             "/api/logbook?project=MASK", "/api/timeline?project=MASK"):
    st, doc = call(path, token=viewer)
    check(f"no proof output in {path.split('?')[0]}",
          st == 200 and "synthetic-2" not in json.dumps(doc), f"{st} {json.dumps(doc)[:300]}")

for path in ("/api/logbook?project=MASK&q=synthetic-2",
             "/api/timeline?project=MASK&q=synthetic", "/api/timeline?project=MASK&q=401"):
    st, doc = call(path, token=admin)
    check(f"a search cannot probe hidden text: {path.split('&q=')[0]}",
          st == 200 and doc["total"] == 0, f"{st} {doc}")
old = SimpleNamespace(detail="reproduced", auto_key="poc-task:1", url="https://app.acme.example/x",
                      **{k: None for k in logbook.REF_FIELDS if k != "url"},
                      outcome="success", action="a", technique="poc", created_at=None,
                      actor=None, source="ghost", hands_on_minutes=None)
check("an old proof entry keeps no reported URL", "url" not in logbook.line(old),
      logbook.line(old))
row = TaskOut(id=1, agent_id=1, project_code="MASK", kind="nmap", status="done",
              sensitive=True, import_result={"needs_decision": True})
check("needs_decision survives withholding",
      TaskOut(**redact.hide(row.model_dump())).needs_decision, row)

for name in ("auth_code", "pin", "otp"):
    check(f"a number under {name} is not shown",
          redact.args({name: 123456})[name] == redact.MASK)
check("a count the scanner takes is shown", redact.args({"depth": 3})["depth"] == 3)
line = "log book: [info] Replayed request: GET https://u:p@app.acme.example/r/synthetic-30 -> 200"
said, detail = logbook.shown_event(line, None)
check("a replayed URL is cut to where it went",
      "synthetic" not in said and "https://app.acme.example -> 200" in said, said)
check("an old discovery line keeps no tool summary",
      logbook.shown_event("found by amass under acme.example", "synthetic-31")[1] is None)

# Rows written by an older build: the whole URL and verdict were copied.
async def _old_rows():
    async with SessionLocal() as s:
        target = (await s.execute(select(Target).where(
            Target.host == "app.acme.example"))).scalar_one()
        url = "https://app.acme.example/r/synthetic-32"
        for key, action, detail in (
                ("replay-task:9001", f"Replayed request: GET {url} -> 200", None),
                ("poc-task:9002", "PoC run: old", "reproduced — synthetic-33")):
            entry = await logbook.create(
                s, target, target.project_id, source="system", actor="old", user_id=None,
                fields={"action": action, "outcome": "info", "technique": "replay",
                        "detail": detail, "url": url})
            entry.auto_key = key
        await s.commit()


asyncio.run(_old_rows())
for path in ("/api/logbook?project=MASK", "/api/targets/MASK/app.acme.example/timeline",
             "/api/timeline?project=MASK", "/api/overview?project=MASK",
             "/api/exploration/lineage?project=MASK"):
    st, doc = call(path, token=viewer)
    check(f"old rows are cut in {path.split('?')[0]}",
          st == 200 and "synthetic-3" not in json.dumps(doc, default=str), f"{st} {str(doc)[:300]}")
for path in ("/api/logbook?project=MASK&q=synthetic-3", "/api/timeline?project=MASK&q=synthetic-3"):
    st, doc = call(path, token=viewer)
    check(f"nor found by searching {path.split('?')[0]}",
          st == 200 and doc["total"] == 0, f"{st} {doc}")
st, doc = call("/api/logbook?project=MASK&q=reproduced", token=viewer)
check("an old verdict word is still searchable", st == 200 and doc["total"] >= 1, doc)

call("/api/projects/MASK", "PATCH", {"user_agent": "synthetic-agent-40"}, token=admin)
call("/api/ghosts/register", "POST", {**BEAT, "tools": {"httpx": "1.0.0"}}, key=KEY)
_, ua = call(f"/api/ghosts/{AID}/tasks?project=MASK", "POST",
             {"kind": "httpx", "args": {"targets": ["app.acme.example"]}}, token=admin)
st, beat = call("/api/ghosts/heartbeat", "POST", {**BEAT, "ready": True}, key=KEY)
_, after = call(f"/api/ghosts/tasks/{ua['id']}?project=MASK", token=admin)
check("a task handed a project user agent is withheld",
      "synthetic-agent-40" in json.dumps(beat) and after["sensitive"] is True,
      f"{json.dumps(beat)[:200]} {after}")

st, again = call(f"/api/ghosts/tasks/{TID}/retry?project=MASK", "POST", {}, token=admin)
check("retry response is masked", st in (200, 409) and not leaked(again), f"{st} {again}")

print("== where the userinfo ends ==")
for url in ("https://app.acme.example?token=user@synthetic-tail",
            "https://svc:synthetic@synthetic-tail@app.acme.example/r"):
    cut = redact.cut_urls(url)
    check(f"cut to the host: {url[:30]}", cut == "https://app.acme.example", cut)
    shown_url = redact.text(url.split("?")[0])
    check(f"no userinfo left: {url[:30]}", "svc:" not in shown_url and
          ("?" in url or "synthetic" not in shown_url), shown_url)

for zero in (0, 0.0):
    check(f"an unlisted {zero!r} is masked",
          redact.args({"pin": zero})["pin"] == redact.MASK, redact.args({"pin": zero}))

print("== the map marks what has something found ==")


async def place():
    from app.models import TargetAddress, target_address_links
    async with SessionLocal() as db:
        target = await db.scalar(select(Target.id).where(Target.host == "app.acme.example"))
        project = await db.scalar(select(Target.project_id).where(Target.id == target))
        address = TargetAddress(project_id=project, address="203.0.113.9", geo_latitude=10.0, geo_longitude=20.0,
                                geo_accuracy_km=20)
        db.add(address)
        # Start from nothing found: earlier sections filed findings here.
        from app.models import Vuln
        await db.execute(Vuln.__table__.update().values(triage="false_positive"))
        await db.flush()
        await db.execute(target_address_links.insert().values(
            target_id=target, address_id=address.id))
        await db.commit()


asyncio.run(place())


def spot():
    return call("/api/overview?project=MASK", token=admin)[1]["map"]["points"][0]


check("a target with nothing found is not marked", spot()["found"] is False, spot())
check("a spot says how far off it may be", spot()["accuracy_km"] == 20, spot())
st, vuln = call("/api/vulns?project=MASK", "POST",
                {"host": "app.acme.example", "title": "Synthetic finding",
                 "severity": "low"}, token=admin)
check("finding filed", st == 201, f"{st} {vuln}")
check("a target with a finding is marked", spot()["found"] is True, spot())
ghosts = call("/api/overview?project=MASK", token=admin)[1]["ghosts"]
check("each ghost says whether it is working", all("busy" in g for g in ghosts), ghosts)

over = call("/api/overview?project=MASK", token=admin)[1]
check("an untriaged finding counts", over["standing"] == {"low": 1}, over["standing"])
check("and is not confirmed", over["confirmed"] == {} and over["confirmed_hosts"] == [], over)
for bucket, many in (("day", 31), ("hour", 49), ("minute", 181)):
    st, series = call(f"/api/overview/usage?bucket={bucket}&project=MASK", token=admin)
    check(f"usage by {bucket} has every step", st == 200 and len(series) in (many, many + 1),
          f"{st} {len(series) if st == 200 else series}")

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
