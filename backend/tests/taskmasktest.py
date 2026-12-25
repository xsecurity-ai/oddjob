"""Task listings do not give out the credentials a task was sent with.

The ghost gets the stored arguments unchanged; every listing, detail and
response meant for a person or a model gets a masked copy (app/redact.py).
"""
import base64
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app import redact  # noqa: E402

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
for label, stored in (("a proof that fetches its secret", {"needs_secret": True, "poc_id": 1}),
                      ("a secret validation", {"vuln_id": 1, "basis": "auto"})):
    check(f"{label} is marked", redact.carries(stored), stored)
check("a proof with no secret is not", not redact.carries({"needs_secret": False,
                                                          "url": "https://app.acme.example/"}))
schemeless = redact.args({"headers": ["X-Session: synthetic-10"],
                          "targets": ["app.acme.example/synthetic-10", "198.51.100.0/24"],
                          "wordlist": "/opt/lists/common.txt"})
check("a signed task's scheme-less target is cut to the host",
      schemeless["targets"] == ["app.acme.example", "198.51.100.0/24"]
      and schemeless["wordlist"] == "/opt/lists/common.txt", schemeless)
for label, stored in (
        ("free-text header", {"extra": "-H 'X-Session: abc'"}),
        ("short cookie", {"cookies": "a=b"}),
        ("userinfo", {"targets": ["https://svc:synthetic-7@app.acme.example/"]}),
        ("token in a query", {"url": "https://app.acme.example/?api_key=synthetic-8"}),
        ("raw request", {"raw_b64": "R0VUIC8="}),
        ("a signed URL", {"url": "https://app.acme.example/f?X-Sig=synthetic-11"}),
        ("a scheme-less query", {"targets": ["app.acme.example/f?k=synthetic-12"]}),
        ("a path with a query", {"path": "/f?k=synthetic-13"})):
    shown = json.dumps(redact.args(stored))
    check(f"{label}: marked and not shown",
          redact.carries(stored) and "synthetic" not in shown and "abc" not in shown, shown)

st, again = call(f"/api/ghosts/tasks/{TID}/retry?project=MASK", "POST", {}, token=admin)
check("retry response is masked", st in (200, 409) and not leaked(again), f"{st} {again}")

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
