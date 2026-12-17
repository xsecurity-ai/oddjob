#!/usr/bin/env python3
"""Browser-session lifecycle (feat-11, inert slice), against the real API.

The point is the gates, not the strings: a session can be registered only
against a host the project already has, only by a role that may change
data, only inside the engagement's rules, and it tears down to `closed`.
And the row that results carries lifecycle only -- never a cookie, token or
CDP handle. These drive the real endpoints and assert on what they return.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8061")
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


def _code(r):
    """The project code, wherever the create response put it."""
    body = r.get("project", r) if isinstance(r, dict) else {}
    return body.get("code")


# ---------------------------------------------------------------- setup
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for u in ("bw", "br"):
    call("/api/users", "POST",
         {"username": u, "password": f"{u}-password-1"}, token=admin)
bw = call("/api/auth/login", "POST",
          {"username": "bw", "password": "bw-password-1"})[1]["access_token"]
br = call("/api/auth/login", "POST",
          {"username": "br", "password": "br-password-1"})[1]["access_token"]

st, r = call("/api/projects", "POST",
             {"name": "Browser Sessions Test"}, token=admin)
CODE = _code(r)
check("project created", st in (200, 201) and CODE, (st, r))
st2, r2 = call("/api/projects", "POST",
               {"name": "Other Engagement"}, token=admin)
OTHER = _code(r2)

# A host the project has, and the two operator roles.
call(f"/api/targets?project={CODE}", "POST",
     {"host": "app.example.com"}, token=admin)
call(f"/api/projects/{CODE}/acl", "POST",
     {"username": "bw", "role": "user"}, token=admin)
call(f"/api/projects/{CODE}/acl", "POST",
     {"username": "br", "role": "readonly"}, token=admin)
call(f"/api/projects/{OTHER}/acl", "POST",
     {"username": "bw", "role": "user"}, token=admin)

print("== register, scope, role ==")

st, s = call(f"/api/browser-sessions?project={CODE}", "POST",
             {"host": "app.example.com", "identity": "alice"}, token=bw)
check("a user registers a session against an in-scope host", st == 201, (st, s))
check("it is parked in `requested` with no browser", (s or {}).get("state") == "requested")
check("the capture label is kept", (s or {}).get("identity") == "alice")
check("the host is echoed", (s or {}).get("host") == "app.example.com")
check("the opener is recorded", (s or {}).get("opened_by") == "bw")
check("no ghost is attached in the inert slice", (s or {}).get("agent_id") is None)
sid = (s or {}).get("id")

# The row is lifecycle only -- never a secret.
check("the response carries no secret of the session",
      all(k not in (s or {}) for k in
          ("cookie", "cookies", "token", "tokens", "cdp", "cdp_endpoint",
           "password", "secret", "profile")), list((s or {}).keys()))

st, _ = call(f"/api/browser-sessions?project={CODE}", "POST",
             {"host": "not-a-target.example.com"}, token=bw)
check("a host the project does not have is refused (scope)", st == 400, st)

st, _ = call(f"/api/browser-sessions?project={CODE}", "POST",
             {"host": "app.example.com"}, token=br)
check("a readonly role cannot open one (role)", st == 403, st)

st, s3 = call(f"/api/browser-sessions?project={CODE}", "POST",
              {"host": "app.example.com"}, token=bw)
check("identity defaults to anon when none is given",
      st == 201 and (s3 or {}).get("identity") == "anon", (st, s3))

print("== rules of engagement ==")

call(f"/api/projects/{CODE}", "PATCH", {"max_impact": "read_only"}, token=admin)
st, why = call(f"/api/browser-sessions?project={CODE}", "POST",
               {"host": "app.example.com"}, token=bw)
check("a read-only technique ceiling refuses a state-changing session",
      st == 403, (st, why))
call(f"/api/projects/{CODE}", "PATCH", {"max_impact": "destructive"}, token=admin)
st, _ = call(f"/api/browser-sessions?project={CODE}", "POST",
             {"host": "app.example.com"}, token=bw)
check("and it registers again once the ceiling permits it", st == 201, st)

print("== read, isolation, teardown ==")

st, lst = call(f"/api/browser-sessions?project={CODE}", token=br)
check("a reader lists the project's sessions",
      st == 200 and any(x.get("id") == sid for x in (lst or [])), st)

st, one = call(f"/api/browser-sessions/{sid}?project={CODE}", token=br)
check("a reader reads one session", st == 200 and (one or {}).get("id") == sid, st)

st, _ = call(f"/api/browser-sessions/{sid}?project={OTHER}", token=bw)
check("a session is invisible from another project (isolation)", st == 404, st)

st, d = call(f"/api/browser-sessions/{sid}?project={CODE}", "DELETE", token=bw)
check("teardown closes the session", st == 200 and (d or {}).get("state") == "closed", (st, d))
st, d2 = call(f"/api/browser-sessions/{sid}?project={CODE}", "DELETE", token=bw)
check("teardown is idempotent", st == 200 and (d2 or {}).get("state") == "closed", (st, d2))

st, _ = call(f"/api/browser-sessions/{sid}?project={CODE}", "DELETE", token=br)
check("a reader cannot tear a session down", st == 403, st)

print(f"\n  {ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
