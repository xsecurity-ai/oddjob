"""GET /api/health/profile: the server samples its own stacks."""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8098")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, token=None):
    r = urllib.request.Request(BASE + p)
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            return x.status, json.loads(x.read())
    except urllib.error.HTTPError as e:
        return e.code, None


r = urllib.request.Request(BASE + "/api/auth/setup", method="POST",
                           data=json.dumps({"username": "root", "password": "root-password-1"}).encode(),
                           headers={"Content-Type": "application/json"})
with urllib.request.urlopen(r) as x:
    admin = json.loads(x.read())["access_token"]

st, _ = call("/api/health/profile?seconds=1")
check("no session, no profile", st in (401, 403), st)

st, p = call("/api/health/profile?seconds=1", admin)
check("an admin gets a profile", st == 200 and p["samples"] > 10, f"{st} {p}")
check("...with stacks and functions", isinstance(p.get("stacks"), list)
      and isinstance(p.get("functions"), list), p)

res = {}
t = threading.Thread(target=lambda: res.update(a=call("/api/health/profile?seconds=3", admin)[0]))
t.start()
time.sleep(0.5)
st2, _ = call("/api/health/profile?seconds=1", admin)
st3, _ = call("/api/auth/me", admin)
t.join()
check("one profile at a time", st2 == 409, st2)
check("the server keeps answering while it samples", st3 == 200, st3)
check("...and the first profile completes", res.get("a") == 200, res)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
