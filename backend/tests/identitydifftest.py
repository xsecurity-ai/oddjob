"""The identity-diff authz analyzer (feat-05, first slice).

Two halves, one suite:

* the pure analyzer (`app.identitydiff`) asserted directly — gzip/deflate
  decode, volatile-token masking, and the three buckets, with no server;
* the endpoint end to end — two identities' exchanges are produced through
  the real replay path (so the rows are stored exactly as a capture would
  be), then diffed over HTTP.

The two identities differ in their REQUEST (a different session cookie),
which is what a BOLA actually looks like: two sessions, and the server
hands back the same object regardless. That difference is also what keeps
them as two rows — `exchange_hash` covers the request, so an identical
response under two sessions does not dedup the evidence away.
"""
import base64 as b64
import json
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import os
import urllib.error
import urllib.request

from app import identitydiff as m

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8017")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, method="GET", body=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    if key: r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


# =============================================== the analyzer, directly
print("== normalization: gzip/deflate decode ==")
import gzip as _gzip
import zlib as _zlib

_payload = '{"account":"acct-7","balance":"1200.00"}'
_gz = _gzip.compress(_payload.encode()).decode("latin-1")
_resp = f"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nDate: Mon\r\n\r\n{_gz}"
check("gzip body is decoded before diffing", _payload in m.normalize_body(_resp),
      m.normalize_body(_resp)[:40])

_df = _zlib.compress(_payload.encode()).decode("latin-1")
_rdef = f"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n{_df}"
check("deflate body is decoded too", _payload in m.normalize_body(_rdef))

# Raw DEFLATE (no zlib header), which is what many servers actually send.
_co = _zlib.compressobj(wbits=-_zlib.MAX_WBITS)
_raw = (_co.compress(_payload.encode()) + _co.flush()).decode("latin-1")
_rraw = f"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n{_raw}"
check("raw deflate is decoded too", _payload in m.normalize_body(_rraw))

print("== normalization: volatile tokens are masked ==")
# Two responses that differ ONLY in a CSRF token, a session uuid and a
# timestamp are the SAME answer for authz purposes.
_a = ('HTTP/1.1 200 OK\r\n\r\n<form><input name="csrf_token" value="aAaAaAaAaAaA">'
      '</form> id=11111111-1111-1111-1111-111111111111 at 2026-12-15T10:00:00Z')
_b = ('HTTP/1.1 200 OK\r\n\r\n<form><input name="csrf_token" value="zZzZzZzZzZzZ">'
      '</form> id=22222222-2222-2222-2222-222222222222 at 2026-12-16T18:30:11Z')
check("csrf/uuid/timestamp differences are masked to equality",
      m.normalize_body(_a) == m.normalize_body(_b))

# ...but genuinely different content is NOT masked away.
_c = _a.replace("</form>", "</form> owner=alice balance=5000")
_d = _b.replace("</form>", "</form> owner=bob balance=9000")
check("real per-identity content stays different",
      m.normalize_body(_c) != m.normalize_body(_d))

print("== the three buckets ==")
Cap = m.Capture


def R200(s):
    return f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{s}"


# same object to both sessions -> SAME (BOLA signal)
same_a = {("GET", "h"): Cap(1, "GET", "u/same", "/same", 200, R200("OBJECT-42"))}
same_b = {("GET", "h"): Cap(2, "GET", "u/same", "/same", 200, R200("OBJECT-42"))}
r = m.diff(same_a, same_b)
check("identical response across identities lands in `same`",
      len(r.same) == 1 and not r.different and not r.gated)
check("and `same` carries both evidence ids",
      r.same[0].web_id_a == 1 and r.same[0].web_id_b == 2)

diff_a = {("GET", "h"): Cap(3, "GET", "u/x", "/x", 200, R200("alice-data"))}
diff_b = {("GET", "h"): Cap(4, "GET", "u/x", "/x", 200, R200("bob-data"))}
r = m.diff(diff_a, diff_b)
check("materially different responses land in `different`",
      len(r.different) == 1 and not r.same)

gate_a = {("GET", "h"): Cap(5, "GET", "u/g", "/g", 200, R200("ok"))}
gate_b = {("GET", "h"): Cap(6, "GET", "u/g", "/g", 403,
                            "HTTP/1.1 403 Forbidden\r\n\r\nno")}
r = m.diff(gate_a, gate_b)
check("one served, one blocked lands in `gated`",
      len(r.gated) == 1 and not r.same and not r.different)

# both denied -> dropped (the boundary held for both)
both = {("GET", "h"): Cap(7, "GET", "u/g", "/g", 403, "HTTP/1.1 403\r\n\r\n")}
r = m.diff(both, {("GET", "h"): Cap(8, "GET", "u/g", "/g", 401, "HTTP/1.1 401\r\n\r\n")})
check("both identities denied is not a finding and is dropped",
      not (r.same or r.different or r.gated) and r.compared == 0)

# overlap accounting
r = m.diff({("GET", "a"): Cap(9, "GET", "ua", "/a", 200, R200("x")),
            ("GET", "b"): Cap(10, "GET", "ub", "/b", 200, R200("y"))},
           {("GET", "a"): Cap(11, "GET", "ua", "/a", 200, R200("x"))})
check("endpoints only one identity hit are counted, not compared",
      r.only_a == 1 and r.only_b == 0 and r.compared == 1)

# =============================================== the endpoint, over HTTP
print("\n== endpoint: setup ==")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
P = "IDIFF"
HOST = "app.acme.example"
call("/api/projects", "POST", {"code": P, "name": "Identity Diff"}, token=admin)
call(f"/api/targets?project={P}", "POST", {"host": HOST}, token=admin)


def mkuser(name):
    call("/api/users", "POST", {"username": name, "password": f"{name}-password-1"},
         token=admin)
    call(f"/api/projects/{P}/acl", "POST", {"username": name, "role": "user"},
         token=admin)
    return (call("/api/auth/login", "POST",
                 {"username": name, "password": f"{name}-password-1"})[1]
            or {}).get("access_token")


alice, bob = mkuser("alice"), mkuser("bob")

# A ghost to send the replays from (bytes never leave — the result is
# injected — but the route insists a ghost exists, as it must).
st, en = call(f"/api/ghosts?project={P}", "POST", {"name": "idiff-ghost"}, token=admin)
GKEY = (en or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "t", "hostname": "g",
      "privileged": False, "tools": {}}, key=GKEY)
check("a ghost is enrolled to carry the replays", st == 201 and bool(GKEY),
      f"{st}")


def replay_as(token, path, cookie, status, body):
    """Produce one stored exchange for `token`'s identity.

    The request carries that identity's session cookie (so two identities
    are two rows); the response is injected, so nothing goes on the wire.
    """
    url = f"https://{HOST}{path}"
    raw = (f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n"
           f"Cookie: session={cookie}\r\nConnection: close\r\n\r\n")
    st, r = call(f"/api/web/replay?project={P}", "POST",
                 {"url": url, "raw": raw}, token=token)
    tid = (r or {}).get("task_id")
    if not tid:
        return st, None
    # Claim it, then file the chosen answer.
    call("/api/ghosts/heartbeat", "POST", {"ready": True, "running_tasks": []},
         key=GKEY)
    reason = "OK" if 200 <= status < 300 else "Forbidden"
    resp = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\n"
            f"Date: Mon, 15 Dec 2026 10:00:00 GMT\r\n\r\n{body}")
    out = {"status": status, "elapsed_ms": 5,
           "response_b64": b64.b64encode(resp.encode()).decode()}
    call(f"/api/ghosts/tasks/{tid}/result", "POST",
         {"status": "done", "output": json.dumps(out), "stderr": "",
          "summary": "replay", "exit_code": 0}, key=GKEY)
    rr = call(f"/api/web/replays/{tid}", token=admin)[1] or {}
    return 200, (rr.get("web") or {})


print("== endpoint: two identities, three endpoints ==")
# /account/42: same object to both sessions -> BOLA signal
replay_as(alice, "/account/42", "alice", 200, "OWNER-DATA secret=hunter2")
replay_as(bob,   "/account/42", "bob",   200, "OWNER-DATA secret=hunter2")
# /profile: each sees their own -> different
replay_as(alice, "/profile", "alice", 200, "hello alice, balance 5000")
replay_as(bob,   "/profile", "bob",   200, "hello bob, balance 90")
# /admin/panel: alice allowed, bob forbidden -> gated
replay_as(alice, "/admin/panel", "alice", 200, "ADMIN PANEL")
replay_as(bob,   "/admin/panel", "bob",   403, "Forbidden")

# The two replays of /account/42 must be two rows, not one deduped row.
st, flat = call(f"/api/web?project={P}&limit=100", token=admin)
check("two sessions of one endpoint are stored as two exchanges",
      (flat or {}).get("total") == 6, str((flat or {}).get("total")))

print("== endpoint: identities are discoverable ==")
st, idents = call(f"/api/identity-diff/identities?project={P}&host={HOST}", token=admin)
labels = {i["label"]: i["exchanges"] for i in (idents or {}).get("identities", [])}
check("both capture labels are offered", st == 200
      and "replay:alice" in labels and "replay:bob" in labels, str(labels))
check("each label reports its exchange count", labels.get("replay:alice") == 3)

print("== endpoint: the diff buckets ==")
st, d = call(f"/api/identity-diff?project={P}&host={HOST}"
             f"&identity_a=replay:alice&identity_b=replay:bob", token=admin)
check("the diff endpoint answers", st == 200, f"{st} {str(d)[:120]}")
d = d or {}
same = {i["path"] for i in d.get("same", [])}
different = {i["path"] for i in d.get("different", [])}
gated = {i["path"] for i in d.get("gated", [])}
check("the shared object is flagged as a same-response authz signal",
      same == {"/account/42"}, str(same))
check("the per-identity page is `different`", different == {"/profile"}, str(different))
check("the allow/deny pair is `gated`", gated == {"/admin/panel"}, str(gated))
check("all three shared endpoints were compared", d.get("compared") == 3,
      str(d.get("compared")))
check("the same-bucket item links to both exchanges",
      bool(d["same"][0]["web_id_a"]) and bool(d["same"][0]["web_id_b"]))

print("== endpoint: scoping and argument guards ==")
check("comparing an identity with itself is refused",
      call(f"/api/identity-diff?project={P}&host={HOST}"
           f"&identity_a=replay:alice&identity_b=replay:alice", token=admin)[0] == 422)
check("an unknown project is 404",
      call(f"/api/identity-diff?project=NOPE&host={HOST}"
           f"&identity_a=a&identity_b=b", token=admin)[0] == 404)
check("an unknown host is 404",
      call(f"/api/identity-diff?project={P}&host=nope.acme.example"
           f"&identity_a=a&identity_b=b", token=admin)[0] == 404)

# A member with no visibility into the project cannot read its traffic.
outsider = mkuser  # reuse the helper shape
call("/api/users", "POST", {"username": "stranger", "password": "stranger-pw-1"},
     token=admin)
stok = (call("/api/auth/login", "POST",
             {"username": "stranger", "password": "stranger-pw-1"})[1] or {}).get("access_token")
check("a user with no role on the project is 404, not a leak",
      call(f"/api/identity-diff?project={P}&host={HOST}"
           f"&identity_a=replay:alice&identity_b=replay:bob", token=stok)[0] == 404)

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
