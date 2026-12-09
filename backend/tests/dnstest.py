"""DNS records: every type an nslookup answered is kept on the target."""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

from app import dnsrecords

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8097")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    if key: r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


print("== parsing ==")
new = {"query": "www.acme.example", "a": ["192.0.2.10"], "records": [
    {"type": "A", "name": "www.acme.example", "value": "192.0.2.10", "ttl": 300},
    {"type": "CAA", "name": "www.acme.example", "value": '0 issue "letsencrypt.org"', "ttl": 300},
    {"type": "TXT", "name": "_dmarc.www.acme.example", "value": '"v=DMARC1; p=reject"', "ttl": 60}]}
got = dnsrecords.records_of(new)
check("records are taken as answered", ("CAA", "www.acme.example", '0 issue "letsencrypt.org"', 300) in got, got)
check("...and the legacy fields are not doubled", len(got) == 3, got)
old = {"query": "WWW.acme.example.", "a": ["192.0.2.10"], "mx": ["mail.acme.example"],
       "txt": ["v=spf1 -all"], "cname": "edge.acme.example"}
got = dnsrecords.records_of(old)
check("an old Ghost's answer still yields records",
      {("A", "www.acme.example", "192.0.2.10", None), ("MX", "www.acme.example", "mail.acme.example", None),
       ("CNAME", "www.acme.example", "edge.acme.example", None)} <= set(got), got)

print("\n== through a Ghost result ==")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "DNSR", "name": "dns"}, token=admin)
call("/api/projects/DNSR/scope", "POST", {"lines": ["*.acme.example"]}, token=admin)
call("/api/targets?project=DNSR", "POST", {"host": "www.acme.example"}, token=admin)
_st, g = call("/api/ghosts?project=DNSR", "POST", {"name": "g1"}, token=admin)
key = g["callback_key"]
call("/api/ghosts/register", "POST", {"platform": "linux", "arch": "amd64", "version": "test",
                                      "hostname": "g1", "privileged": False}, key=key)
st, t = call("/api/ghosts/tasks?project=DNSR", "POST",
             {"kind": "nslookup", "args": {"targets": ["www.acme.example"]}}, token=admin)
check("an nslookup is queued", st == 201, f"{st} {t}")
_st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 2, "capacity": 2,
                                                 "running_tasks": []}, key=key)
ids = [x["id"] for x in (hb or {}).get("tasks") or []]
check("...and handed out", t["id"] in ids, hb)
st, r = call(f"/api/ghosts/tasks/{t['id']}/result", "POST",
             {"status": "done", "output": json.dumps([new]), "stderr": "",
              "summary": "nslookup", "exit_code": 0}, key=key)
check("the result is accepted", st in (200, 201), f"{st} {r}")
st, recs = call("/api/targets/DNSR/www.acme.example/dns", token=admin)
types = sorted(x["rtype"] for x in (recs or []))
check("every record type is on the target", st == 200 and types == ["A", "CAA", "TXT"], f"{st} {recs}")
check("...with the _dmarc owner kept", any(x["name"] == "_dmarc.www.acme.example" for x in recs or []))

# The same answer again refreshes rather than duplicates.
st, t2 = call("/api/ghosts/tasks?project=DNSR", "POST",
              {"kind": "nslookup", "args": {"targets": ["www.acme.example"]}}, token=admin)
call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 2, "capacity": 2,
                                       "running_tasks": []}, key=key)
call(f"/api/ghosts/tasks/{t2['id']}/result", "POST",
     {"status": "done", "output": json.dumps([new]), "stderr": "", "summary": "x",
      "exit_code": 0}, key=key)
st, recs2 = call("/api/targets/DNSR/www.acme.example/dns", token=admin)
check("a repeat answer refreshes, not duplicates", len(recs2 or []) == 3, recs2)

st, _ = call("/api/targets/DNSR/nope.acme.example/dns", token=admin)
check("an unknown host is a 404", st == 404, st)

print("\n== dnsx reuses the same path ==")
# dnsx emits the SAME per-query JSON nslookup does, so a dnsx result must
# store DNS records on the target through the identical path.
call("/api/targets?project=DNSR", "POST", {"host": "api.acme.example"}, token=admin)
dx = {"query": "api.acme.example", "a": ["192.0.2.20"], "cname": "edge.acme.example",
      "records": [
          {"type": "A", "name": "api.acme.example", "value": "192.0.2.20", "ttl": 300},
          {"type": "CNAME", "name": "api.acme.example", "value": "edge.acme.example", "ttl": 300}]}
st, tdx = call("/api/ghosts/tasks?project=DNSR", "POST",
               {"kind": "dnsx", "args": {"targets": ["api.acme.example"]}}, token=admin)
check("a dnsx task is queued", st == 201, f"{st} {tdx}")
call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 2, "capacity": 2,
                                       "running_tasks": []}, key=key)
st, rdx = call(f"/api/ghosts/tasks/{tdx['id']}/result", "POST",
               {"status": "done", "output": json.dumps([dx]), "stderr": "",
                "summary": "dnsx", "exit_code": 0}, key=key)
check("the dnsx result is accepted", st in (200, 201), f"{st} {rdx}")
st, drecs = call("/api/targets/DNSR/api.acme.example/dns", token=admin)
dtypes = sorted(x["rtype"] for x in (drecs or []))
check("dnsx stored the records like nslookup", st == 200 and dtypes == ["A", "CNAME"],
      f"{st} {drecs}")

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
