"""A severity a person set is not undone by the next import (#526).

The failure: an operator lowered an NSE finding with
`PATCH /api/vulns/{id}/severity` after reproducing it by hand, and the
next routine import of the same scan put the scanner's severity straight
back -- while the triage beside it survived. The reason went with it.

Covered here:
  * the issue's repro end to end over HTTP (nmap NSE import, PATCH,
    re-import): severity and reason stand, last_seen_at moves, the
    scanner's own reading is kept beside it;
  * a scanner-set finding still follows its scanner on re-import;
  * every human path marks the finding operator-set: the severity route,
    the finding editor, bulk patch (the agent and MCP tools call the
    severity route and are checked in agenttest/mcptest);
  * handing it back to the scanner (DELETE .../severity);
  * a bulk JSON import respects an operator's severity too;
  * the two helpers every import path goes through, directly.

Placeholder data only: ACME, *.acme.example, 192.0.2.0/24.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import time
import urllib.error
import urllib.request

from app.models import Vuln
from app.vulnquery import operator_sets, scanner_says

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8099")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond: ok += 1; print(f"  PASS  {label}")
    else: fail += 1; print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


# ------------------------------------------------------------- helpers
print("== the helpers every import path goes through ==")
v = Vuln(title="t", severity="medium", severity_source="scanner",
         scanner="nse", external_id="nse:tcp/443:x")
check("a scanner-set finding follows a new reading", scanner_says(v, "high")
      and v.severity == "high" and v.scanner_severity == "high")
check("an unchanged reading reports no change", not scanner_says(v, "high"))
operator_sets(v, "low", "manual repro")
check("operator_sets marks it, keeps the reason and the prior reading",
      (v.severity, v.severity_source, v.severity_reason, v.scanner_severity)
      == ("low", "operator", "manual repro", "high"))
check("an operator-set finding does not follow the scanner",
      not scanner_says(v, "critical") and v.severity == "low")
check("...but the scanner's reading is still recorded",
      v.scanner_severity == "critical")
operator_sets(v, "low", None)
check("re-confirming the same value without a reason keeps the reason",
      v.severity_reason == "manual repro")
operator_sets(v, "info", None)
check("a new value without a reason drops the stale one",
      v.severity_reason is None and v.severity == "info")
hand = Vuln(title="typed in", severity="high", severity_source="scanner")
operator_sets(hand, "low", None)
check("a hand-filed finding gets no invented scanner reading",
      hand.scanner_severity is None)


# ----------------------------------------------------------- end to end
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "ACME", "name": "ACME"}, token=admin)

NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94" args="nmap -sV --script default,safe,vuln" start="1700000000">
 <host><status state="up"/>
  <address addr="192.0.2.10" addrtype="ipv4"/>
  <hostnames><hostname name="ftp.acme.example" type="PTR"/></hostnames>
  <ports>
   <port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/>
    <service name="ftp" product="vsftpd" version="3.0.5" method="probed"/>
    <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)&#10;drwxrwxrwx 2 0 0 4096 Jan 01 upload"/>
   </port>
  </ports>
 </host>
</nmaprun>
"""


def nmap():
    st, r = call("/api/scans/nmap?project=ACME", "POST", {"xml": NMAP}, token=admin)
    assert st == 200, (st, r)
    return r


def nse_row():
    st, v = call("/api/vulns?project=ACME&limit=100", token=admin)
    rows = [x for x in (v or {}).get("items", [])
            if x.get("external_id") == "nse:tcp/21:ftp-anon"]
    return rows[0] if len(rows) == 1 else None


def one(vid):
    return call(f"/api/vulns/{vid}", token=admin)[1] or {}


print("\n== the issue's repro: NSE import, PATCH, re-import ==")
nmap()
x = nse_row()
check("the import raised the NSE finding", x is not None)
vid = x["id"]
scanner_sev = x["severity"]
check("...scanner-set, with the scanner's reading recorded",
      x.get("severity_source") == "scanner"
      and x.get("scanner_severity") == scanner_sev, str(x)[:300])
target = "low" if scanner_sev != "low" else "info"
st, r = call(f"/api/vulns/{vid}/severity", "PATCH",
             {"severity": target, "reason": "manual repro: not writable"},
             token=admin)
check("the operator lowers it", st == 200 and r.get("changed") == 1, f"{st} {r}")
# The UI flips its control at once and then shows what the server says
# the finding now IS (#552) -- so the answer has to carry it.
check("...and the answer names the new severity and its owner",
      (r.get("severity"), r.get("severity_source")) == (target, "operator"),
      f"{r}")
call(f"/api/vulns/{vid}/triage", "PATCH", {"triage": "true_positive"}, token=admin)
seen_before = one(vid).get("last_seen_at")
time.sleep(1.1)
r = nmap()
check("the re-import raised no second copy", r.get("vulns_created") == 0, r)
y = one(vid)
check("severity stays where the person put it",
      y.get("severity") == target, f"{y.get('severity')} (was {scanner_sev})")
check("...marked operator-set", y.get("severity_source") == "operator")
check("...with the reason retained",
      y.get("severity_reason") == "manual repro: not writable",
      y.get("severity_reason"))
check("...the scanner's own reading still visible",
      y.get("scanner_severity") == scanner_sev, y.get("scanner_severity"))
check("...last_seen_at refreshed by the re-import",
      y.get("last_seen_at") and y.get("last_seen_at") != seen_before,
      f"{seen_before} -> {y.get('last_seen_at')}")
check("...and triage survived, as it always did",
      y.get("triage") == "true_positive")

print("\n== handing it back to the scanner ==")
st, r = call(f"/api/vulns/{vid}/severity", "DELETE", token=admin)
check("DELETE .../severity returns it", st == 200 and r.get("changed") == 1, f"{st} {r}")
check("...answering with the scanner's reading, scanner-owned again",
      (r.get("severity"), r.get("severity_source")) == (scanner_sev, "scanner"),
      f"{r}")
y = one(vid)
check("...scanner-set again, at the scanner's reading, reason cleared",
      (y.get("severity_source"), y.get("severity"), y.get("severity_reason"))
      == ("scanner", scanner_sev, None), str(y)[:300])
st, r = call(f"/api/vulns/{vid}/severity", "DELETE", token=admin)
check("...and a second DELETE is a no-op", st == 200 and r.get("changed") == 0)

print("\n== a scanner-set finding still follows its scanner ==")


def nuclei(sev):
    line = json.dumps({
        "template-id": "acme-weak-config",
        "info": {"name": "ACME weak config", "severity": sev},
        "host": "app.acme.example", "port": "443", "scheme": "https",
        "ip": "192.0.2.11", "matched-at": "https://app.acme.example/"})
    st, r = call("/api/scans/import?project=ACME", "POST",
                 {"content": line, "format": "nuclei", "mode": "open"}, token=admin)
    assert st == 200, (st, r)
    return r


nuclei("medium")
st, v = call("/api/vulns?project=ACME&limit=100&search=ACME%20weak", token=admin)
nrow = next((i for i in (v or {}).get("items", [])
             if i["title"].startswith("ACME weak config")), None)
check("the nuclei finding exists", nrow is not None, str(v)[:300])
nid = nrow["id"]
r = nuclei("high")
check("a re-import with a new severity moves a scanner-set finding",
      one(nid).get("severity") == "high" and r.get("vulns_updated") == 1, r)
call(f"/api/vulns/{nid}/severity", "PATCH", {"severity": "low"}, token=admin)
nuclei("critical")
z = one(nid)
check("once a person set it, a higher reading does not move it either",
      (z.get("severity"), z.get("severity_source"), z.get("scanner_severity"))
      == ("low", "operator", "critical"), str(z)[:300])

print("\n== every human path marks it operator-set ==")
# The finding editor.
nuclei_b = json.dumps({
    "template-id": "acme-banner", "info": {"name": "ACME banner", "severity": "medium"},
    "host": "app.acme.example", "port": "443", "scheme": "https", "ip": "192.0.2.11",
    "matched-at": "https://app.acme.example/b"})
call("/api/scans/import?project=ACME", "POST",
     {"content": nuclei_b, "format": "nuclei", "mode": "open"}, token=admin)
st, v = call("/api/vulns?project=ACME&limit=100", token=admin)
eid = next(i["id"] for i in v["items"] if i["title"].startswith("ACME banner"))
st, r = call(f"/api/vulns/{eid}", "PATCH", {"severity": "info"}, token=admin)
e = one(eid)
check("PATCH /api/vulns/{id} with a severity marks it operator-set",
      st == 200 and (e.get("severity"), e.get("severity_source"))
      == ("info", "operator"), f"{st} {str(e)[:200]}")
call("/api/scans/import?project=ACME", "POST",
     {"content": nuclei_b, "format": "nuclei", "mode": "open"}, token=admin)
check("...and a re-import leaves it", one(eid).get("severity") == "info")
st, r = call(f"/api/vulns/{eid}", "PATCH", {"title": "ACME banner (renamed)"},
             token=admin)
check("an edit that does not send severity leaves the source alone",
      st == 200 and one(eid).get("severity_source") == "operator")

# Bulk patch, after handing both back to the scanner.
for i in (nid, eid):
    call(f"/api/vulns/{i}/severity", "DELETE", token=admin)
check("both back to scanner-set",
      all(one(i).get("severity_source") == "scanner" for i in (nid, eid)))
st, r = call("/api/bulk/patch", "POST",
             {"kind": "vulns", "ids": [nid, eid], "fields": {"severity": "LOW"}},
             token=admin)
check("bulk patch accepts a severity", st == 200 and r.get("changed") == 2, f"{st} {r}")
check("...and marks every row operator-set",
      all((one(i).get("severity"), one(i).get("severity_source"))
          == ("low", "operator") for i in (nid, eid)))
st, r = call("/api/bulk/patch", "POST",
             {"kind": "vulns", "ids": [nid], "fields": {"severity": "apocalyptic"}},
             token=admin)
check("bulk patch refuses a severity outside the vocabulary", st == 422, f"{st} {r}")

print("\n== a bulk JSON import respects it too ==")
payload = {"project": "ACME", "vulns": [
    {"host": "bulk.acme.example", "title": "ACME bulk finding",
     "severity": "medium", "external_id": "acme-bulk-1"}]}
st, r = call("/api/bulk", "POST", payload, token=admin)
check("bulk import creates it", st == 200 and r["created"]["vulns"] == 1, f"{st} {r}")
st, v = call("/api/vulns?project=ACME&limit=100", token=admin)
bid = next(i["id"] for i in v["items"] if i["title"] == "ACME bulk finding")
payload["vulns"][0]["severity"] = "high"
call("/api/bulk", "POST", payload, token=admin)
check("a scanner-set bulk row follows the new value",
      one(bid).get("severity") == "high")
call(f"/api/vulns/{bid}/severity", "PATCH", {"severity": "low", "reason": "repro"},
     token=admin)
payload["vulns"][0]["severity"] = "critical"
payload["vulns"][0]["description"] = "refreshed"
call("/api/bulk", "POST", payload, token=admin)
b = one(bid)
check("an operator-set one keeps its severity while other fields refresh",
      (b.get("severity"), b.get("description"), b.get("scanner_severity"))
      == ("low", "refreshed", "critical"), str(b)[:300])

print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
_sys.exit(1 if fail else 0)
