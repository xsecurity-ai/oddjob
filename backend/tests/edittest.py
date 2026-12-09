"""Editing text fields through the API: findings, services, leads, reports."""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8096")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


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


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "EDIT", "name": "edit"}, token=admin)
call("/api/targets?project=EDIT", "POST", {"host": "web.acme.example"}, token=admin)
st, v = call("/api/vulns?project=EDIT", "POST",
             {"host": "web.acme.example", "title": "Old title", "severity": "low",
              "description": "old"}, token=admin)
VID = v["id"]

print("== findings ==")
st, d = call(f"/api/vulns/{VID}", "PATCH",
             {"title": "  New title ", "description": "new words", "remediation": "patch it",
              "severity": "HIGH", "status": "fixed", "port": 443, "protocol": "TCP",
              "external_id": "ext-1"}, token=admin)
check("a finding's fields can all be edited", st == 200, f"{st} {d}")
st, d = call(f"/api/vulns/{VID}", token=admin)
dv = d if "title" in (d or {}) else (d or {}).get("vuln", d)
check("...title trimmed", dv.get("title") == "New title", dv)
check("...description, remediation", dv.get("description") == "new words"
      and dv.get("remediation") == "patch it", dv)
check("...severity lowered", dv.get("severity") == "high", dv.get("severity"))
check("...status, port, protocol, external_id", dv.get("status") == "fixed"
      and dv.get("port") == 443 and dv.get("protocol") == "tcp"
      and dv.get("external_id") == "ext-1", dv)
check("...a manual remediation is marked manual", dv.get("remediation_source") in ("manual", None), dv.get("remediation_source"))
st, _ = call(f"/api/vulns/{VID}", "PATCH", {"description": None}, token=admin)
st, d = call(f"/api/vulns/{VID}", token=admin)
dv = d if "title" in (d or {}) else (d or {}).get("vuln", d)
check("null clears an optional field", dv.get("description") in (None, ""), dv.get("description"))
st, r = call(f"/api/vulns/{VID}", "PATCH", {"title": None}, token=admin)
check("a title cannot be cleared", st == 422, st)
st, r = call(f"/api/vulns/{VID}", "PATCH", {"severity": "apocalyptic"}, token=admin)
check("a bad severity is refused", st == 422, st)
st, r = call("/api/vulns/999999", "PATCH", {"title": "x"}, token=admin)
check("an unknown finding is a 404", st == 404, st)
st, r = call(f"/api/vulns/{VID}", "PATCH", {"title": "x"})
check("no session, no edit", st in (401, 403), st)

print("\n== triage and severity say who, and why ==")
# Both routes used to change the row and record nothing anywhere: no
# audit entry, no timeline line, and no place for the reason.
st, r = call(f"/api/vulns/{VID}/triage", "PATCH",
             {"triage": "false_positive", "note": "catch-all 200s from the ADC"},
             token=admin)
check("a verdict takes a note", st == 200 and r.get("changed") == 1, f"{st} {r}")
st, r = call(f"/api/vulns/{VID}/severity", "PATCH",
             {"severity": "info", "reason": "internal only"}, token=admin)
check("a severity change takes a reason", st == 200 and r.get("changed") == 1,
      f"{st} {r}")
st, r = call("/api/vulns/triage", "POST", {"ids": [VID], "triage": "verified_benign"},
             token=admin)
check("the note stays optional", st == 200 and r.get("changed") == 1, f"{st} {r}")
st, tl = call("/api/targets/EDIT/web.acme.example/timeline?kind=vuln", token=admin)
tl = (tl or {}).get("items", [])
by = {e["summary"].split(": ", 1)[-1]: e for e in tl}
check("each change is on the host's timeline",
      {"triage needs_investigating → false_positive", "severity high → info",
       "triage false_positive → verified_benign"} <= set(by), sorted(by))
check("...with the reason as its detail",
      by.get("triage needs_investigating → false_positive", {}).get("detail")
      == "catch-all 200s from the ADC"
      and by.get("severity high → info", {}).get("detail") == "internal only",
      tl[:3])
check("...and who did it", all(e.get("actor") == "root" for e in by.values()),
      [e.get("actor") for e in by.values()])
st, j = call("/audit/json?limit=500", token=admin)
acts = [e for e in (j or {}).get("entries", [])
        if e["action"] in ("vuln.triage", "vuln.severity")]
check("...and in the audit trail, reason included",
      any(e["action"] == "vuln.triage" and "catch-all 200s" in (e["detail"] or "")
          for e in acts)
      and any(e["action"] == "vuln.severity" and "internal only" in (e["detail"] or "")
              for e in acts)
      and all(e.get("project") == "EDIT" for e in acts), acts[:3])

print("\n== services ==")
st, s = call("/api/services?project=EDIT", "POST",
             {"host": "web.acme.example", "port": 443, "protocol": "tcp", "name": "https"},
             token=admin)
SID = (s or {}).get("id")
st, s2 = call(f"/api/services/{SID}", "PATCH", {"notes": "behind a WAF", "product": "nginx"},
              token=admin)
check("a service's notes and product can be edited",
      st == 200 and s2.get("product") == "nginx", f"{st} {s2}")

print("\n== leads ==")
st, r = call("/api/leads?project=EDIT", "POST",
             {"kind": "term", "values": ["acmecorp"], "note": "from the blog"}, token=admin)
st, ls = call("/api/leads?project=EDIT", token=admin)
items = ls if isinstance(ls, list) else (ls or {}).get("items", [])
LID = items[0]["id"] if items else None
st, l2 = call(f"/api/leads/{LID}?project=EDIT", "PATCH", {"note": "from the careers page"},
              token=admin)
check("a lead's note can be edited alone", st == 200 and l2.get("note") == "from the careers page"
      and l2.get("status") == items[0]["status"], f"{st} {l2}")
st, r = call(f"/api/leads/{LID}?project=EDIT", "PATCH", {}, token=admin)
check("an empty lead edit is refused", st == 422, st)

print("\n== reports ==")
st, rep = call("/api/reports", "POST", {"kind": "findings", "project": "EDIT"}, token=admin)
if st not in (200, 201, 202):
    st, rep = call("/api/reports?project=EDIT", "POST", {"kind": "findings"}, token=admin)
RID = (rep or {}).get("id")
st, r2 = call(f"/api/reports/{RID}", "PATCH", {"title": "Q4 external — draft"}, token=admin)
check("a report can be renamed", st == 200 and r2.get("title") == "Q4 external — draft",
      f"{st} {r2}")
st, r3 = call(f"/api/reports/{RID}", "PATCH", {"title": ""}, token=admin)
check("...not to nothing", st == 422, st)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
