"""A triage note is stored on the finding and returned (#533).

The failure: `PATCH /api/vulns/{id}/triage` and `POST /api/vulns/triage`
accepted a `note`, wrote it to the host's timeline and the audit log, and
nowhere a finding is read. `GET /api/vulns/{id}` had the verdict and no
reason, and sending the verdict a finding already had answered
`{"changed": 0}` and dropped the note -- so a reason could not be added
after the fact.

Covered here:
  * the issue's repro over HTTP: note, who and when stored and returned on
    the detail and on list rows;
  * a note-only update (same verdict) is recorded and reported as `noted`,
    leaving `changed` meaning "verdicts that moved";
  * a no-op (same verdict, no or same note) bumps nothing;
  * a new verdict replaces the note, and clears it when none was sent;
  * bulk triage applies the one note to every finding it touches;
  * the length cap and whitespace-only notes;
  * the timeline still holds every rationale in order;
  * the helper directly.
The agent and MCP tools are checked in agenttest/mcptest, the migration's
backfill in migrationtest.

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
from app.vulnquery import record_triage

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


# ------------------------------------------------------------- helper
print("== record_triage, the one writer ==")
v = Vuln(title="t", triage="needs_investigating")
check("a new verdict with a note moves and records it",
      record_triage(v, "false_positive", "why", "alice") == (True, False)
      and (v.triage, v.triage_note, v.triage_by) == ("false_positive", "why", "alice")
      and v.triage_at is not None)
at = v.triage_at
check("the same verdict and the same note is a no-op",
      record_triage(v, "false_positive", "why", "bob") == (False, False)
      and v.triage_by == "alice" and v.triage_at == at)
check("the same verdict with no note is a no-op, note kept",
      record_triage(v, "false_positive", None, "bob") == (False, False)
      and v.triage_note == "why")
check("the same verdict with a new note records the note alone",
      record_triage(v, "false_positive", "better why", "bob") == (False, True)
      and (v.triage_note, v.triage_by) == ("better why", "bob"))
check("a new verdict with no note clears the old reason",
      record_triage(v, "true_positive", None, "carol") == (True, False)
      and v.triage_note is None and v.triage_by == "carol")


# ----------------------------------------------------------- end to end
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "ACME", "name": "ACME"}, token=admin)
st, r = call("/api/bulk", "POST", {"project": "ACME", "vulns": [
    {"host": "app.acme.example", "title": f"ACME check {i}",
     "severity": "medium", "external_id": f"acme-tn-{i}"} for i in range(4)]},
    token=admin)
check("four findings to triage", st == 200 and r["created"]["vulns"] == 4, f"{st} {r}")
st, lst = call("/api/vulns?project=ACME&limit=100", token=admin)
ids = sorted(i["id"] for i in lst["items"] if i["title"].startswith("ACME check"))
vid = ids[0]


def one(i):
    return call(f"/api/vulns/{i}", token=admin)[1] or {}


print("\n== the issue's repro ==")
x = one(vid)
check("an untriaged finding carries no note, by or at",
      (x.get("triage_note"), x.get("triage_by"), x.get("triage_at"))
      == (None, None, None), str(x)[:300])
NOTE = "untested by policy: DoS checks barred by RoE"
st, r = call(f"/api/vulns/{vid}/triage", "PATCH",
             {"triage": "verified_benign", "note": NOTE}, token=admin)
check("PATCH with a note succeeds",
      st == 200 and r.get("changed") == 1 and r.get("noted") == 0, f"{st} {r}")
x = one(vid)
check("GET returns the verdict AND the note",
      x.get("triage") == "verified_benign" and x.get("triage_note") == NOTE,
      str(x)[:300])
check("...with who and when", x.get("triage_by") == "root" and x.get("triage_at"),
      f"{x.get('triage_by')} {x.get('triage_at')}")
row = next(i for i in call("/api/vulns?project=ACME&limit=100", token=admin)[1]["items"]
           if i["id"] == vid)
check("...and list rows carry it too", row.get("triage_note") == NOTE, str(row)[:300])

print("\n== a note-only update ==")
first_at = x["triage_at"]
time.sleep(1.1)
st, r = call(f"/api/vulns/{vid}/triage", "PATCH",
             {"triage": "verified_benign", "note": "re-checked: catch-all 200s"},
             token=admin)
check("the same verdict with a new note is noted, not changed",
      st == 200 and r.get("changed") == 0 and r.get("noted") == 1, f"{st} {r}")
x = one(vid)
check("...the new note is stored and the time moved",
      x.get("triage_note") == "re-checked: catch-all 200s"
      and x.get("triage_at") != first_at, f"{x.get('triage_note')} {x.get('triage_at')}")
at2 = x["triage_at"]
st, r = call(f"/api/vulns/{vid}/triage", "PATCH",
             {"triage": "verified_benign", "note": "re-checked: catch-all 200s"},
             token=admin)
check("re-sending the same note is a no-op",
      st == 200 and r.get("changed") == 0 and r.get("noted") == 0, f"{st} {r}")
st, r = call(f"/api/vulns/{vid}/triage", "PATCH",
             {"triage": "verified_benign", "note": "   "}, token=admin)
check("a whitespace-only note counts as none",
      st == 200 and r.get("noted") == 0, f"{st} {r}")
x = one(vid)
check("...and neither touched the note or its time",
      x.get("triage_note") == "re-checked: catch-all 200s" and x.get("triage_at") == at2)

print("\n== the timeline keeps every rationale ==")
st, tl = call("/api/targets/ACME/app.acme.example/timeline?kind=vuln", token=admin)
mine = [e for e in (tl or {}).get("items", []) if e.get("source") == f"vuln:{vid}"
        and "triage" in e["summary"]]
details = {e["detail"] for e in mine}
check("both the first note and the note-only update are on it",
      {NOTE, "re-checked: catch-all 200s"} <= details, mine[:3])
check("...the note-only one says so",
      any(e["summary"].endswith("triage note (verified_benign)") for e in mine),
      [e["summary"] for e in mine])

print("\n== a new verdict replaces the reason ==")
st, r = call(f"/api/vulns/{vid}/triage", "PATCH", {"triage": "true_positive"},
             token=admin)
x = one(vid)
check("a verdict change with no note clears the old one's reason",
      r.get("changed") == 1 and x.get("triage") == "true_positive"
      and x.get("triage_note") is None and x.get("triage_by") == "root",
      str(x)[:300])

print("\n== bulk ==")
# ids[1] is already true_positive (no note); ids[2], ids[3] are untriaged.
call(f"/api/vulns/{ids[1]}/triage", "PATCH", {"triage": "true_positive"}, token=admin)
BULK = "confirmed by hand: default page exposes build string"
st, r = call("/api/vulns/triage", "POST",
             {"ids": ids[1:] + [99999999], "triage": "true_positive", "note": BULK},
             token=admin)
check("bulk triage reports moved, noted and refused apart",
      st == 200 and r.get("changed") == 2 and r.get("noted") == 1
      and r.get("refused") == [99999999], f"{st} {r}")
check("...and the one note is on every finding it touched",
      all(one(i).get("triage_note") == BULK and one(i).get("triage_by") == "root"
          for i in ids[1:]))

print("\n== the cap ==")
st, r = call(f"/api/vulns/{vid}/triage", "PATCH",
             {"triage": "true_positive", "note": "x" * 4001}, token=admin)
check("a note over 4000 characters is refused, not cut", st == 422, f"{st}")
check("...and nothing was written", one(vid).get("triage_note") is None)
st, r = call(f"/api/vulns/{vid}/triage", "PATCH",
             {"triage": "true_positive", "note": "y" * 4000}, token=admin)
check("exactly 4000 is accepted", st == 200 and r.get("noted") == 1, f"{st} {r}")
st, r = call("/api/vulns/triage", "POST",
             {"ids": ids, "triage": "false_positive", "note": "z" * 4001}, token=admin)
check("bulk is capped the same way", st == 422, f"{st}")

print("\n== severity routes keep their shape ==")
st, r = call(f"/api/vulns/{vid}/severity", "PATCH", {"severity": "low"}, token=admin)
check("a severity change still answers changed, with noted 0",
      st == 200 and r.get("changed") == 1 and r.get("noted") == 0, f"{st} {r}")

print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
_sys.exit(1 if fail else 0)
