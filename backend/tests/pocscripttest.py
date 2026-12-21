"""Script proofs (python, bash): stored, checked, approved, gated.

The rules under test, from app/pocscript.py:
  - a script is checked on the way in (python is compiled);
  - it does not run until a person approves its exact text;
  - any edit un-approves it;
  - the claim re-checks, so a hand-queued `poc` task carrying an
    unapproved script is refused at dispatch, not run;
  - an old Ghost is never handed a script.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

from app import pocscript

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8099")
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


print("== the rules, as functions ==")
try:
    pocscript.check("python", "def (:")
    check("...syntax error raises", False)
except pocscript.ScriptRejected as e:
    check("...syntax error raises, naming the line", "line 1" in str(e), str(e))
try:
    pocscript.check("bash", "   ")
    check("an empty script is refused", False)
except pocscript.ScriptRejected:
    check("an empty script is refused", True)
check("CRLF is normalised", pocscript.check("bash", "exit 0\r\n") == "exit 0\n")


class _P:
    def __init__(self, lang, text, sha):
        self.language, self.template, self.approved_sha256 = lang, text, sha


check("a template needs no approval", pocscript.approved(_P("nuclei", "x", None)))
check("an unapproved script is not approved",
      not pocscript.approved(_P("bash", "exit 0", None)))
check("an approved script is",
      pocscript.approved(_P("bash", "exit 0", pocscript.sha256("exit 0"))))
check("a changed script is not",
      not pocscript.approved(_P("bash", "exit 1", pocscript.sha256("exit 0"))))

print("\n== the API ==")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "PSCR", "name": "Script proofs"}, token=admin)
call("/api/projects/PSCR/scope", "POST", {"lines": ["web.acme.example"]}, token=admin)
call("/api/targets?project=PSCR", "POST", {"host": "web.acme.example"}, token=admin)

st, r = call("/api/pocs?project=PSCR", "POST",
             {"host": "web.acme.example", "title": "bad", "language": "python",
              "template": "def (:"}, token=admin)
check("a python script that does not compile is refused at create",
      st == 422 and "syntax" in str(r), f"{st} {r}")

SCRIPT = 'curl -fsS "$POC_URL/admin" | grep -q Dashboard\n'
st, r = call("/api/pocs?project=PSCR", "POST",
             {"host": "web.acme.example", "title": "admin panel",
              "language": "bash", "template": SCRIPT}, token=admin)
check("a bash proof is created", st == 201 and r.get("language") == "bash", f"{st} {r}")
PID = (r or {}).get("id")

st, d = call(f"/api/pocs/{PID}?project=PSCR", token=admin)
check("it reads back as an unapproved bash script",
      st == 200 and d["language"] == "bash" and d["approved"] is False
      and d["script_sha256"] == pocscript.sha256(SCRIPT), f"{st} {d}")

st, r = call(f"/api/pocs/{PID}/run?project=PSCR", "POST", {}, token=admin)
check("running it unapproved is refused, saying so",
      st == 409 and "approved" in str(r), f"{st} {r}")

st, r = call(f"/api/pocs/{PID}/approve?project=PSCR", "POST",
             {"sha256": "0" * 64}, token=admin)
check("approving a different text is refused", st == 409, f"{st} {r}")

st, d = call(f"/api/pocs/{PID}/approve?project=PSCR", "POST",
             {"sha256": pocscript.sha256(SCRIPT)}, token=admin)
check("approving the text that is there works, and names who",
      st == 200 and d["approved"] is True and d["approved_by"] == "root", f"{st} {d}")

st, d = call(f"/api/pocs/{PID}?project=PSCR", "PATCH",
             {"template": SCRIPT + "# changed\n"}, token=admin)
check("an edit un-approves it", st == 200 and d["approved"] is False, f"{st} {d}")
SCRIPT2 = SCRIPT + "# changed\n"
call(f"/api/pocs/{PID}/approve?project=PSCR", "POST",
     {"sha256": pocscript.sha256(SCRIPT2)}, token=admin)

st, d = call(f"/api/pocs/{PID}?project=PSCR", "PATCH",
             {"template": "print(1)\n", "language": "python"}, token=admin)
check("switching language works and un-approves",
      st == 200 and d["language"] == "python" and d["approved"] is False, f"{st} {d}")
call(f"/api/pocs/{PID}?project=PSCR", "PATCH",
     {"template": SCRIPT2, "language": "bash"}, token=admin)

st, r = call("/api/pocs?project=PSCR", "POST",
             {"host": "web.acme.example", "title": "tmpl", "language": "nuclei"},
             token=admin)
st, r = call(f"/api/pocs/{r['id']}/approve?project=PSCR", "POST",
             {"sha256": "0" * 64}, token=admin)
check("a nuclei proof cannot be 'approved' (it does not need it)", st == 422, f"{st}")

print("\n== the claim: the gate nothing goes round ==")


def ghost(name, version):
    _st, g = call("/api/ghosts?project=PSCR", "POST", {"name": name}, token=admin)
    k = (g or {}).get("callback_key")
    call("/api/ghosts/register", "POST",
         {"platform": "linux", "arch": "amd64", "version": version,
          "hostname": name, "privileged": False}, key=k)
    return k


def beat(k):
    _st, hb = call("/api/ghosts/heartbeat", "POST",
                   {"ready": True, "slots_free": 5, "capacity": 5,
                    "running_tasks": []}, key=k)
    return list((hb or {}).get("tasks") or [])


def queue(args):
    st_, t = call("/api/ghosts/tasks?project=PSCR", "POST",
                  {"kind": "poc", "args": args}, token=admin)
    return t["id"] if st_ == 201 else (st_, t)


def task(tid):
    return call(f"/api/ghosts/tasks/{tid}?project=PSCR", token=admin)[1] or {}


old = ghost("old-ghost", "0.4.19")
# Approve the bash text again (switching back un-approved it).
call(f"/api/pocs/{PID}/approve?project=PSCR", "POST",
     {"sha256": pocscript.sha256(SCRIPT2)}, token=admin)
good = queue({"poc_id": PID, "url": "https://web.acme.example/",
              "template": SCRIPT2, "language": "bash"})
got = beat(old)
check("an old Ghost is not handed a script",
      all(t.get("id") != good for t in got), str([t.get("id") for t in got]))
check("...and it stays queued for a current one",
      task(good).get("raw_status") == "queued", task(good).get("raw_status"))

new = ghost("new-ghost", "0.4.21")
forged = queue({"poc_id": PID, "url": "https://web.acme.example/",
                "template": "rm -rf / # not what was approved\n",
                "language": "bash"})
orphan = queue({"url": "https://web.acme.example/",
                "template": "exit 0\n", "language": "python"})
ids = [t.get("id") for t in beat(new)]
check("a current Ghost gets the approved script", good in ids, str(ids))
check("a hand-queued script that is not the approved text is never handed out",
      forged not in ids, str(ids))
check("...it is failed, with the reason",
      task(forged).get("raw_status") == "failed"
      and "approved" in (task(forged).get("notes") or ""), task(forged))
check("a script that names no proof is refused too",
      orphan not in ids and task(orphan).get("raw_status") == "failed", task(orphan))

print("\n== the result ==")
out = json.dumps({"poc": {"target": "https://web.acme.example/", "language": "bash",
                          "exit_code": 0, "verdict": "reproduced", "why": "",
                          "output": "Dashboard found"}})
st, r = call(f"/api/ghosts/tasks/{good}/result", "POST",
             {"status": "done", "output": out, "stderr": "", "summary": "poc",
              "exit_code": 0}, key=new)
st, d = call(f"/api/pocs/{PID}?project=PSCR", token=admin)
check("a reproduced script run confirms the proof, keeping its output",
      d.get("exit_code") == 0 and "Dashboard found" in (d.get("verdict") or ""), d)

print("\n== Ghost versions ==")
check("versions compare as numbers, not text",
      pocscript.version_ok("0.4.100") and not pocscript.version_ok("0.3.99")
      and pocscript.version_ok("v1.0.0"))
check("a hand-built (dev) or unparseable version is trusted",
      pocscript.version_ok("dev") and pocscript.version_ok(None))

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
