"""Work for a target that is only on IPv6 waits for a Ghost whose IPv6 works.

An IPv4-only Ghost given such a target cannot reach it, and would report it
as down. Driven over HTTP as Ghosts do it: register, beat, take work.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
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


def sql(q, *args):
    with connect(os.environ["ODDJOB_DATABASE_URL"]) as c:
        cur = c.execute(q, args)
        return cur.fetchall() if cur.description else None


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "SIX", "name": "IPv6"}, token=admin)
NAMES = {}
NAME = "v6.acme.example"
for host, ip in ((NAME, "2001:db8::5"), ("both.acme.example", "192.0.2.7")):
    st, _ = call("/api/targets?project=SIX", "POST", {"host": host, "ip_addresses": [ip]}, token=admin)
    check(f"target {host}", st == 201, str(st))


def register(key, name, **ipv6):
    return call("/api/ghosts/register", "POST",
                {"platform": "linux", "arch": "amd64", "version": "test",
                 "hostname": name, "privileged": True, "outbound_ip": "192.0.2.50",
                 "tools": {"nmap": "7"}, **ipv6}, key=key)


def ghost(name, **ipv6):
    _, g = call("/api/ghosts?project=SIX", "POST", {"name": name}, token=admin)
    st, _ = register(g["callback_key"], name, **ipv6)
    check(f"{name} registers", st == 200, str(st))
    NAMES[name] = g["agent"]["id"]
    return g["callback_key"], NAMES[name]


def beat(key, **ipv6):
    _, hb = call("/api/ghosts/heartbeat", "POST",
                 {"ready": True, "slots_free": 20, "capacity": 20,
                  "running_tasks": [], **ipv6}, key=key)
    return [t["id"] for t in (hb or {}).get("tasks") or []]


def queue(targets, agent=None, kind="httpx"):
    where = f"/{agent}" if agent else ""
    st, t = call(f"/api/ghosts{where}/tasks?project=SIX", "POST",
                 {"kind": kind, "args": {"targets": targets}}, token=admin)
    assert st == 201, (st, t)
    return t


def done(key, *ids):
    for i in ids:
        call(f"/api/ghosts/tasks/{i}/result", "POST",
             {"status": "done", "output": "[]", "stderr": "", "summary": "done",
              "exit_code": 0}, key=key)


def row(name):
    return next(g for g in call("/api/ghosts?project=SIX", token=admin)[1]
                if g["id"] == NAMES[name])


print("== what a Ghost says ==")
four, four_id = ghost("four", ipv6_ok=False, ipv6_note="no route")
old, _ = ghost("old")
g = row("four")
check("no IPv6, and why", g["ipv6_ok"] is False and g["ipv6_note"] == "no route")
check("the IPv4 address stays its own field", g["outbound_ip"] == "192.0.2.50"
      and g["outbound_ipv6"] is None, str(g["outbound_ip"]))
check("an old build has not said", row("old")["ipv6_ok"] is None)

print("== nobody has IPv6 ==")
first = queue([NAME])
check("queueing says it will wait", "working IPv6" in (first["warning"] or ""),
      str(first["warning"]))
waiting = [first["id"]] + [
    queue([f"2001:db8::{i:x}"])["id"] for i in range(16, 76)]     # over a full window
both = queue([NAME, "both.acme.example"])
check("a mixed list is not held back", not both["warning"], str(both["warning"]))
got = beat(four) + beat(old)
got += beat(four) + beat(old)
check("other work behind a full window of it is still found", got == [both["id"]], str(got))
sql("UPDATE agent_tasks SET created_at = created_at - interval '2 hours'")
h = call("/api/health/site", token=admin)[1]
w = h["waiting_work"]
check("health lists it as waiting, with the reason",
      w["count"] == len(waiting) and "working IPv6" in w["tasks"][0]["reason"], str(w)[:300])

print("== addressed to one without it ==")
pinned = queue(["[2001:db8::9]:8443"], agent=four_id)
check("queueing says so", "has no working IPv6" in (pinned["warning"] or ""),
      str(pinned["warning"]))
check("it is not handed over", beat(four) == [])

print("== one arrives ==")
six, _ = ghost("six", ipv6_ok=True, outbound_ipv6="2001:db8:9::1", ipv6_note="connected")
check("its IPv6 address is shown beside the IPv4 one",
      (row("six")["outbound_ipv6"], row("six")["outbound_ip"])
      == ("2001:db8:9::1", "192.0.2.50"))
got = beat(six)
check("it takes the work", got and set(got) <= set(waiting), str(got))
check("nothing more is said to wait but the pinned one",
      call("/api/health/site", token=admin)[1]["waiting_work"]["count"] == 0)
sql("UPDATE agent_tasks SET created_at = created_at - interval '2 hours' WHERE id = %s",
    pinned["id"])
w = call("/api/health/site", token=admin)[1]["waiting_work"]
check("...which is, once it is an hour old", w["count"] == 1
      and w["tasks"][0]["reason"].startswith("its Ghost has no working IPv6"), str(w)[:300])
done(six, *got)

print("== things change ==")
check("a beat without the fields changes nothing", beat(six) is not None
      and row("six")["ipv6_ok"] is True)
beat(six, ipv6_ok=False, ipv6_note="timed out " * 100)
check("IPv6 that stops working is recorded", row("six")["ipv6_ok"] is False
      and row("six")["outbound_ipv6"] is None)
check("the pinned Ghost gains IPv6 and gets its task",
      pinned["id"] in beat(four, ipv6_ok=True, outbound_ipv6="2001:db8:9::2"))

print("== an httpx flag no Ghost has ==")
st, out = call("/api/ghosts/tasks?project=SIX", "POST", {
    "kind": "httpx", "args": {"targets": ["both.acme.example"], "extra": "-H X:1"}},
    token=admin)
check("is refused with what to use", st == 422 and "headers" in str(out), f"{st} {out}")

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
