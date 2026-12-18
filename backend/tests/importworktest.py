"""Deferred scan-import: the lock that sheds, and the worker that drains.

The result handler imports a scan inline only when no other import is
running; under concurrency it marks the task `import_state="pending"` and
the single `importwork` worker drains those one at a time, so a fleet
reporting large crawls at once cannot hold N parsed documents in memory
together. This suite proves the three moving parts:

  * the ordinary path still imports synchronously in the handler (the
    import lock is free, so `begin_if_free()` takes it and runs inline) —
    which is the contract every other suite that posts a result relies on;
  * `begin_if_free()` sheds (returns False without waiting) exactly when
    an import is already in flight;
  * the worker's `_cycle()` imports a `pending` task and clears it, with
    the same result an inline import would have produced.

The server's own import worker is left unstarted here
(`ODDJOB_IMPORT_WORKER=0` in runtests' SUITE_ENV) so this suite can drive
`_cycle()` by hand against the same database without the server draining
the `pending` task first.
"""

import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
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


def _nmap(ip, name):
    """A trimmed `nmap -oX` run naming one in-scope host and one open port."""
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -oX - -p 22 -T4 -sS {name}"
         start="1760000000" version="7.94">
<host starttime="1760000001">
<status state="up" reason="echo-reply"/>
<address addr="{ip}" addrtype="ipv4"/>
<hostnames><hostname name="{name}" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" method="table" conf="3"/></port>
</ports>
</host>
<runstats><finished time="1760000030" elapsed="29"/>
<hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "IMPWK", "name": "Import worker"}, token=admin)
call("/api/projects/IMPWK/scope", "POST",
     {"lines": ["198.51.100.0/24"]}, token=admin)
st, en = call("/api/ghosts?project=IMPWK", "POST", {"name": "impwk-agent"}, token=admin)
KEY = (en or {}).get("callback_key")
AID = ((en or {}).get("agent") or {}).get("id")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "droplet", "privileged": True, "tools": {"nmap": "7.94"}}, key=KEY)

print("== the ordinary path imports inline (lock free) ==")
# Nothing else is importing, so the handler takes the lock and imports in
# the request, exactly as it did before deferral existed. This is the
# contract every result-posting suite depends on.
st, task = call(f"/api/ghosts/{AID}/tasks?project=IMPWK", "POST",
                {"kind": "nmap", "args": {"targets": ["198.51.100.7"]}}, token=admin)
TID = (task or {}).get("id")
call(f"/api/ghosts/tasks/{TID}/start", "POST", {}, key=KEY)
st, done = call(f"/api/ghosts/tasks/{TID}/result", "POST",
                {"status": "done", "output": _nmap("198.51.100.7", "a.example.org"),
                 "stderr": "", "summary": "nmap over 1 target(s)", "exit_code": 0}, key=KEY)
check("the result is accepted", st == 200, f"status={st}")
imp = (done or {}).get("imported") or {}
check("and imported synchronously in the handler",
      imp.get("targets_created") == 1, f"imported={imp}")
check("and was not deferred", imp.get("deferred") is not True, str(imp)[:120])

# Everything below drives the worker and the lock in this process against
# the same database the server just wrote to.
import asyncio  # noqa: E402

from sqlalchemy import select  # noqa: E402

from app import importwork  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Agent, AgentTask, Project, Target  # noqa: E402


async def lock_sheds():
    print("== begin_if_free takes the lock when free, sheds when held ==")
    got = await importwork.begin_if_free()
    check("begin_if_free succeeds when no import is running", got is True)
    check("a second caller is shed, not blocked, while it is held",
          await importwork.begin_if_free() is False)
    importwork.end()
    got2 = await importwork.begin_if_free()
    check("and it is free again once released", got2 is True)
    if got2:
        importwork.end()


async def worker_drains():
    print("== the worker imports a pending task and clears it ==")
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == "IMPWK"))).scalar_one()
        ag = (await s.execute(
            select(Agent).where(Agent.project_id == pr.id))).scalars().first()
        # A second scan, in scope, marked as the handler would mark one it
        # shed under load: done, output present, waiting on the worker.
        t = AgentTask(
            project_id=pr.id, agent_id=ag.id, kind="nmap",
            args=json.dumps({"targets": ["198.51.100.8"]}),
            status="done", import_as="nmap",
            output=_nmap("198.51.100.8", "b.example.org"),
            import_state="pending")
        s.add(t)
        await s.commit()
        tid = t.id

    before = (await _target_count())
    did = await importwork.worker._cycle()
    check("a cycle reports it did work", did is True)

    async with SessionLocal() as s:
        t = await s.get(AgentTask, tid)
        check("the pending flag is cleared after import", t.import_state is None,
              f"import_state={t.import_state!r}")
        res = json.loads(t.import_result or "{}")
        check("the deferred import produced the same result as an inline one",
              res.get("targets_created") == 1, f"import_result={res}")
        tgt = (await s.execute(select(Target).where(
            Target.project_id == pr.id, Target.host == "b.example.org"))
            ).scalar_one_or_none()
        check("and the host it discovered is now a target", tgt is not None)

    check("a host was actually created by the drain",
          (await _target_count()) == before + 1)

    # Nothing left pending: the next cycle finds nothing and says so.
    did2 = await importwork.worker._cycle()
    check("a cycle with nothing pending reports no work", did2 is False)


async def _target_count():
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == "IMPWK"))).scalar_one()
        return len((await s.execute(
            select(Target.id).where(Target.project_id == pr.id))).scalars().all())


asyncio.run(lock_sheds())
asyncio.run(worker_drains())

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
