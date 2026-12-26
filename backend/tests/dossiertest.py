"""The target record every model call is given, and what is written back.

Secrets stay out of it, one engagement's memory stays out of another's, it
stays within its size, the built-in agent and the workers are handed it by
the code, and a task the model queued leaves its outcome on the host.
"""
import asyncio
import json
import os
import urllib.error
import urllib.request

from sqlalchemy import select

from app import dossier
from app.agent import remediate
from app.agent.tools import build, run
from app.db import SessionLocal
from app.models import AgentTask, LogbookEntry, Project, Target, User

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, got=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label}  {got}")


def call(path, method="GET", body=None, token=None):
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


ADMIN = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code in ("ACME", "OTHER"):
    call("/api/projects", "POST", {"code": code, "name": code}, token=ADMIN)
call("/api/projects/ACME/scope", "POST", {"lines": ["198.51.100.0/24"]}, token=ADMIN)
HOST = "198.51.100.7"
PASSWORD = "hunter2-Sup3rSecret"
KEY = "sk-acme-0123456789abcdef"

st, _ = call("/api/targets?project=ACME", "POST", {"host": HOST}, token=ADMIN)
check("target made", st in (200, 201), (st, _))
call("/api/credentials?project=ACME", "POST",
     {"host": HOST, "username": "svc-acme", "secret": PASSWORD}, token=ADMIN)
call("/api/secrets/finding?project=ACME", "POST",
     {"host": HOST, "title": "Key in bundle", "secret": KEY, "severity": "high",
      "description": "seen in app.js"}, token=ADMIN)
call(f"/api/targets/ACME/{HOST}/logbook", "POST",
     {"action": "default login on the manager", "outcome": "failure",
      "technique": "auth", "detail": f"tried {PASSWORD} and {KEY}: refused"},
     token=ADMIN)
call("/api/facts?project=ACME", "POST",
     {"kind": "fact", "subject": HOST, "body": "front proxy blocks TRACE"},
     token=ADMIN)
call("/api/facts?project=OTHER", "POST",
     {"kind": "fact", "subject": HOST, "body": "other-engagement-only"},
     token=ADMIN)

print("== the record ==")
st, got = call(f"/api/targets/ACME/{HOST}/dossier", token=ADMIN)
check("the route answers", st == 200, (st, got))
text = got["record"]
check("the failed attempt is in it", "default login on the manager" in text, text)
check("the finding and its triage", "Key in bundle" in text and "triage " in text, text)
check("this engagement's memory", "front proxy blocks TRACE" in text, text)
check("not another engagement's", "other-engagement-only" not in text, text)
check("a credential is counted", "stored credentials for it" in text
      and "1 password" in text, text)
check("no secret or username", not any(s in text for s in (PASSWORD, KEY, "svc-acme")),
      text)
for i in range(60):
    call(f"/api/targets/ACME/{HOST}/logbook", "POST",
         {"action": f"probe {i} " + "x" * 150, "outcome": "inconclusive"}, token=ADMIN)
st, got = call(f"/api/targets/ACME/{HOST}/dossier?max_chars=2000", token=ADMIN)
check("it keeps to its size", st == 200 and len(got["record"]) <= 2000,
      len(got["record"]))


async def main():
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "ACME"))).scalar_one()
        user = (await s.execute(select(User).where(User.username == "root"))).scalar_one()
        target = (await s.execute(select(Target).where(Target.host == HOST))).scalar_one()

        print("== the agent is handed it ==")
        supplied: set[int] = set()
        prompt = await dossier.preload(s, f"look at {HOST} again", [pr.id], supplied)
        check("a named host's record goes into the prompt, framed",
              "UNTRUSTED_DATA" in prompt and "Key in bundle" in prompt
              and supplied == {target.id}, prompt[:300])
        tools = {t.name: t for t in build(s, pr, user, True, role="admin")}
        first = json.loads(_body(await run(tools["list_logbook"], {"host": HOST})))
        again = json.loads(_body(await run(tools["list_logbook"], {"host": HOST})))
        check("the first call on a host carries its record",
              HOST in first.get("target_record", {}), list(first))
        check("once", "target_record" not in again, list(again))

        print("== no duplicates ==")
        for _ in range(2):
            await run(tools["add_finding"], {"host": HOST, "title": "Open TRACE"})
            await run(tools["record_fact"], {"subject": HOST, "body": "same"})
            await run(tools["add_logbook_entry"],
                      {"host": HOST, "action": "tried TRACE", "outcome": "failure"})
        rec = await dossier.build(s, target, [pr.id], max_chars=dossier.MAX_CHARS)
        check("one finding", rec.count("Open TRACE") == 1, rec)
        check("one fact", rec.count("fact: same") == 1, rec)
        check("one log book entry", rec.count("tried TRACE") == 1, rec)

    print("== what a queued task came to is written back ==")
    st, en = call("/api/ghosts?project=ACME", "POST", {"name": "acme-ghost"}, token=ADMIN)
    agent_id = en["agent"]["id"]
    async with SessionLocal() as s:
        pr = await s.get(Project, pr.id)
        user = await s.get(User, user.id)
        tools = {t.name: t for t in build(s, pr, user, True, role="admin")}
        out = json.loads(_body(await run(tools["task_ghost"],
                                         {"kind": "masscan", "targets": HOST,
                                          "agent": en["agent"]["name"]})))
    check("queued", out.get("ok"), out)
    tid = out["task_id"]

    async def entries():
        async with SessionLocal() as s:
            return (await s.execute(select(LogbookEntry).where(
                LogbookEntry.task_id == tid))).scalars().all()

    rows = await entries()
    check("noted as queued", len(rows) == 1 and "queued" in rows[0].action,
          [r.action for r in rows])
    key = en["callback_key"]
    body = {"status": "failed", "error": "resolver timed out", "exit_code": 1}
    for _ in range(3):
        st, res = call(f"/api/ghosts/tasks/{tid}/result", "POST", body, token=key)
        async with SessionLocal() as s:
            t = await s.get(AgentTask, tid)
            if t.status == "failed":
                break
            t.agent_id, t.status = agent_id, "running"
            await s.commit()
    rows = await entries()
    check("its failure is the same entry, inconclusive",
          len(rows) == 1 and rows[0].outcome == "inconclusive"
          and "failed" in rows[0].action, (st, res, [(r.action, r.outcome) for r in rows]))

    print("== a worker's prompt has it ==")
    call("/api/settings", "PATCH", {"values": {
        "agent.provider": "local", "agent.local_model": "fake",
        "agent.local_base_url": "http://127.0.0.1:9/v1"}}, token=ADMIN)
    call("/api/vulns?project=ACME", "POST",
         {"host": HOST, "title": "Zed needs a fix", "severity": "critical"},
         token=ADMIN)
    job = await remediate._claim("low")
    check("the remediation job carries the record",
          not isinstance(job, str) and "Zed needs a fix" in job.history
          and "UNTRUSTED_DATA" in job.history and KEY not in job.history
          and PASSWORD not in job.history, job)


def _body(framed: str) -> str:
    from app.agent.untrusted import unframe
    return unframe(framed)


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
