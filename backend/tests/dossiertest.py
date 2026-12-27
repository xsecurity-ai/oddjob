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
from app.agent import remediate, writeback
from app.agent.tools import build, run
from app.db import SessionLocal
from app.models import (
    AgentMission,
    AgentSession,
    AgentTask,
    Event,
    ExplorationAnchor,
    ExplorationNode,
    IntelFile,
    LogbookEntry,
    Poc,
    Project,
    Service,
    Target,
    TargetWafObservation,
    User,
    Vuln,
    WebAddress,
    utcnow,
)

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


def regressions():
    print("== the edges ==")
    import time
    start = time.monotonic()
    dossier._words("a-" * 100_000 + "0" * 100_000)
    check("finding hosts in a long string is quick", time.monotonic() - start < 1)
    check("ports and schemes are stripped",
          {"a.acme.example", "198.51.100.7"} <= set(dossier._words(
              "see https://a.acme.example:8443/x and 198.51.100.7:22.")))
    check("aliases are decoded, not spelled out",
          dossier._names(Target(host="a.acme.example",
                                hostnames='["www.acme.example"]', addresses=[]))
          == ["a.acme.example", "www.acme.example"])


async def edges(pid: int, user, tid: int):
    print("== aliases, addresses, shared secrets, failed runs ==")
    async with SessionLocal() as s:
        t = await s.get(Target, tid)
        was, t.hostnames = t.hostnames, '["alias.acme.example"]'
        await s.flush()
        for word in ("alias.acme.example", HOST):
            got = await dossier.resolve(s, [word], Target.project_id == pid)
            check(f"{word} resolves to the target", [x.id for x in got] == [tid])
        other = Target(project_id=pid, host="other.acme.example")
        s.add(other)
        await s.flush()
        await s.commit()
        other_id = other.id
    st, got = call("/api/secrets/finding?project=ACME", "POST",
                   {"host": "other.acme.example", "title": "key", "severity": "low",
                    "secret": "Zq7-plainly-unlabelled-value"}, token=ADMIN)
    check("secret filed on the other host", st in (200, 201), (st, got))
    async with SessionLocal() as s:
        t = await s.get(Target, tid)
        said = (await dossier.cleaner(s, t)).free("saw Zq7-plainly-unlabelled-value")
        check("a key found on another host is replaced",
              "Zq7-plainly" not in said, said)
        task = AgentTask(project_id=pid, kind="replay", status="queued",
                         args=json.dumps({"url": f"https://{HOST}/"}))
        s.add(task)
        await s.flush()
        with writeback.acting(f"assistant({user.username})"):
            await writeback.queued(s, pid, task)
        task.status, task.error = "failed", "connection refused"
        await s.commit()
        await writeback.finished(s, task.id)
        row = (await s.execute(select(LogbookEntry).where(
            LogbookEntry.auto_key == f"ai-task:{task.id}:{tid}"))).scalar_one_or_none()
        check("a failed replay is recorded",
              row is not None and row.outcome == "inconclusive")
        t = await s.get(Target, tid)
        t.hostnames = was
        await s.delete(await s.get(Target, other_id))
        await s.commit()


def ipv6():
    words = dossier._words("inspect 2001:db8:: and ::1. also host.acme.example:")
    check("IPv6 keeps its colons",
          {"2001:db8::", "::1", "host.acme.example"} <= set(words), words)


async def main():
    regressions()
    ipv6()
    call("/api/facts?project=ACME", "POST",
         {"kind": "fact", "subject": HOST + "0", "body": "belongs-to-seventy"},
         token=ADMIN)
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

        check("a longer address's fact is not this host's",
              "belongs-to-seventy" not in await dossier.build(s, target, [pr.id]))

        print("== an id points at its host ==")
        finding = (await s.execute(select(Vuln.id).where(
            Vuln.target_id == target.id).limit(1))).scalar_one()
        touched: set[int] = set()
        fresh = {t.name: t for t in build(s, pr, user, True, role="admin",
                                          touched=touched)}
        got = json.loads(_body(await run(fresh["get_finding"], {"finding_id": finding})))
        check("get_finding carries the record",
              HOST in got.get("target_record", {}) and touched == {target.id}, list(got))

        print("== no duplicates ==")
        for url in ("/login", "/admin", "/admin"):
            await run(tools["add_logbook_entry"],
                      {"host": HOST, "action": "same check", "outcome": "failure",
                       "url": url})
        check("another URL is another attempt", len((await s.execute(
            select(LogbookEntry.id).where(LogbookEntry.action == "same check"))).all()) == 2)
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

    async with SessionLocal() as s:
        first = (await s.execute(select(Target.id).where(Target.host == HOST))).scalar_one()
    await edges(pr.id, user, first)

    print("== a mission leaves itself on the hosts it touched ==")
    async with SessionLocal() as s:
        thread = AgentSession(project_id=pr.id, opened_by_id=user.id, title="m")
        s.add(thread)
        await s.flush()
        m = AgentMission(project_id=pr.id, session_id=thread.id, owner_id=user.id,
                         goal="look around", status="running", max_turns=1,
                         max_tokens=1000, deadline=utcnow(), next_run_at=utcnow())
        s.add(m)
        await s.flush()
        tid_ = (await s.execute(select(Target.id).where(Target.host == HOST))).scalar_one()
        await writeback.mission_touched(s, m, [tid_])
        m.status, m.report = "done", "nothing exposed"
        await writeback.mission_ended(s, m)
        await s.commit()
        rows = (await s.execute(select(LogbookEntry).where(
            LogbookEntry.auto_key == f"mission:{m.id}:{tid_}"))).scalars().all()
    check("one entry, ending with the report", len(rows) == 1
          and "ended: done" in rows[0].action and "nothing exposed" in rows[0].detail,
          [(r.action, r.detail) for r in rows])

    print("== every section reads what it is for ==")
    # `build` answers a failed section with a line and a log entry, so each
    # is called on its own here, on a host that has something for all of them.
    full = "198.51.100.70"
    call("/api/targets?project=ACME", "POST", {"host": full}, token=ADMIN)
    call("/api/vulns?project=ACME", "POST",
         {"host": full, "title": "Example issue", "severity": "low"}, token=ADMIN)
    call(f"/api/targets/ACME/{full}/logbook", "POST",
         {"action": "looked at it", "outcome": "failure"}, token=ADMIN)
    call("/api/facts?project=ACME", "POST",
         {"kind": "fact", "subject": full, "body": "example"}, token=ADMIN)
    async with SessionLocal() as s:
        t = (await s.execute(select(Target).where(Target.host == full))).scalar_one()
        finding = (await s.execute(select(Vuln).where(Vuln.target_id == t.id))).scalar_one()
        finding.triage_note, t.notes = "why", "a note"
        node = ExplorationNode(project_id=pr.id, node_type="idea", title="try the example")
        s.add_all([
            node,
            Poc(target_id=t.id, vuln_id=finding.id, title="proof", template="true",
                exit_code=0, validated_at=utcnow()),
            Service(target_id=t.id, port=443, protocol="tcp", state="open", banner="hello"),
            AgentTask(project_id=pr.id, kind="nmap", status="done", summary="1 port",
                      args=json.dumps({"targets": [full]})),
            Event(target_id=t.id, kind="note", at=utcnow(), summary="a note"),
            WebAddress(target_id=t.id, url=f"https://{full}/", url_hash="a", exchange_hash="b",
                       path="/", title="Home", has_login=True),
            *(TargetWafObservation(target_id=t.id, project_id=pr.id, endpoint="/login",
                                   product=product, observed_result=result)
              for product, result in (("Example Edge", "blocked"), (None, None))),
            IntelFile(target_id=t.id, path="README.md", body="example", revision=1,
                      updated_by="root", source="person")])
        await s.flush()
        s.add(ExplorationAnchor(project_id=pr.id, node_id=node.id, target_id=t.id))
        await s.commit()
        clean = await dossier.cleaner(s, t)
        for name, _, builder, _ in dossier.SECTIONS:
            try:
                async with s.begin_nested():
                    lines, wrong = await builder(s, t, [pr.id], clean), None
            except Exception as e:
                lines, wrong = [], f"{type(e).__name__}: {e}"
            check(name, lines and wrong is None, wrong or "nothing in it")
            if name == "web":
                check("with the WAF seen on it",
                      any("Example Edge on /login (blocked)" in x for x in lines), lines)
        rec = await dossier.build(s, t, [pr.id], max_chars=dossier.MAX_CHARS)
        check("the whole record has them all",
              "could not be read" not in rec and "none recorded" not in rec, rec)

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
