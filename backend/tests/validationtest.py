"""A finding from a tool or a model is not a vulnerability until validated.

What is asserted, rule by rule (app/holding.py, app/agent/validator.py,
app/agent/triage.py):

  * with no model, or no Ghost able to cage a script, publishing is as it
    always was, marked `not_validated`;
  * with both, it is held: no list, count or export shows it;
  * a person entering a finding is not held; a model (in-product or MCP) is;
  * only a positive disproof suppresses; everything else publishes;
  * a suppressed finding is not recreated by a re-scan, and only a person
    signed in can publish it;
  * a secret never reaches a prompt;
  * AI triage never overwrites a person, and only calls false_positive on a
    disproof.

The server's workers are off (runtests.py); this drives them with a fake
model and finishes Ghost tasks by writing their rows.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c:
        ok += 1
        print(f"  PASS  {l}")
    else:
        fail += 1
        print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None, headers=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "VAL", "name": "Validation"}, token=admin)
# A named host in the scope list becomes a target.
call("/api/projects/VAL/scope", "POST", {"lines": ["app.acme.example"]},
     token=admin)

from sqlalchemy import select  # noqa: E402

from app import holding, pocapproval, pocscript, redact, secretcrypto, toolrun  # noqa: E402
from app.agent import pocbuild, providers, triage, validator  # noqa: E402
from app.agent.tools import build  # noqa: E402
from app.agent.tools import run as run_tool  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentSession,
    AgentTask,
    Approval,
    FindingSecret,
    Poc,
    Project,
    Target,
    User,
    Vuln,
)
from app.routers.agents import _script_refusal  # noqa: E402
from app.vulnquery import upsert_vuln  # noqa: E402

SCRIPT = "#!/usr/bin/env bash\ncurl -s \"$POC_URL\" >/dev/null || exit 2\nexit 0\n"
#: What the fake model answers, by which prompt it was given.
ANSWERS = {"poc": SCRIPT, "judge": "VERDICT: inconclusive\nREASON: unclear",
           "triage": "VERDICT: needs_investigating\nREASON: not shown\nQUOTE:"}
PROMPTS: list[str] = []
BOOM = False
#: Not shaped like any real key.
FAKE_SECRET = "<<not-a-real-key>>"


async def fake_chat(token, model, system, messages, *a, **k):
    if BOOM:
        raise RuntimeError("model down")
    PROMPTS.append(system + "\n" + messages[0]["content"])
    kind = ("judge" if system == pocbuild.JUDGE else
            "triage" if system == triage.SYSTEM else "poc")
    return SimpleNamespace(text=ANSWERS[kind], usage=None, turns=1,
                           stop_reason="end_turn", history=[], steps=[])


providers.openai_chat = providers.anthropic_chat = fake_chat


async def project(s):
    return (await s.execute(select(Project).where(Project.code == "VAL"))).scalar_one()


async def tool_finding(title, **kw):
    """As a scanner import writes one: nobody's origin."""
    async with SessionLocal() as s:
        t = (await s.execute(select(Target).where(
            Target.host == "app.acme.example"))).scalar_one()
        v = Vuln(target_id=t.id, title=title, severity=kw.pop("severity", "high"),
                 **kw)
        s.add(v)
        await s.commit()
        return v.id


async def get(vid):
    async with SessionLocal() as s:
        return await s.get(Vuln, vid, execution_options=holding.SEE)


def listed():
    return {v["title"] for v in call("/api/vulns?project=VAL&limit=500",
                                     token=admin)[1]["items"]}


async def ghost(online=True, sandbox=True):
    async with SessionLocal() as s:
        pr = await project(s)
        a = (await s.execute(select(Agent).where(Agent.project_id == pr.id))
             ).scalars().first()
        if a is None:
            a = Agent(project_id=pr.id, name="ghost-val", callback_key_hash="x")
            s.add(a)
        a.status = "online" if online else "offline"
        a.version = "0.15.0"
        a.tools = json.dumps({"script_sandbox": "1"} if sandbox else {})
        await s.commit()


async def model(on=True):
    call("/api/settings", "PATCH", {"values": {
        "agent.provider": "local",
        "agent.local_base_url": "http://127.0.0.1:9/v1" if on else "",
        "agent.local_model": "fake"}}, token=admin)


async def step(now=None):
    async with SessionLocal() as s:
        pid = (await project(s)).id
    return await validator.project_cycle(pid, now)


async def finish(vid, code, output="", status="done"):
    async with SessionLocal() as s:
        v = await s.get(Vuln, vid, execution_options=holding.SEE)
        t = await s.get(AgentTask, v.validation_task_id)
        t.status = status
        t.output = json.dumps({"poc": {"exit_code": code, "output": output,
                                       "why": "it could not tell"}})
        await s.commit()


async def through(title, code, output="", status="done", judge=None,
                  read=False, **kw):
    """File a tool finding and take it all the way. -> the row. `read`: a
    person approved the script."""
    vid = await tool_finding(title, **kw)
    await step()
    v = await get(vid)
    if v.validation_state != holding.VALIDATING:
        return v
    await finish(vid, code, output, status)
    if read:
        async with SessionLocal() as s:
            (await s.get(Poc, v.validation_poc_id,
                         execution_options=holding.SEE)).auto_approved = False
            await s.commit()
    if judge:
        ANSWERS["judge"] = judge
    await step()
    return await get(vid)


async def main():
    global BOOM
    print("\n--- nothing to validate with: published, marked ---")
    vid = await tool_finding("No model at all")
    v = await get(vid)
    check("published as not validated", v.validation_state == holding.NOT_VALIDATED
          and "No model at all" in listed(), v.validation_state)
    await model()
    await ghost(sandbox=False)
    v = await get(await tool_finding("No sandbox ghost"))
    check("a Ghost that cannot cage a script does not count",
          v.validation_state == holding.NOT_VALIDATED, v.validation_state)

    print("\n--- held ---")
    await ghost()
    vid = await tool_finding("Held one", external_id="ext-held")
    v = await get(vid)
    check("a tool's finding is a candidate", v.validation_state == holding.CANDIDATE)
    check("it is not in the findings list", "Held one" not in listed())
    check("nor readable by id",
          call(f"/api/vulns/{vid}?project=VAL", token=admin)[0] == 404)
    check("an ordinary query does not return it", await ordinary(vid) is None)
    for path in ("/api/vulns/by-title?project=VAL",
                 "/api/vulns/by-target?project=VAL", "/api/targets?project=VAL",
                 "/api/targets/VAL/app.acme.example",
                 "/api/targets/VAL/app.acme.example/timeline",
                 "/api/targets/VAL/app.acme.example/dossier",
                 "/api/timeline?project=VAL", "/api/overview", "/api/stats?project=VAL",
                 "/api/projects/VAL"):
        code, doc = call(path, token=admin)
        if code == 404:
            continue
        doc = json.dumps(doc)
        check(f"not named by {path.split('?')[0]}",
              code == 200 and "Held one" not in doc, f"{code} {doc[:600]}")
    # Two are published at this point; the held one must not make three.
    row = call("/api/vulns/by-target?project=VAL", token=admin)[1]["items"][0]
    check("nor counted against its host", row["total"] == 2 and row["high"] == 2, row)
    st = call("/api/validation?project=VAL", token=admin)[1]
    check("the queue shows it", [i["title"] for i in st["items"]] == ["Held one"], st)
    check("and says both halves are there",
          st["model_configured"] and st["ghost_online"])

    print("\n--- who entered it ---")
    s, body = call("/api/vulns?project=VAL", "POST",
                   {"host": "app.acme.example", "title": "By hand",
                    "severity": "low"}, token=admin)
    check("a person's finding is not held",
          s == 201 and body["validation_state"] is None and "By hand" in listed(), body)
    s, body = call("/api/vulns?project=VAL", "POST",
                   {"host": "app.acme.example", "title": "From MCP",
                    "severity": "low"}, token=admin,
                   headers={"X-Oddjob-Origin": "agent"})
    check("a model's is", s == 201 and body["validation_state"] == holding.CANDIDATE
          and "From MCP" not in listed(), body)
    async with SessionLocal() as s_:
        await s_.delete(await s_.get(Vuln, body["id"], execution_options=holding.SEE))
        await s_.commit()

    print("\n--- reproduced ---")
    await step()
    v = await get(vid)
    check("a proof is written and running", v.validation_state == holding.VALIDATING,
          v.validation_state)
    async with SessionLocal() as s_:
        task = await s_.get(AgentTask, v.validation_task_id)
        args = json.loads(task.args)
        poc = await s_.get(Poc, v.validation_poc_id, execution_options=holding.SEE)
        check("the run is marked unattended",
              args.get("unattended") is True and args["language"] == "bash", args)
        check("its proof is hidden with it and approved for this text",
              poc.held and poc.auto_approved and pocscript.approved(poc))
    await finish(vid, 0, "server replied with the admin page")
    await step()
    v = await get(vid)
    check("exit 0 publishes it as validated",
          v.validation_state == holding.VALIDATED and "Held one" in listed())
    check("with the evidence", "admin page" in (v.validation_evidence or ""))
    check("and queues it for AI triage", v.ai_triage_queued_at is not None)

    print("\n--- only a positive disproof suppresses ---")
    for title, code, out, status, why in (
            ("exit one, no disproof", 1, "nothing found", "done", "DISPROVED absent"),
            ("could not test", 2, "", "done", "exit 2"),
            ("run failed", None, "", "failed", "task failed"),
            ("claimed disproof", 1, "DISPROVED: maybe", "done", "judge says no")):
        v = await through(title, code, out, status,
                          judge="VERDICT: inconclusive\nREASON: unclear")
        check(f"{why}: published as could not validate",
              v.validation_state == holding.COULD_NOT and title in listed(),
              (v.validation_state, v.validation_reason))

    v = await through("Not really there", 1,
                      "DISPROVED: the endpoint returns 404 from the app",
                      judge="VERDICT: false_positive\nREASON: the app answers 404",
                      external_id="ext-fp", severity="medium", read=True)
    check("a confirmed disproof is not filed",
          v.validation_state == holding.FALSE_POSITIVE
          and "Not really there" not in listed(), v.validation_state)
    check("with its reason and evidence kept",
          "404" in v.validation_reason and "DISPROVED" in v.validation_evidence)
    st = call("/api/validation?project=VAL&state=false_positive", token=admin)[1]
    check("people can see it", [i["id"] for i in st["items"]] == [v.id], st["items"])
    fp = v.id
    before = len(PROMPTS)
    async with SessionLocal() as s_:
        row, created = await upsert_vuln(
            s_, v.target_id, "ext-fp",
            lambda: Vuln(target_id=v.target_id, external_id="ext-fp",
                         title="Not really there", severity="medium"),
            lambda r: setattr(r, "last_seen_at", datetime.now(UTC)))
        await s_.commit()
    check("a re-scan finds the record instead of filing it again",
          row.id == fp and not created)
    await step()
    check("and does not validate it again",
          len(PROMPTS) == before and "Not really there" not in listed())

    # The model that wrote the script had read text the target controls.
    for severity in ("critical", "high", "medium", "low"):
        title = f"Disputed {severity}"
        v = await through(title, 1,
                          "DISPROVED: the endpoint returns 404 from the app",
                          judge="VERDICT: false_positive\nREASON: the app answers 404",
                          severity=severity)
        check(f"a {severity} one an unapproved script disproved stays listed",
              v.validation_state == holding.COULD_NOT and title in listed()
              and "nobody approved" in v.validation_reason
              and "404" in v.validation_reason,
              (v.validation_state, v.validation_reason))

    print("\n--- everything else still comes out ---")
    ANSWERS["poc"] = "cannot-prove: needs the source"
    v = await through("Source only finding", 0, file_path="src/a.py")
    check("a model that cannot or will not is not a disproof",
          v.validation_state == holding.COULD_NOT
          and "cannot-prove" in v.validation_reason, v.validation_reason)
    ANSWERS["poc"] = SCRIPT
    BOOM = True
    vid = await tool_finding("Model is down")
    for _ in range(validator.MAX_ATTEMPTS):
        await step()
    BOOM = False
    v = await get(vid)
    check("a model that keeps failing publishes it",
          v.validation_state == holding.COULD_NOT and "failed" in v.validation_reason,
          (v.validation_state, v.validation_reason))

    async with SessionLocal() as s_:
        t = Target(project_id=(await project(s_)).id, host="other.acme.example")
        s_.add(t)
        await s_.commit()
        out = Vuln(target_id=t.id, title="Out of scope", severity="critical")
        s_.add(out)
        await s_.commit()
        oid = out.id
    before = len(PROMPTS)
    await step()
    v = await get(oid)
    check("an out-of-scope host is never tested",
          v.validation_state == holding.COULD_NOT and "scope" in v.validation_reason
          and len(PROMPTS) == before, v.validation_reason)

    vid = await tool_finding("Ghost went away")
    await ghost(online=False)
    await step()
    check("it waits out a short absence",
          (await get(vid)).validation_state == holding.CANDIDATE)
    await step(datetime.now(UTC) + validator.GHOST_GRACE + timedelta(minutes=1))
    v = await get(vid)
    check("and then publishes it", v.validation_state == holding.COULD_NOT
          and "Ghost" in v.validation_reason, v.validation_reason)
    await ghost()
    vid = await tool_finding("Too old")
    await step(datetime.now(UTC) + validator.DEADLINE + timedelta(minutes=1))
    check("nothing waits for ever",
          (await get(vid)).validation_state == holding.COULD_NOT)
    vid = await tool_finding("Model removed")
    await model(False)
    await step()
    check("a model taken away publishes what was waiting",
          (await get(vid)).validation_state == holding.NOT_VALIDATED)
    await model()

    print("\n--- secrets never reach a prompt ---")
    for status, want in (("valid", holding.VALIDATED),
                         ("invalid", holding.COULD_NOT),
                         ("undetermined", holding.COULD_NOT)):
        async with SessionLocal() as s_:
            t = (await s_.execute(select(Target).where(
                Target.host == "app.acme.example"))).scalar_one()
            v = Vuln(target_id=t.id, title=f"Key {status}", severity="high",
                     scanner="trufflehog", description="a key was found")
            s_.add(v)
            await s_.flush()
            sec = FindingSecret(vuln_id=v.id, detector="manual",
                                validation_status=status, validator="x")
            secretcrypto.apply(sec, FAKE_SECRET)
            s_.add(sec)
            await s_.commit()
            vid = v.id
        before = len(PROMPTS)
        await step()
        v = await get(vid)
        check(f"a {status} key -> {want}", v.validation_state == want,
              (v.validation_state, v.validation_reason))
        check(f"and no model was asked ({status})", len(PROMPTS) == before)
    check("the value is in no prompt", not any(FAKE_SECRET in p for p in PROMPTS))
    poc = Poc(template="#!/bin/bash\n", language="bash", needs_secret=True)
    try:
        pocscript.auto_approve(poc)
        refused = False
    except pocscript.ScriptRejected:
        refused = True
    check("a script that carries a credential is never self-approved", refused)

    print("\n--- a person can insist, a model cannot ---")
    key = call("/api/auth/keys?name=mcp", "POST", token=admin)[1]["key"]
    url = f"/api/validation/findings/{fp}/publish?project=VAL"
    check("an API key is refused", call(url, "POST", token=key)[0] == 403)
    check("so is an agent's call",
          call(url, "POST", token=admin,
               headers={"X-Oddjob-Origin": "agent"})[0] == 403)
    s, body = call(url, "POST", token=admin)
    v = await get(fp)
    check("a signed-in person can publish over the verdict",
          s == 200 and v.validation_state == holding.OVERRIDDEN
          and "Not really there" in listed()
          and v.triage == "needs_investigating" and "root" in v.validation_reason,
          (s, body, v.validation_state))

    print("\n--- proofs are scripts ---")
    s, body = call("/api/pocs?project=VAL", "POST",
                   {"host": "app.acme.example", "title": "t",
                    "template": "id: x\ninfo:\n  name: x\nhttp: []\n"}, token=admin)
    check("a nuclei template is refused", s == 422, (s, body))
    s, body = call("/api/pocs?project=VAL", "POST",
                   {"host": "app.acme.example", "title": "py",
                    "template": "#!/usr/bin/env python3\nraise SystemExit(2)\n"},
                   token=admin)
    check("the language is read from the shebang, unapproved",
          s == 201 and body["language"] == "python", (s, body))
    async with SessionLocal() as s_:
        t = (await s_.execute(select(Target).where(
            Target.host == "app.acme.example"))).scalar_one()
        old = Poc(target_id=t.id, title="old", language="nuclei", template="id: x")
        s_.add(old)
        await s_.commit()
        old_id = old.id
    s, body = call(f"/api/pocs/{old_id}/run?project=VAL", "POST", {}, token=admin)
    check("a legacy template is kept and never run",
          s == 409 and "legacy" in str(body), (s, body))

    await approvals()

    await triage_rules()


#: Changes something, so it may not run by itself.
WRITES = ('#!/usr/bin/env bash\ncurl -s -X DELETE "$POC_URL/x" || exit 2\n'
          'exit 0\n')


async def asked(vid):
    """The approval raised for this finding's proof, if any."""
    async with SessionLocal() as s:
        v = await s.get(Vuln, vid, execution_options=holding.SEE)
        return (await s.execute(select(Approval).where(
            Approval.poc_id == v.validation_poc_id))).scalars().first()


async def held_one(title):
    vid = await tool_finding(title)
    await step()
    return vid, await asked(vid)


async def approvals():
    print("\n--- anything that is not read-only waits for a person ---")
    call("/api/projects/VAL", "PATCH", {"agentic_auto_approve": True},
         token=admin)
    ANSWERS["poc"] = WRITES
    vid, a = await held_one("Needs a writer")
    v = await get(vid)
    check("it waits for approval, unpublished",
          v.validation_state == holding.AWAITING and "Needs a writer" not in listed()
          and v.validation_task_id is None, (v.validation_state, v.validation_reason))
    page = call("/api/vulns?project=VAL&limit=500", token=admin)[1]
    check("and a paged list does not count what it does not show",
          page["total"] == len(page["items"]), (page["total"], len(page["items"])))
    check("saying why", "DELETE" in v.validation_reason, v.validation_reason)
    rows = call("/api/approvals/waiting", token=admin)[1]
    mine = next((r for r in rows if a and r["id"] == a.id), {})
    check("it is in Waiting Approvals with the exact script",
          mine.get("source") == "proof" and mine.get("command") == WRITES
          and "DELETE" in mine.get("subject", ""), mine)
    st = call("/api/validation?project=VAL", token=admin)[1]
    check("and shown as waiting for approval",
          any(i["id"] == vid and i["state"] == "awaiting_approval"
              for i in st["items"]) and st["approval_mode"] == "read_only", st)
    await step()
    check("another cycle changes nothing",
          (await get(vid)).validation_state == holding.AWAITING
          and (await asked(vid)).status == "pending")

    key = call("/api/auth/keys?name=decider", "POST", token=admin)[1]["key"]
    url = f"/api/approvals/{a.id}/decide?project=VAL"
    check("an API key cannot approve a script",
          call(url, "POST", {"decision": "approve"}, token=key)[0] == 403)
    check("nor an agent", call(url, "POST", {"decision": "approve"}, token=admin,
                               headers={"X-Oddjob-Origin": "agent"})[0] == 403)
    s, r = call("/api/approvals/bulk", "POST",
                {"ids": [a.id], "decision": "approve"}, token=key)
    check("nor in bulk", s == 403 and (await asked(vid)).status == "pending", (s, r))
    sha = pocscript.sha256(a.command)
    check("nor through the proof's editor",
          call(f"/api/pocs/{v.validation_poc_id}/approve?project=VAL", "POST",
               {"sha256": sha}, token=key)[0] == 403)

    async with SessionLocal() as s_:
        poc = await s_.get(Poc, v.validation_poc_id, execution_options=holding.SEE)
        poc.template = WRITES + "curl -s -X PUT \"$POC_URL\"\n"
        await s_.commit()
    s, body = call(url, "POST", {"decision": "approve"}, token=admin)
    check("a script edited since it was shown is not approved", s == 409, (s, body))
    async with SessionLocal() as s_:
        poc = await s_.get(Poc, v.validation_poc_id, execution_options=holding.SEE)
        poc.template = WRITES
        await s_.commit()
    s, body = call(url, "POST", {"decision": "approve"}, token=admin)
    v = await get(vid)
    check("a signed-in person approves and it is queued",
          s == 200 and v.validation_state == holding.VALIDATING
          and v.validation_task_id, (s, body, v.validation_state))
    async with SessionLocal() as s_:
        args = json.loads((await s_.get(AgentTask, v.validation_task_id)).args)
    check("as a person's script, not an unattended one",
          args["unattended"] is False, args)
    await finish(vid, 0, "it did")
    await step()
    check("and its result publishes the finding",
          (await get(vid)).validation_state == holding.VALIDATED)

    vid, a = await held_one("Declined")
    call(f"/api/approvals/{a.id}/decide?project=VAL", "POST",
         {"decision": "deny"}, token=admin)
    v = await get(vid)
    check("declining publishes it as could not validate",
          v.validation_state == holding.COULD_NOT and "declined" in v.validation_reason,
          (v.validation_state, v.validation_reason))

    vid, a = await held_one("Nobody decided")
    await step(datetime.now(UTC) + timedelta(days=6))
    check("it is still waiting on day six",
          (await get(vid)).validation_state == holding.AWAITING)
    await step(datetime.now(UTC) + timedelta(days=8))
    v, a = await get(vid), await asked(vid)
    check("after the limit it publishes as needing approval",
          v.validation_state == holding.COULD_NOT
          and "needs approval" in v.validation_reason and a.status == "denied"
          and a.decided_by == "system",
          (v.validation_state, v.validation_reason, a.status))
    check("and the late approval is refused",
          call(f"/api/approvals/{a.id}/decide?project=VAL", "POST",
               {"decision": "approve"}, token=admin)[0] == 409)

    vid, a = await held_one("Published anyway")
    call(f"/api/validation/findings/{vid}/publish?project=VAL", "POST",
         token=admin)
    check("publishing anyway withdraws the request",
          (await asked(vid)).status == "denied")

    # A proof for a PUBLISHED finding is also reachable from its editor.
    async with SessionLocal() as s_:
        t = (await s_.execute(select(Target).where(
            Target.host == "app.acme.example"))).scalar_one()
        poc = Poc(target_id=t.id, title="for a published finding",
                  language="bash", template=WRITES,
                  target_url="http://app.acme.example")
        s_.add(poc)
        await s_.flush()
        row = await pocapproval.hold(s_, poc, t.project_id, t.host, "t",
                                     "it sends a DELETE request")
        await s_.commit()
        pid, aid = poc.id, row.id
    call(f"/api/pocs/{pid}/approve?project=VAL", "POST",
         {"sha256": pocscript.sha256(WRITES)}, token=admin)
    async with SessionLocal() as s_:
        check("approving in the proof's editor answers it",
              (await s_.get(Approval, aid)).status == "approved")
        check("and queues the run", any(
            json.loads(t.args).get("poc_id") == pid for t in (await s_.execute(
                select(AgentTask).where(AgentTask.kind == "poc"))).scalars()))

    print("\n--- every script needs approval ---")
    ANSWERS["poc"] = SCRIPT
    vid = await tool_finding("Ran unattended")
    await step()
    v = await get(vid)
    async with SessionLocal() as s_:
        task = await s_.get(AgentTask, v.validation_task_id)
        check("read-only runs by itself by default",
              v.validation_state == holding.VALIDATING
              and await _script_refusal(s_, task) is None)
    call("/api/settings", "PATCH", {"values": {"agent.poc_approval": "all"}},
         token=admin)
    async with SessionLocal() as s_:
        task = await s_.get(AgentTask, v.validation_task_id)
        why = await _script_refusal(s_, task)
        check("a queued unattended run is refused once the site asks for all",
              why and "approval" in why, why)
    vid, a = await held_one("Even a read")
    check("and a read-only script waits too",
          (await get(vid)).validation_state == holding.AWAITING and a is not None
          and "every script" in a.subject)
    call("/api/settings", "PATCH",
         {"values": {"agent.poc_approval": "read_only"}}, token=admin)


async def ordinary(vid):
    async with SessionLocal() as s:
        return (await s.execute(select(Vuln).where(Vuln.id == vid))).scalar_one_or_none()


async def drain():
    async with SessionLocal() as s:
        pid = (await project(s)).id
    for _ in range(100):
        if await triage.one(pid) in ("empty", "budget"):
            return


async def triage_rules():
    print("\n--- AI triage ---")
    await drain()
    vid = await tool_finding("Unused")        # held: not triaged yet
    check("a candidate is not queued",
          (await get(vid)).ai_triage_queued_at is None)
    await ghost(sandbox=False)
    evidence = "HTTP/1.1 200 OK server-status page for the whole host"
    quoted = await tool_finding("Quoted", description=evidence)
    check("a published one is, with the order on",
          (await get(quoted)).ai_triage_queued_at is not None)
    ANSWERS["triage"] = ("VERDICT: true_positive\nREASON: the page is served\n"
                         "QUOTE: server-status page for the whole host")
    await drain()
    v = await get(quoted)
    check("true positive with a quote from the evidence",
          v.triage == "true_positive" and v.triage_by.startswith("ai:")
          and "server-status" in v.triage_note, (v.triage, v.triage_note))
    ANSWERS["triage"] = ("VERDICT: true_positive\nREASON: sure\nQUOTE: made up text")
    made_up = await tool_finding("Invented quote", description=evidence)
    await drain()
    check("a quote that is not there is needs investigating",
          (await get(made_up)).triage == "needs_investigating")
    ANSWERS["triage"] = "VERDICT: false_positive\nREASON: looks wrong\nQUOTE:"
    opinion = await tool_finding("Opinion", description=evidence)
    await drain()
    check("the model's opinion alone is never a false positive",
          (await get(opinion)).triage == "needs_investigating")

    mine = await tool_finding("Mine", description=evidence)
    call("/api/vulns/triage", "POST",
         {"ids": [mine], "triage": "verified_benign", "note": "checked"}, token=admin)
    ANSWERS["triage"] = ("VERDICT: true_positive\nREASON: x\n"
                         "QUOTE: server-status page for the whole host")
    await drain()
    v = await get(mine)
    check("a person's verdict is never changed",
          v.triage == "verified_benign" and v.triage_by == "root", v.triage)

    disproved = await tool_finding("Disproved later")
    async with SessionLocal() as s:
        v = await s.get(Vuln, disproved)
        s.add(Poc(target_id=v.target_id, vuln_id=disproved, title="p",
                  language="bash", template="exit 1", exit_code=1,
                  verdict="DISPROVED: fixed header present",
                  validated_at=datetime.now(UTC)))
        await s.commit()
    await drain()
    v = await get(disproved)
    check("a disproof sets false positive and deletes nothing",
          v is not None and v.triage == "false_positive"
          and "Disproved later" in listed(), v.triage)

    disputed = await tool_finding("Disputed later", severity="low")
    async with SessionLocal() as s:
        v = await s.get(Vuln, disputed)
        s.add(Poc(target_id=v.target_id, vuln_id=disputed, title="p",
                  language="bash", template="exit 1", exit_code=1,
                  verdict="DISPROVED: fixed header present", auto_approved=True,
                  validated_at=datetime.now(UTC)))
        await s.commit()
    ANSWERS["triage"] = "VERDICT: false_positive\nREASON: x"
    await drain()
    v = await get(disputed)
    check("a script nobody approved does not dismiss a low one",
          v.triage != "false_positive", v.triage)

    call("/api/projects/VAL", "PATCH", {"auto_triage": False}, token=admin)
    off = await tool_finding("Order off")
    check("with the order off nothing is queued",
          (await get(off)).ai_triage_queued_at is None)
    s, body = call("/api/validation/triage?project=VAL", "POST", {}, token=admin)
    check("the backlog is queued only when asked",
          s == 200 and body["queued"] >= 1
          and (await get(off)).ai_triage_queued_at is not None, body)
    check("a person's finding stays theirs",
          (await get(mine)).ai_triage_queued_at is None)


async def no_way_round():
    """A key or chat that skips Require Approval releases no script, and no tool
    of a model's changes the rule, answers for a person, or reads a held
    proof's output."""
    print("\n--- no key, chat or tool gets round a held script ---")
    await ghost()
    await model()
    ANSWERS["poc"] = WRITES
    call("/api/projects/VAL", "PATCH",
         {"agentic_testing": True, "agentic_auto_approve": False}, token=admin)
    made = call("/api/auth/keys?name=skipper", "POST", token=admin)[1]
    key = made["key"]
    s, body = call(f"/api/auth/keys/{made['id']}", "PATCH",
                   {"bypass_approvals": True}, token=admin)
    check("an API key that skips approvals", s == 200, (s, body))

    vid, a = await held_one("Held for good")
    # Earlier findings may still be in the queue ahead of it.
    for _ in range(30):
        if (await get(vid)).validation_state == holding.AWAITING:
            break
        await step()
        a = await asked(vid)
    v = await get(vid)
    check("it is waiting", v.validation_state == holding.AWAITING,
          (v.validation_state, v.validation_reason, v.validation_task_id))
    a = await asked(vid)
    pid = v.validation_poc_id
    check("is held in no chat or session, so a chat's switch does not cover it",
          a is not None and a.session_id is None, a and a.session_id)
    async with SessionLocal() as s_:
        row = AgentSession(project_id=(await project(s_)).id, title="turbo")
        s_.add(row)
        await s_.commit()
        thread = row.id
    s, body = call(f"/api/approvals/turbo?project=VAL&thread={thread}", "POST",
                   {"turbo": True}, token=admin)
    check("chat auto-approve on", s == 200, (s, body))
    await step()

    async def still_held(label):
        row, finding = await asked(vid), await get(vid)
        async with SessionLocal() as s_:
            proof = await s_.get(Poc, pid, execution_options=holding.SEE)
            ran = [t for t in (await s_.execute(select(AgentTask).where(
                AgentTask.kind == "poc"))).scalars()
                   if json.loads(t.args).get("poc_id") == pid]
        check(label, row.status == "pending" and not ran and not proof.approved_sha256
              and finding.validation_state == holding.AWAITING,
              (row.status, len(ran), finding.validation_state))

    await still_held("neither of the two releases it")

    async def tool(method, path, body=None, query=None):
        async with SessionLocal() as s_:
            user = (await s_.execute(select(User).where(User.username == "root"))).scalar_one()
            who = toolrun.Caller(user=user, project=None, via="agent")
        return await toolrun.request(who, method, path, query, body)

    q = {"project": "VAL"}
    sha = pocscript.sha256(WRITES)
    attempts = (
        ("change what needs approval", "PATCH", "/api/settings",
         {"values": {"agent.poc_approval": "all"}}, None),
        ("change how long it waits", "PATCH", "/api/settings",
         {"values": {"agent.poc_approval_days": 1}}, None),
        ("reset what needs approval", "DELETE", "/api/settings/agent.poc_approval",
         None, None),
        ("approve the script", "POST", f"/api/approvals/{a.id}/decide",
         {"decision": "approve"}, q),
        ("approve it from the proof", "POST", f"/api/pocs/{pid}/approve",
         {"sha256": sha}, q),
        ("publish the held finding", "POST", f"/api/validation/findings/{vid}/publish",
         None, q),
    )
    for label, method, path, body, query in attempts:
        status, out = await tool(method, path, body, query)
        check(f"a tool cannot {label}", status == 403, (status, out))
        url = path + ("?project=VAL" if query else "")
        status = call(url, method, body, key)[0]
        check(f"nor a key that skips approvals ({label})", status == 403, status)
    status, out = await tool("PATCH", f"/api/pocs/{pid}", {"template": SCRIPT}, q)
    check("a tool cannot edit the held script", status in (403, 404), (status, out))
    status, out = await tool("POST", f"/api/pocs/{pid}/run", {}, q)
    check("nor run it", status in (403, 404, 409, 422), (status, out))
    status, out = await tool("PATCH", f"/api/vulns/{vid}", {"title": "Out now"}, q)
    check("nor edit the held finding", status == 404, (status, out))
    await still_held("and it is still waiting for a person")

    # The same on a published finding's proof, which a model can otherwise edit.
    async with SessionLocal() as s_:
        t = (await s_.execute(select(Target).where(
            Target.host == "app.acme.example"))).scalar_one()
        poc = Poc(target_id=t.id, title="waiting", language="bash", template=WRITES,
                  target_url="http://app.acme.example")
        s_.add(poc)
        await s_.flush()
        await pocapproval.hold(s_, poc, t.project_id, t.host, "t", "it writes")
        await s_.commit()
        other = poc.id
    status, out = await tool("PATCH", f"/api/pocs/{other}", {"template": SCRIPT}, q)
    check("a script that is waiting is not swapped by a tool", status == 403,
          (status, out))
    check("nor by an API key", call(f"/api/pocs/{other}?project=VAL", "PATCH",
                                    {"target_url": "http://elsewhere.example"},
                                    key)[0] == 403)
    status, out = await tool("POST", f"/api/pocs/{other}/run", {}, q)
    check("and does not run unapproved", status in (403, 409, 422), (status, out))

    print("\n--- a model's finding tools are validated like any other ---")
    ANSWERS["poc"] = SCRIPT
    status, out = await tool("POST", "/api/vulns", {
        "host": "app.acme.example", "title": "Filed by a tool route",
        "severity": "high"}, q)
    check("a tool that files a finding", status in (200, 201), (status, out))
    async with SessionLocal() as s_:
        v = (await s_.execute(select(Vuln).where(Vuln.title == "Filed by a tool route")
                              .execution_options(**holding.SEE))).scalar_one()
        pr = await project(s_)
        user = (await s_.execute(select(User).where(User.username == "root"))).scalar_one()
        tools = {t.name: t for t in build(s_, pr, user, True, role="admin")}
        check("has it held", holding.is_held(v) and v.title not in listed(),
              v.validation_state)
        await run_tool(tools["add_finding"], {
            "host": "app.acme.example", "title": "Filed by the agent",
            "severity": "high"})
        await s_.commit()
    async with SessionLocal() as s_:
        v = (await s_.execute(select(Vuln).where(Vuln.title == "Filed by the agent")
                              .execution_options(**holding.SEE))).scalar_one()
    check("so does the agent's own tool", holding.is_held(v) and v.title not in listed(),
          v.validation_state)

    print("\n--- what a held proof printed ---")
    vid = await tool_finding("Prints something")
    for _ in range(30):
        await step()
        if (await get(vid)).validation_state == holding.VALIDATING:
            break
        # Only so many run at once: answer the ones ahead of it.
        async with SessionLocal() as s_:
            ahead = [v.id for v in (await s_.execute(
                select(Vuln).where(Vuln.validation_state == holding.VALIDATING)
                .execution_options(**holding.SEE))).scalars()]
        for other in ahead:
            await finish(other, 2)
    check("it is running", (await get(vid)).validation_state == holding.VALIDATING,
          ((await get(vid)).validation_state, (await get(vid)).validation_reason))
    await finish(vid, 0, "PRINTED-BY-THE-SCRIPT")
    async with SessionLocal() as s_:
        held = await s_.get(Vuln, vid, execution_options=holding.SEE)
        tid = held.validation_task_id
        held.validation_evidence = "PRINTED-BY-THE-SCRIPT"
        await s_.commit()
    call("/api/users", "POST", {"username": "looker", "password": "looker-password-1"},
         token=admin)
    s, body = call("/api/projects/VAL/acl", "POST",
                   {"username": "looker", "role": "readonly"}, token=admin)
    check("a read-only member", s in (200, 201), (s, body))
    reader = call("/api/auth/login", "POST",
                  {"username": "looker", "password": "looker-password-1"})[1]["access_token"]
    for path, method, body in (
            ("/api/ghosts/tasks/detail?project=VAL", "POST",
             {"ids": [tid], "include_output": True}),
            ("/api/validation?project=VAL&state=candidate", "GET", None)):
        status, seen = call(path, method, body, reader)
        check(f"a reader is not shown it: {path.split('?')[0]}",
              status == 200 and "PRINTED-BY" not in json.dumps(seen), (status, seen))
        check("somebody who may run proofs is",
              "PRINTED-BY" in json.dumps(call(path, method, body, admin)[1]))
        status, seen = await tool(method, path.split("?")[0], body,
                                  dict(p.split("=") for p in path.split("?")[1].split("&")))
        check("and a model is not", status == 200
              and "PRINTED-BY" not in json.dumps(redact.for_model(seen)), (status, seen))
    async with SessionLocal() as s_:
        pr = await project(s_)
        user = (await s_.execute(select(User).where(User.username == "root"))).scalar_one()
        tools = {t.name: t for t in build(s_, pr, user, True, role="admin")}
        out = await run_tool(tools["get_ghost_tasks"],
                             {"ids": [tid], "include_output": True})
    check("nor through the agent's bulk read", "PRINTED-BY" not in out, out[:400])
    call(f"/api/auth/keys/{made['id']}", "PATCH", {"bypass_approvals": False},
         token=admin)


CLASSY = SCRIPT.replace("exit 0", "curl -s -d x=1 \"$POC_URL/$(date +%s)\"\nexit 0")
GUESSES = SCRIPT.replace("exit 0", "curl -s -u admin:admin \"$POC_URL\"\nexit 0")


async def auto_approved():
    """Agentic testing with its auto-approve on: nothing waits for a person."""
    print("\n--- auto-approve agentic testing asks nobody ---")
    await ghost()
    await model()
    await drain()
    call("/api/settings", "PATCH", {"values": {"agent.poc_approval": "all"}},
         token=admin)
    ANSWERS["poc"] = WRITES
    before = await tool_finding("Waiting when it was switched on")
    for _ in range(30):
        if (await get(before)).validation_state == holding.AWAITING:
            break
        await step()
    check("with the switch off it waits", (await asked(before)).status == "pending")
    s, body = call("/api/projects/VAL", "PATCH",
                   {"agentic_testing": True, "agentic_auto_approve": True}, token=admin)
    check("the switch", s == 200, (s, body))
    await step()

    async def ran(label, vid):
        v, a = await get(vid), await asked(vid)
        async with SessionLocal() as s_:
            t = await s_.get(AgentTask, v.validation_task_id or 0)
            poc = await s_.get(Poc, v.validation_poc_id or 0, execution_options=holding.SEE)
            refused = await _script_refusal(s_, t) if t else "no task"
        check(label, v.validation_state == holding.VALIDATING and a.status == "approved"
              and a.decided_by == "auto" and a.decided_by_user_id and refused is None,
              (v.validation_state, a and a.status, refused))
        check("  as a script nobody has read", poc.auto_approved
              and json.loads(t.args)["unattended"] is True)
        return t

    await ran("what was waiting is approved and queued", before)

    async def settle():
        """Only so many run at once: end them, so the next one is written."""
        async with SessionLocal() as s_:
            busy = (await s_.execute(select(Vuln.id).where(
                Vuln.validation_state == holding.VALIDATING)
                .execution_options(**holding.SEE))).scalars().all()
        for x in busy:
            await finish(x, 0, "ok")
        await step()

    for label, script in (("one that writes", WRITES), ("one that cannot be followed", CLASSY)):
        await settle()
        ANSWERS["poc"] = script
        vid = await tool_finding(f"Auto: {label}", severity="critical")
        for _ in range(30):
            if (await get(vid)).validation_state != holding.CANDIDATE:
                break
            await step()
        task = await ran(f"{label} runs, whatever the site setting says", vid)
    ANSWERS["poc"] = GUESSES
    vid = await tool_finding("Auto: guesses a login", severity="critical")
    for _ in range(30):
        if (await get(vid)).validation_state != holding.CANDIDATE:
            break
        await step()
    v = await get(vid)
    check("a login guess is not run, and nobody is asked",
          v.validation_state == holding.COULD_NOT and "login" in v.validation_reason
          and await asked(vid) is None, (v.validation_state, v.validation_reason))
    waits = [r for r in call("/api/approvals/waiting", token=admin)[1]
             if r["source"] == "proof"]
    check("no proof is waiting", waits == [], len(waits))
    call("/api/projects/VAL", "PATCH", {"agentic_auto_approve": False}, token=admin)
    async with SessionLocal() as s_:
        why = await _script_refusal(s_, await s_.get(AgentTask, task.id))
    check("switched off again, a queued one is not handed out", "approval" in (why or ""), why)


async def all_of_it():
    await main()
    await no_way_round()
    await auto_approved()


asyncio.run(all_of_it())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
