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

from app import holding, pocscript, secretcrypto  # noqa: E402
from app.agent import pocbuild, providers, triage, validator  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    FindingSecret,
    Poc,
    Project,
    Target,
    Vuln,
)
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


async def through(title, code, output="", status="done", judge=None, **kw):
    """File a tool finding and take it all the way. -> the row."""
    vid = await tool_finding(title, **kw)
    await step()
    v = await get(vid)
    if v.validation_state != holding.VALIDATING:
        return v
    await finish(vid, code, output, status)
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
                      external_id="ext-fp", severity="medium")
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
    v = await through("High and disproved", 1,
                      "DISPROVED: the endpoint returns 404 from the app",
                      judge="VERDICT: false_positive\nREASON: the app answers 404",
                      severity="high")
    check("a high one is published for a person, with the disproof",
          v.validation_state == holding.COULD_NOT and "High and disproved" in listed()
          and "404" in v.validation_reason, (v.validation_state, v.validation_reason))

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

    print("\n--- with approval required, it waits for nobody ---")
    call("/api/settings", "PATCH",
         {"values": {"agent.poc_require_approval": True}}, token=admin)
    vid = await tool_finding("Needs a reader")
    await step()
    v = await get(vid)
    check("published as could not validate, nothing queued",
          v.validation_state == holding.COULD_NOT and v.validation_task_id is None
          and "approve" in v.validation_reason, v.validation_reason)
    call("/api/settings", "PATCH",
         {"values": {"agent.poc_require_approval": False}}, token=admin)

    await triage_rules()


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


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
