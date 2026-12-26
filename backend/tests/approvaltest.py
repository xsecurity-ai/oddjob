#!/usr/bin/env python3
"""The interception / approval gate end to end (feat-03).

Two halves, both against the real thing:

  * the HTTP surface -- writing rules, listing what the gate holds,
    deciding a held action, turning turbo on -- over the API, with the
    role checks that actually run.

  * the ENFORCEMENT -- that a denied call never reaches the tool, that a
    required call is held until approved, that turbo auto-approves a
    require but NOT a deny, and that every decision records its decider.
    Driven in process through `app.agent.tools.run`, the single
    chokepoint, with a gate context set exactly as the chat endpoint sets
    it. A dummy tool records whether its body ran, which is the fact the
    gate is supposed to control.

*.acme.example only.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8041")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label}  {extra}")


def call(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:300].decode("utf-8", "replace")}


_LOOP = asyncio.new_event_loop()


def run(coro):
    return _LOOP.run_until_complete(coro)


from app.agent import gate  # noqa: E402
from app.agent.tools import Tool  # noqa: E402
from app.agent.tools import run as run_tool  # noqa: E402
from app.agent.untrusted import unframe  # noqa: E402
from app.db import SessionLocal  # noqa: E402

# ------------------------------------------------------------------ setup
print("== setup ==")
call("/api/auth/setup", "POST",
     {"username": "admin", "password": "Sup3rSecret!pw", "email": "a@acme.example"})
_, tok = call("/api/auth/login", "POST",
              {"username": "admin", "password": "Sup3rSecret!pw"})
ADMIN = (tok or {}).get("access_token")
check("the site admin signs in", bool(ADMIN))

call("/api/projects", "POST",
     {"code": "ACME", "name": "Engagement ACME", "client": "ACME"}, token=ADMIN)
# A contributor (user role) and a reader, to check who may do what.
for u, role in (("contrib", "user"), ("reader", "readonly")):
    call("/api/users", "POST",
         {"username": u, "password": "Sup3rSecret!pw", "email": f"{u}@acme.example"},
         token=ADMIN)
    call("/api/projects/ACME/acl", "POST", {"username": u, "role": role},
         token=ADMIN)
_, ct = call("/api/auth/login", "POST",
             {"username": "contrib", "password": "Sup3rSecret!pw"})
CONTRIB = (ct or {}).get("access_token")
_, rt = call("/api/auth/login", "POST",
             {"username": "reader", "password": "Sup3rSecret!pw"})
READER = (rt or {}).get("access_token")


async def _project_id(code="ACME"):
    from sqlalchemy import select

    from app.models import Project
    async with SessionLocal() as s:
        return (await s.execute(select(Project).where(
            Project.code == code))).scalar_one().id


PID = run(_project_id())


async def _audited():
    from sqlalchemy import select

    from app.models import AuditEvent
    async with SessionLocal() as s:
        return set((await s.execute(select(AuditEvent.action))).scalars())


# ------------------------------------------------------------- rule CRUD
print("\n== writing rules (project admin) ==")
st, rule = call("/api/approval-rules?project=ACME", "POST",
                {"name": "hold task_ghost", "pattern_type": "string",
                 "pattern": "task_ghost", "effect": "require"}, token=ADMIN)
check("a require rule is written", st == 200 and rule["effect"] == "require", str(st))
REQUIRE_RULE = (rule or {}).get("id")

st, deny = call("/api/approval-rules?project=ACME", "POST",
                {"name": "never curl", "pattern_type": "argv_prefix",
                 "pattern": '["curl"]', "effect": "deny"}, token=ADMIN)
check("a deny argv rule is written", st == 200 and deny["effect"] == "deny", str(st))

# A bare command string is coerced to the canonical token array.
st, coerced = call("/api/approval-rules?project=ACME", "POST",
                   {"name": "coerced", "pattern_type": "argv_prefix",
                    "pattern": "nmap", "effect": "require"}, token=ADMIN)
check("a bare argv pattern is normalised to a JSON array",
      st == 200 and coerced["pattern"] == '["nmap"]', str(coerced))

print("\n== bad rules are refused at write time ==")
st, _ = call("/api/approval-rules?project=ACME", "POST",
             {"name": "bad type", "pattern_type": "glob", "pattern": "x"},
             token=ADMIN)
check("an unknown pattern_type is 422", st == 422, str(st))
st, _ = call("/api/approval-rules?project=ACME", "POST",
             {"name": "bad regex", "pattern_type": "regex", "pattern": "([",
              "effect": "require"}, token=ADMIN)
check("an uncompilable regex is 422", st == 422, str(st))
for pat in (r"(a)\1", "(?=nmap)", "(a?){400}a{400}", "a{,3}", "a" * 2000):
    st, res = call("/api/approval-rules?project=ACME", "POST",
                   {"name": "bad regex", "pattern_type": "regex",
                    "pattern": pat, "effect": "deny"}, token=ADMIN)
    check(f"{pat[:20]} is 422, with a reason",
          st == 422 and isinstance(res.get("detail"), str), f"{st} {res}")
st, _ = call("/api/approval-rules?project=ACME", "POST",
             {"name": "bad argv", "pattern_type": "argv_prefix",
              "pattern": "a | b", "effect": "deny"}, token=ADMIN)
check("an argv pattern that is not a simple command is 422", st == 422, str(st))

print("\n== who may write a rule ==")
st, _ = call("/api/approval-rules?project=ACME", "POST",
             {"name": "sneaky", "pattern_type": "string", "pattern": "x"},
             token=CONTRIB)
check("a contributor (user role) may NOT write a rule", st == 403, str(st))
st, rules = call("/api/approval-rules?project=ACME", token=READER)
check("a reader may LIST the rules in force", st == 200 and len(rules) >= 3, str(st))
check("and is told they are not a reader's to change",
      not any(r["can_edit"] for r in rules), str(rules))

print("\n== site-wide rules are a site admin's, start to end ==")
call("/api/projects", "POST", {"code": "OTHER", "name": "Other"}, token=ADMIN)
call("/api/users", "POST", {"username": "padmin", "password": "Sup3rSecret!pw",
                            "email": "padmin@acme.example"}, token=ADMIN)
call("/api/projects/ACME/acl", "POST", {"username": "padmin", "role": "admin"},
     token=ADMIN)
_, pt = call("/api/auth/login", "POST",
             {"username": "padmin", "password": "Sup3rSecret!pw"})
PADMIN = (pt or {}).get("access_token")
SITE = {"name": "site rule", "pattern_type": "string", "pattern": "zz-nothing",
        "scope": "site"}
for who, tok in (("a contributor", CONTRIB), ("a project admin", PADMIN)):
    st, _ = call("/api/approval-rules", "POST", SITE, token=tok)
    check(f"{who} may not write one", st == 403, str(st))
    st, _ = call("/api/approval-rules?project=ACME", "POST", SITE, token=tok)
    check(f"{who} may not by naming a project either", st == 403, str(st))
st, _ = call("/api/approval-rules", "POST", {**SITE, "scope": "project"}, token=ADMIN)
check("a project's rule needs its project", st == 422, str(st))
st, site = call("/api/approval-rules", "POST", SITE, token=ADMIN)
check("a site admin writes one", st == 200 and site["scope"] == "site"
      and site["project_code"] is None and site["can_edit"], str(site))
for who, tok in (("a contributor", CONTRIB), ("a project admin", PADMIN)):
    for method, body in (("PATCH", {"enabled": False}), ("DELETE", None)):
        for q in ("", "?project=ACME"):
            st, _ = call(f"/api/approval-rules/{site['id']}{q}", method, body, token=tok)
            check(f"{who} may not {method} it{' via a project' if q else ''}",
                  st == 403, str(st))
st, rules = call("/api/approval-rules?project=ACME", token=PADMIN)
may = {r["id"]: r["can_edit"] for r in rules}
check("a project admin sees it, may edit their own, and not this one",
      may.get(site["id"]) is False and may.get(REQUIRE_RULE) is True, str(may))
st, rules = call("/api/approval-rules", token=PADMIN)
check("without a project, the list is what the caller can see",
      st == 200 and {r["project_code"] for r in rules} == {None, "ACME"}, str(rules))
st, off = call(f"/api/approval-rules/{site['id']}", "PATCH", {"enabled": False}, token=ADMIN)
check("a site admin turns it off", st == 200 and off["enabled"] is False, str(off))
st, _ = call(f"/api/approval-rules/{site['id']}", "DELETE", token=ADMIN)
check("and deletes it, with no database change", st == 200, str(st))

print("\n== a project's rule: its admin, and nobody on another project ==")
_, other = call("/api/approval-rules?project=OTHER", "POST",
                {**SITE, "scope": "project"}, token=ADMIN)
for method, body in (("PATCH", {"enabled": False}), ("DELETE", None)):
    st, _ = call(f"/api/approval-rules/{other['id']}", method, body, token=PADMIN)
    check(f"{method} on a rule of a project one cannot see is 404", st == 404, str(st))
    st, _ = call(f"/api/approval-rules/{other['id']}?project=ACME", method, body, token=ADMIN)
    check(f"{method} naming the wrong project is 404", st == 404, str(st))
    st, _ = call(f"/api/approval-rules/{REQUIRE_RULE}", method, body, token=CONTRIB)
    check(f"a contributor may not {method} a rule", st == 403, str(st))
st, _ = call("/api/approval-rules?project=OTHER", token=PADMIN)
check("nor list that project's", st == 404, str(st))
st, mine = call("/api/approval-rules?project=ACME", "POST",
                {**SITE, "scope": "project"}, token=PADMIN)
check("a project admin writes one on theirs", st == 200, str(mine))
st, off = call(f"/api/approval-rules/{mine['id']}", "PATCH", {"enabled": False}, token=PADMIN)
check("turns it off", st == 200 and off["enabled"] is False, str(off))
st, _ = call(f"/api/approval-rules/{mine['id']}", "DELETE", token=PADMIN)
check("and deletes it", st == 200, str(st))
call(f"/api/approval-rules/{other['id']}", "DELETE", token=ADMIN)
check("each change is in the audit trail", run(_audited()) >= {
    "approval_rule.create", "approval_rule.disable", "approval_rule.delete"})


# -------------------------------------------------------- a thread to gate
_, sess = call("/api/agent/session/new?project=ACME", "POST", token=ADMIN)
THREAD = (sess or {}).get("id")
check("a thread is opened to gate against", bool(THREAD))


# --------------------------------------------------- enforcement harness
def _dummy_tool():
    """A tool whose body sets a flag, so 'did it run' is observable."""
    ran = {"count": 0}

    async def fn(**kw):
        ran["count"] += 1
        return {"ok": True, "echo": kw}
    return Tool("task_ghost", "dummy", {"type": "object"}, fn, writes=True), ran


async def _run_with_gate(tool, args, *, turbo=False, session_id=THREAD):
    ctx = gate.GateContext(project_id=PID, session_id=session_id, turbo=turbo)
    with gate.active(ctx):
        return json.loads(unframe(await run_tool(tool, args)))


async def _approvals(status="all"):
    from sqlalchemy import select

    from app.models import Approval
    async with SessionLocal() as s:
        q = select(Approval).where(Approval.project_id == PID)
        if status != "all":
            q = q.where(Approval.status == status)
        return (await s.execute(q.order_by(Approval.id))).scalars().all()


# ------------------------------------------------------------ require path
print("\n== a required action is HELD, not run ==")
tool, ran = _dummy_tool()
out = run(_run_with_gate(tool, {"kind": "shell", "command": "nmap x.acme.example"}))
check("the held call returns an approval_required envelope",
      out.get("approval_required") is True, str(out)[:200])
check("the tool body did NOT run", ran["count"] == 0, str(ran))
held = list(run(_approvals("pending")))
check("a pending approval was recorded", len(held) == 1, str(len(held)))
check("the pending row names the tool and carries no decider yet",
      held and held[0].tool_name == "task_ghost" and held[0].decided_by is None)

print("\n== a retry of the same held call does not stack rows ==")
run(_run_with_gate(tool, {"kind": "shell", "command": "nmap x.acme.example"}))
check("still exactly one pending row for that call",
      len(run(_approvals("pending"))) == 1)

# ------------------------------------------------- deciding in the panel
print("\n== listing + deciding over HTTP ==")
st, pend = call("/api/approvals?project=ACME&status=pending", token=ADMIN)
check("the panel lists the pending approval", st == 200 and len(pend) == 1, str(st))
AID = pend[0]["id"]
check("a reader may NOT decide",
      call(f"/api/approvals/{AID}/decide?project=ACME", "POST",
           {"decision": "approve"}, token=READER)[0] == 403)
st, decided = call(f"/api/approvals/{AID}/decide?project=ACME", "POST",
                   {"decision": "approve", "note": "looks fine"}, token=CONTRIB)
check("a contributor approves it, stamped decided_by=human",
      st == 200 and decided["decided_by"] == "human"
      and decided["decided_by_user"] == "contrib", str(decided))
st, _ = call(f"/api/approvals/{AID}/decide?project=ACME", "POST",
             {"decision": "deny"}, token=CONTRIB)
check("a settled approval cannot be re-decided", st == 409, str(st))

print("\n== once approved, the same call runs ==")
out = run(_run_with_gate(tool, {"kind": "shell", "command": "nmap x.acme.example"}))
check("the approved call now reaches the tool body",
      ran["count"] == 1 and out.get("ok") is True, str(out)[:160])

# ----------------------------------------------------------- deny path
print("\n== a deny rule refuses outright, and records decided_by=rule ==")
dtool, dran = _dummy_tool()
# task_ghost also matches the require string rule, but deny wins; use a
# plain tool name so only the curl deny rule applies here.
dtool.name = "replay"
out = run(_run_with_gate(dtool, {"raw": "curl http://x.acme.example"}))
check("the denied call is refused", out.get("approval_required") is True
      and out.get("decided_by") == "rule", str(out)[:200])
check("the denied tool body did NOT run", dran["count"] == 0)
denied = list(run(_approvals("denied")))
check("a denied decision was recorded by the rule",
      denied and denied[-1].decided_by == "rule")

# ----------------------------------------------------------- turbo path
print("\n== turbo auto-approves a REQUIRE, records decided_by=turbo ==")
ttool, tran = _dummy_tool()  # name task_ghost -> matches the require rule
out = run(_run_with_gate(ttool, {"kind": "shell", "command": "nmap y.acme.example"},
                         turbo=True))
check("with turbo the required call runs", tran["count"] == 1 and out.get("ok"),
      str(out)[:160])
turbo_rows = [a for a in run(_approvals("approved"))
               if a.decided_by == "turbo"]
check("the auto-approval is stamped decided_by=turbo", len(turbo_rows) == 1,
      str(len(turbo_rows)))

print("\n== turbo does NOT override a deny ==")
t2, t2ran = _dummy_tool()
t2.name = "replay"
out = run(_run_with_gate(t2, {"raw": "curl http://z.acme.example"}, turbo=True))
check("a deny still refuses even with turbo on",
      out.get("approval_required") is True and out.get("decided_by") == "rule",
      str(out)[:160])
check("and the denied body still did not run", t2ran["count"] == 0)

print("\n== a rule that cannot be evaluated: the call waits for a person ==")


async def _old_rule(effect):
    # Written straight to the table, as before patterns were checked.
    from app.models import ApprovalRule
    async with SessionLocal() as s:
        r = ApprovalRule(project_id=PID, name="old lookahead", effect=effect,
                         pattern_type="regex", pattern="(?=zzz)")
        s.add(r)
        await s.commit()
        return r.id


async def _turn_on(rule_id):
    from app.models import ApprovalRule
    async with SessionLocal() as s:
        (await s.get(ApprovalRule, rule_id)).enabled = True
        await s.commit()


async def _bypassed(tool, args, **kw):
    ctx = gate.GateContext(project_id=PID, session_id=THREAD, **kw)
    with gate.active(ctx):
        return json.loads(unframe(await run_tool(tool, args)))


async def _yes():
    return 1


def _quiet(ran):
    # Does not echo its arguments, which here are longer than a result may be.
    async def body(**_):
        ran["count"] += 1
        return {"ok": True}
    return body


for effect in ("deny", "require"):
    RID = run(_old_rule(effect))
    st, rules = call("/api/approval-rules?project=ACME", token=ADMIN)
    by_id = {r["id"]: r for r in rules}
    check(f"{effect}: the rule says why it cannot be evaluated",
          "lookaround" in (by_id[RID]["problem"] or ""), str(by_id[RID]))
    st, off = call(f"/api/approval-rules/{RID}", "PATCH", {"enabled": False}, token=ADMIN)
    check(f"{effect}: it can be turned off", st == 200 and not off["enabled"], str(off))
    st, _ = call(f"/api/approval-rules/{RID}", "PATCH", {"enabled": True}, token=ADMIN)
    check(f"{effect}: but not on again", st == 422, str(st))
    run(_turn_on(RID))
    check(f"{effect}: a good rule has no problem",
          all(r["problem"] is None for i, r in by_id.items() if i != RID))
    utool, uran = _dummy_tool()
    utool.name = "list_things"
    args = {"q": f"harmless {effect}"}
    for label, kw in (("nothing", {}), ("turbo", {"turbo": True}),
                      ("the session auto-approve", {"auto": _yes}),
                      ("a key's bypass", {"key_bypass": "ci"})):
        out = run(_bypassed(utool, args, **kw))
        check(f"{effect}: with {label} on, it waits",
              uran["count"] == 0 and out.get("approval_required") is True
              and "old lookahead" in str(out), str(out)[:300])
    waiting = [a for a in run(_approvals("pending")) if a.rule_id == RID]
    check(f"{effect}: one row, saying why",
          len(waiting) == 1 and "could not be checked" in (waiting[0].preview or ""))
    st, _ = call(f"/api/approvals/{waiting[0].id}/decide?project=ACME", "POST",
                 {"decision": "approve"}, token=CONTRIB)
    run(_bypassed(utool, args))
    check(f"{effect}: a person's approval lets it run", uran["count"] == 1)
    st, _ = call(f"/api/approval-rules/{RID}?project=ACME", "DELETE", token=ADMIN)
    run(_bypassed(utool, {"q": "other"}))
    check(f"{effect}: with the rule gone, nothing waits", uran["count"] == 2)

st, rx = call("/api/approval-rules?project=ACME", "POST",
              {"name": "rx", "pattern_type": "regex", "pattern": "(z+)+$",
               "effect": "deny"}, token=ADMIN)
utool, uran = _dummy_tool()
utool.name = "list_things"
utool.fn = _quiet(uran)
out = run(_bypassed(utool, {"q": "z" * 60_000}, turbo=True))
check("a hostile pattern on a long argument is answered, and lets it run",
      st == 200 and uran["count"] == 1, str(out)[:200])
out = run(_bypassed(utool, {"q": "z" * 200_000}, turbo=True))
check("an argument over the cap waits, turbo or not",
      uran["count"] == 1 and out.get("approval_required") is True
      and "longer than" in str(out), str(out)[:300])
call(f"/api/approval-rules/{rx['id']}?project=ACME", "DELETE", token=ADMIN)

# --------------------------------------------------------- turbo endpoint
print("\n== the turbo switch is per-thread, over HTTP ==")
st, res = call(f"/api/approvals/turbo?project=ACME&thread={THREAD}", "POST",
               {"turbo": True}, token=CONTRIB)
check("a contributor turns turbo on for the thread",
      st == 200 and res["turbo"] is True, str(res))
st, briefs = call("/api/agent/sessions?project=ACME", token=ADMIN)
mine = [b for b in (briefs or []) if b["id"] == THREAD]
check("the session list reflects turbo on", mine and mine[0]["turbo"] is True)
st, res = call(f"/api/approvals/turbo?project=ACME&thread={THREAD}", "POST",
               {"turbo": False}, token=CONTRIB)
check("and it can be turned back off", res["turbo"] is False)

# ---------------------------------------------- no gate context = no gating
print("\n== with no gate context the chokepoint does not gate ==")
ngtool, ngran = _dummy_tool()  # name task_ghost -> would match the require rule


async def _plain(tool, args):
    # No gate.active(...) around it: the contextvar is unset, so
    # gate.decide returns None and run behaves exactly as before feat-03.
    return json.loads(unframe(await run_tool(tool, args)))


out = run(_plain(ngtool, {"kind": "shell", "command": "nmap n.acme.example"}))
check("a call with no gate context runs unimpeded",
      ngran["count"] == 1 and out.get("ok") is True, str(out)[:160])


print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
