#!/usr/bin/env python3
"""The scope-aware egress guard for agent-directed external requests.

Two halves, like the approval gate's two suites (gatetest + approvaltest):

  * `destinations()` is a pure function -- what the guard treats as a
    destination and what it ignores -- asserted directly, no database.
  * the ruling itself is driven in-process against a real project and its
    scope, under the gate context the chokepoint reads, and once all the
    way through `tools.run` to prove the wiring: in scope allowed,
    out of scope refused and audited, unresolvable/ambiguous fails CLOSED,
    link-local and loopback refused, enforce vs warn honoured.

*.acme.example and the reserved documentation ranges only.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

import asyncio  # noqa: E402
import os  # noqa: E402

from app import scope  # noqa: E402
from app.agent import egress, gate  # noqa: E402
from app.agent.tools import Tool  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}")
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f"  got={got!r}" if got is not None else ""))


# ----------------------------------------------------------- pure: destinations
print("== destinations(): what is a destination, and what is not ==")
check("a url anywhere in the args is a destination",
      egress.destinations({"note": "see https://www.acme.example/x"})
      == ["https://www.acme.example/x"],
      egress.destinations({"note": "see https://www.acme.example/x"}))
check("a value under a destination key is one even with no scheme",
      egress.destinations({"url": "www.acme.example"}) == ["www.acme.example"])
check("a bare search query is NOT a destination (web_research's query)",
      egress.destinations({"query": "CVE-2026-1234 acme.example exploit"}) == [],
      egress.destinations({"query": "CVE-2026-1234 acme.example exploit"}))
check("destinations in a list are each taken",
      egress.destinations({"targets": ["a.acme.example", "b.acme.example"]})
      == ["a.acme.example", "b.acme.example"])
check("duplicates collapse to one",
      egress.destinations({"url": "x.acme.example", "also": "x.acme.example"})
      == ["x.acme.example"])
check("no destination -> empty", egress.destinations({"count": 5}) == [])


# --------------------------------------------------------------- DB: the ruling
async def _mk_project(session, code, scope_lines):
    from app.models import Project, ProjectScope
    pr = Project(code=code, name=code)
    session.add(pr)
    await session.flush()
    for line in scope_lines:
        e = scope.classify(line)
        session.add(ProjectScope(project_id=pr.id, kind=e.kind, value=e.value,
                                 included=e.included,
                                 include_subdomains=e.include_subdomains))
    await session.commit()
    return pr.id


async def _set_mode(session, mode):
    from app.models import Setting
    row = await session.get(Setting, egress.ENFORCE_SETTING)
    if row is None:
        session.add(Setting(key=egress.ENFORCE_SETTING, value=mode))
    else:
        row.value = mode
    await session.commit()


async def _audit_actions(session, code):
    from sqlalchemy import select

    from app.models import AuditEvent
    rows = (await session.execute(
        select(AuditEvent.action, AuditEvent.detail)
        .where(AuditEvent.source == "agent",
               AuditEvent.project_code == code))).all()
    return rows


async def db_section():
    from app.db import SessionLocal

    async with SessionLocal() as s:
        # in-scope allowlist: the acme.example zone, and one in-scope v4.
        pid = await _mk_project(s, "EGR-A",
                                ["*.acme.example", "acme.example",
                                 "198.51.100.0/24"])

    ctx = gate.GateContext(project_id=pid, session_id=None, turbo=False)

    # No gate context -> guard is not wired, returns None (opt-in).
    check("no context -> None (strictly opt-in)",
          (await egress.guard("web_research", {"url": "https://evil.example"}))
          is None)

    with gate.active(ctx):
        # in scope: allowed.
        d = await egress.guard("fetch", {"url": "https://www.acme.example/a"})
        check("in-scope destination allowed", d is not None and d.allow, d)

        # a tool with no destination: allowed untouched (web_research's query).
        d = await egress.guard("web_research", {"query": "acme.example login"})
        check("web_research query names no destination -> allowed",
              d is not None and d.allow, d)

        # out of scope: refused (enforce is the default).
        d = await egress.guard("fetch", {"url": "https://www.other.example/"})
        check("out-of-scope destination refused",
              d is not None and not d.allow and d.enforced, d)
        check("...refusal names 'out of scope'", d is not None
              and "out of scope" in d.reason, d and d.reason)

        # link-local (cloud metadata): refused regardless of scope -- SSRF.
        d = await egress.guard("fetch", {"url": "http://169.254.169.254/latest/"})
        check("link-local metadata address refused",
              d is not None and not d.allow, d)
        check("...for a link-local reason", d is not None
              and "link-local" in d.reason, d and d.reason)

        # unparseable/ambiguous destination: FAILS CLOSED.
        d = await egress.guard("fetch", {"url": "http://///"})
        check("unparseable destination fails CLOSED (refused)",
              d is not None and not d.allow, d)
        check("...with a 'could not confirm' reason", d is not None
              and "could not confirm" in d.reason, d and d.reason)

    # loopback refusal: the harness sets ODDJOB_ALLOW_LOOPBACK_TARGETS=1 for
    # webtest, so turn it off just here to assert the deployment behaviour.
    saved = os.environ.pop("ODDJOB_ALLOW_LOOPBACK_TARGETS", None)
    try:
        with gate.active(ctx):
            d = await egress.guard("fetch", {"url": "http://127.0.0.1:9/"})
            check("loopback destination refused (deployment posture)",
                  d is not None and not d.allow, d)
    finally:
        if saved is not None:
            os.environ["ODDJOB_ALLOW_LOOPBACK_TARGETS"] = saved

    # No project in context + a destination: cannot confirm -> fails CLOSED.
    noproj = gate.GateContext(project_id=None, session_id=None, turbo=False)
    with gate.active(noproj):
        d = await egress.guard("fetch", {"url": "https://www.acme.example/"})
        check("no project to decide against fails CLOSED",
              d is not None and not d.allow and "no project" in d.reason, d)

    # Audit: allow AND deny were both recorded against the project.
    async with SessionLocal() as s:
        rows = await _audit_actions(s, "EGR-A")
    acts = {a for a, _ in rows}
    check("allow decisions are audited", "agent.egress.allow" in acts, acts)
    check("deny decisions are audited", "agent.egress.deny" in acts, acts)

    # enforce vs warn: same out-of-scope destination, warn lets it through.
    async with SessionLocal() as s:
        await _set_mode(s, "warn")
    with gate.active(ctx):
        d = await egress.guard("fetch", {"url": "https://www.other.example/"})
        check("warn mode allows the out-of-scope call",
              d is not None and d.allow, d)
    async with SessionLocal() as s:
        rows = await _audit_actions(s, "EGR-A")
    check("...but still audits it as a warn",
          any(a == "agent.egress.warn" for a, _ in rows), rows)
    async with SessionLocal() as s:
        await _set_mode(s, "enforce")

    # Through tools.run: the real chokepoint frames the block, and a tool
    # whose destination is in scope actually runs.
    ran = {"called": False}

    async def _fn(**kw):
        ran["called"] = True
        return {"ok": True}

    tool = Tool("fetch", "test fetch", {"type": "object", "properties": {}}, _fn)
    with gate.active(ctx):
        from app.agent import tools as _t
        out = await _t.run(tool, {"url": "https://www.other.example/"})
        check("run() blocks an out-of-scope call at the chokepoint",
              '"egress_blocked"' in out and not ran["called"], out[:120])
        out = await _t.run(tool, {"url": "https://www.acme.example/ok"})
        check("run() lets an in-scope call reach the tool",
              ran["called"] and '"ok"' in out, out[:120])


asyncio.run(db_section())

print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
