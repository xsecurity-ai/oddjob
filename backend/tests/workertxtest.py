"""No transaction is held open across a model call (#522).

The remediation worker opened one session per finding and kept it for the
whole iteration: it picked the finding, bumped `remediation_attempts` (a
pending row write), loaded the provider settings, and only then awaited the
model -- tens of seconds, sometimes a timeout. For that whole round-trip the
connection sat `idle in transaction`: the xmin horizon pinned so vacuum
reclaimed nothing on any table, and since #512 Postgres kills the backend at
`idle_in_transaction_session_timeout`, so a slow model that DID answer had
its iteration fail on commit. The PoC worker had the same shape, and so did
`build_one` behind the single-finding "prove this" route.

Measured from the outside, the way it was found and the way #512's test
does it: a fake model that sleeps, and `pg_stat_activity` on the suite's own
database while it sleeps. Then the two things the fix must not break: the
answer is still written, and an answer that arrives AFTER somebody else
filled the field in is discarded rather than overwriting theirs.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request
from types import SimpleNamespace

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
# Two engagements, because the two workers choose differently: the
# remediation worker is site-wide (worst finding with no remediation,
# anywhere), the PoC worker per project (worst finding with no proof).
for code in ("WTX", "WTP"):
    call("/api/projects", "POST", {"code": code, "name": "Worker tx " + code},
         token=admin)
    call(f"/api/targets?project={code}", "POST",
         {"host": "app.acme.example"}, token=admin)
for code, title, sev in (("WTX", "Remediate me", "critical"),
                         ("WTX", "Filled meanwhile", "high"),
                         ("WTP", "Prove me", "critical"),
                         ("WTP", "Proved meanwhile", "high"),
                         ("WTP", "Prove me by hand", "medium")):
    call(f"/api/vulns?project={code}", "POST",
         {"host": "app.acme.example", "title": title, "severity": sev,
          "port": 8080}, token=admin)

from _pg import connect  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.agent import pocworker, providers, remediate  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import AgentTask, LlmCall, Poc, Project, Target, Vuln  # noqa: E402

#: How long the fake model takes. Long enough that a transaction held
#: across it is unmistakable, short enough to keep the suite quick.
SLEEP = 3.0
#: When we look, and how old an idle transaction must be to count. A
#: short-lived one at the edges of a phase is fine; one spanning the call
#: is the bug.
LOOK_AT = 1.8
OLDER_THAN = 1.0

REMEDIATION = ("Upgrade the affected component to a supported release and "
               "restrict access to the interface to the management network.")
TEMPLATE = """id: poc-worker-tx
info:
  name: Worker transaction test
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers:
      - type: status
        status:
          - 200
"""


def fake_model(text: str):
    async def chat(*_a, **_k):
        await asyncio.sleep(SLEEP)
        return SimpleNamespace(text=text, usage=None, turns=1,
                               stop_reason="end_turn", history=[], steps=[])
    return chat


def idle_in_tx(con) -> list[tuple]:
    """Backends on this database idle in a transaction for > OLDER_THAN s."""
    return con.execute(
        "SELECT pid, now() - xact_start, left(query, 120) "
        "FROM pg_stat_activity "
        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
        "AND state = 'idle in transaction' "
        "AND state_change < now() - make_interval(secs => %s)",
        (OLDER_THAN,)).fetchall()


async def vid(title: str) -> int:
    async with SessionLocal() as s:
        return (await s.execute(select(Vuln.id).where(
            Vuln.title == title))).scalar_one()


async def during(coro, meanwhile=None):
    """Run `coro`; at LOOK_AT into the model call, look at the database
    (and optionally do something to it). -> (result, leaked, seen)."""
    task = asyncio.create_task(coro)
    await asyncio.sleep(LOOK_AT)
    with connect() as con:
        leaked = idle_in_tx(con)
        seen = meanwhile(con) if meanwhile else None
    return await task, leaked, seen


# Whatever the provider is, the fake answers. `_ask` imports these at
# call time, so patching the module attributes is enough.
providers.openai_chat = providers.anthropic_chat = fake_model(REMEDIATION)


async def main():
    # The PoC findings already carry remediation, so the site-wide
    # remediation worker leaves them alone.
    with connect() as con:
        con.execute("UPDATE vulns SET remediation = 'From the scanner.', "
                    "remediation_source = 'scanner' WHERE title LIKE 'Prove%%'")
    print("\n--- remediation: no transaction across the model call ---")
    first = await vid("Remediate me")

    def attempts(con):
        return con.execute("SELECT remediation_attempts FROM vulns "
                           "WHERE id = %s", (first,)).fetchone()[0]

    outcome, leaked, seen = await during(remediate._one("low"), attempts)
    check("no backend sits idle in transaction while the model is asked",
          not leaked, leaked)
    check("the attempt was committed BEFORE the call (a crash still counts)",
          seen == 1, seen)
    check("the iteration reports done", outcome == "done", outcome)
    async with SessionLocal() as s:
        v = await s.get(Vuln, first)
        check("the remediation is written", v.remediation == REMEDIATION,
              v.remediation)
        check("and attributed to the agent", v.remediation_source == "agent",
              v.remediation_source)
        check("attempts counted once", v.remediation_attempts == 1,
              v.remediation_attempts)
        n = (await s.execute(select(LlmCall).where(
            LlmCall.label == f"vuln:{first}",
            LlmCall.kind == "remediation"))).scalars().all()
        check("the spend is recorded", len(n) == 1, len(n))

    print("\n--- remediation: an answer filled in meanwhile is kept ---")
    second = await vid("Filled meanwhile")
    mine = "Written by the operator while the model was thinking."

    def fill(con):
        # Would block on the old code's held row lock; with the fix there
        # is no lock to wait on.
        con.execute("SET lock_timeout = '1s'")
        con.execute("UPDATE vulns SET remediation = %s, "
                    "remediation_source = 'manual' WHERE id = %s",
                    (mine, second))

    outcome, leaked, _ = await during(remediate._one("low"), fill)
    check("the iteration reports skipped", outcome == "skipped", outcome)
    async with SessionLocal() as s:
        v = await s.get(Vuln, second)
        check("the operator's remediation is NOT overwritten",
              v.remediation == mine, v.remediation)
        check("nor its source", v.remediation_source == "manual",
              v.remediation_source)
        check("and no error is pinned on it", v.remediation_error is None,
              v.remediation_error)

    providers.openai_chat = providers.anthropic_chat = fake_model(TEMPLATE)
    async with SessionLocal() as s:
        pid = (await s.execute(select(Project.id).where(
            Project.code == "WTP"))).scalar_one()
    sev = ("critical", "high")

    print("\n--- PoC worker: no transaction across the model call ---")
    prove = await vid("Prove me")
    outcome, leaked, _ = await during(pocworker._one(pid, sev))
    check("no backend sits idle in transaction while the model is asked",
          not leaked, leaked)
    check("the iteration reports done", outcome == "done", outcome)
    async with SessionLocal() as s:
        pocs = (await s.execute(select(Poc).where(
            Poc.vuln_id == prove))).scalars().all()
        check("one proof is stored, with the template",
              len(pocs) == 1 and pocs[0].template == TEMPLATE.strip(),
              [p.template for p in pocs])
        tasks = (await s.execute(select(AgentTask).where(
            AgentTask.kind == "poc"))).scalars().all()
        check("and its validation is queued",
              any(json.loads(t.args).get("poc_id") == pocs[0].id
                  for t in tasks), [t.args for t in tasks])

    print("\n--- PoC worker: a proof that arrived meanwhile wins ---")
    other = await vid("Proved meanwhile")

    def prove_by_hand(con):
        tid = con.execute("SELECT target_id FROM vulns WHERE id = %s",
                          (other,)).fetchone()[0]
        con.execute("INSERT INTO pocs (target_id, vuln_id, title, status, created_at, updated_at) "
                    "VALUES (%s, %s, 'by hand', 'unconfirmed', now(), now())", (tid, other))

    outcome, leaked, _ = await during(pocworker._one(pid, sev), prove_by_hand)
    check("the iteration reports skipped", outcome == "skipped", outcome)
    async with SessionLocal() as s:
        pocs = (await s.execute(select(Poc).where(
            Poc.vuln_id == other))).scalars().all()
        check("only the proof written meanwhile exists",
              [p.title for p in pocs] == ["by hand"], [p.title for p in pocs])

    print("\n--- build_one (the 'prove this' route): no transaction "
          "across the call ---")
    hand = await vid("Prove me by hand")

    async def route_like():
        # The route reads on its session before calling build_one --
        # exactly what left a read transaction open across the call.
        async with SessionLocal() as s:
            v = await s.get(Vuln, hand)
            t = await s.get(Target, v.target_id)
            pr = await s.get(Project, pid)
            poc = await pocworker.build_one(s, v, pr, t.host)
            await s.commit()
            return poc.id

    poc_id, leaked, _ = await during(route_like())
    check("no backend sits idle in transaction while the model is asked",
          not leaked, leaked)
    async with SessionLocal() as s:
        p = await s.get(Poc, poc_id)
        check("and the proof is stored afterwards",
              p is not None and p.vuln_id == hand, p)


asyncio.run(main())

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
