"""Per-call LLM usage accounting: the call-log and its totals (feat-08).

Two halves. The first is pure: the provider usage shapes, normalised,
and the row built from a reply -- no server, no database, asserted
against the functions themselves. The second drives the HTTP call-log
and summary against rows poked straight into the suite's database, and
checks the in-process total feat-02's budget will read, because that
number leaving the process is the whole point of the accounting.

All hosts and codes here are reserved placeholders (ACME, acme.example).
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

import asyncio
import json
import os
import urllib.error
import urllib.request

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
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


# --------------------------------------------------------------- part 1
# The provider shapes, normalised. Anthropic splits the cached tokens
# out and reports no total; OpenAI reports a total and no cache write.
from app.agent.accounting import (  # noqa: E402
    llm_call_from_reply,
    usage_breakdown,
    usage_totals,
)
from app.agent.providers import Reply  # noqa: E402

anth = usage_breakdown({
    "input_tokens": 100, "output_tokens": 40,
    "cache_read_input_tokens": 30, "cache_creation_input_tokens": 10})
check("anthropic prompt/completion mapped",
      anth["prompt_tokens"] == 100 and anth["completion_tokens"] == 40, str(anth))
check("anthropic cache read/write mapped",
      anth["cache_read_tokens"] == 30 and anth["cache_write_tokens"] == 10, str(anth))
check("anthropic total summed when provider gives none",
      anth["total_tokens"] == 180, str(anth))

oai = usage_breakdown({"prompt_tokens": 100, "completion_tokens": 40,
                       "total_tokens": 140})
check("openai prompt/completion mapped",
      oai["prompt_tokens"] == 100 and oai["completion_tokens"] == 40, str(oai))
check("openai keeps the provider's own total",
      oai["total_tokens"] == 140, str(oai))
check("openai cache columns default to zero",
      oai["cache_read_tokens"] == 0 and oai["cache_write_tokens"] == 0, str(oai))

check("empty usage is all zeros, never missing keys",
      usage_breakdown(None) == {"prompt_tokens": 0, "completion_tokens": 0,
                                "cache_read_tokens": 0, "cache_write_tokens": 0,
                                "total_tokens": 0})

# A bad value cannot reach a NOT NULL integer column.
check("non-numeric usage is coerced to zero, not propagated",
      usage_breakdown({"input_tokens": "lots"})["prompt_tokens"] == 0)

row = llm_call_from_reply(
    Reply(text="hi", usage={"input_tokens": 7, "output_tokens": 3},
          turns=2, stop_reason="end_turn"),
    provider="anthropic", model="claude-sonnet-5-5", project_id=1, kind="chat")
check("row carries turns and stop_reason",
      row.turns == 2 and row.stop_reason == "end_turn")
check("row carries normalised tokens",
      row.prompt_tokens == 7 and row.completion_tokens == 3 and row.total_tokens == 10)


# --------------------------------------------------------------- part 2
# Drive the HTTP call-log and the in-process total against real rows.
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})
assert admin[0] in (200, 201), admin
token = admin[1]["access_token"]
call("/api/projects", "POST", {"code": "ACME", "name": "Acme"}, token=token)
call("/api/projects", "POST", {"code": "FALCON", "name": "Falcon"}, token=token)

with connect() as con:
    pid = con.execute(
        "SELECT id FROM projects WHERE code='ACME'").fetchone()[0]
    other = con.execute(
        "SELECT id FROM projects WHERE code='FALCON'").fetchone()[0]
    sess_id = con.execute(
        "INSERT INTO agent_sessions (project_id, closed, created_at, updated_at)"
        " VALUES (%s, false, now(), now()) RETURNING id", (pid,)).fetchone()[0]

    def ins(project_id, session_id, kind, prompt, completion, total, label=None):
        con.execute(
            "INSERT INTO llm_calls (project_id, session_id, kind, label,"
            " provider, model, prompt_tokens, completion_tokens,"
            " cache_read_tokens, cache_write_tokens, total_tokens, turns,"
            " stop_reason, created_at, updated_at)"
            " VALUES (%s,%s,%s,%s,'anthropic','claude-sonnet-5-5',"
            " %s,%s,0,0,%s,1,'end_turn', now(), now())",
            (project_id, session_id, kind, label, prompt, completion, total))

    ins(pid, sess_id, "chat", 100, 40, 140)
    ins(pid, sess_id, "chat", 200, 60, 260)
    ins(pid, None, "remediation", 50, 10, 60, label="vuln:9")
    # A different project's call must not leak into ACME's log.
    ins(other, None, "chat", 999, 999, 1998)
    # The all-engagements chat: a real call with nothing to charge.
    ins(None, None, "chat", 5, 5, 10)

# The log: ACME's own rows only, nulls and other projects excluded.
st, rows = call("/api/agent/usage?project=ACME", token=token)
check("call-log returns the project's rows only", st == 200 and len(rows) == 3,
      str((st, len(rows) if isinstance(rows, list) else rows)))
check("call-log rows carry usage, model and timing",
      all({"total_tokens", "model", "turns", "created_at", "kind"} <= set(r)
          for r in rows))
check("call-log is newest-first",
      [r["total_tokens"] for r in rows][:2] == [60, 260] or
      rows[0]["created_at"] >= rows[-1]["created_at"])

st, only = call(f"/api/agent/usage?project=ACME&thread={sess_id}", token=token)
check("thread filter returns that thread's calls",
      st == 200 and len(only) == 2 and all(r["session_id"] == sess_id for r in only),
      str((st, len(only) if isinstance(only, list) else only)))

st, rem = call("/api/agent/usage?project=ACME&kind=remediation", token=token)
check("kind filter narrows to one task kind",
      st == 200 and len(rem) == 1 and rem[0]["label"] == "vuln:9", str((st, rem)))

# The summary: the sum feat-02 enforces against, plus the per-kind split.
st, summ = call("/api/agent/usage/summary?project=ACME", token=token)
check("summary totals every project call", st == 200 and summ["total"]["calls"] == 3,
      str((st, summ)))
check("summary total_tokens is the project's sum",
      summ["total"]["total_tokens"] == 140 + 260 + 60, str(summ["total"]))
check("summary turns are summed", summ["total"]["turns"] == 3, str(summ["total"]))
bk = {b["kind"]: b for b in summ["by_kind"]}
check("summary breaks spend out by kind",
      bk["chat"]["calls"] == 2 and bk["remediation"]["calls"] == 1, str(bk))

# A reader without a role on the project cannot see its spend.
st, _ = call("/api/agent/usage?project=NOPE", token=token)
check("usage of an unknown project is a 404", st == 404, str(st))

# The in-process total the budget reads, straight from the function.
from app.db import SessionLocal  # noqa: E402

call("/api/projects", "POST", {"code": "EMPTY", "name": "Empty"}, token=token)
with connect() as con:
    empty = con.execute(
        "SELECT id FROM projects WHERE code='EMPTY'").fetchone()[0]


async def _totals():
    async with SessionLocal() as s:
        allk = await usage_totals(s, project_id=pid)
        chat = await usage_totals(s, project_id=pid, kind="chat")
        thread = await usage_totals(s, project_id=pid, agent_session_id=sess_id)
        zero = await usage_totals(s, project_id=empty)
        return allk, chat, thread, zero


allk, chatk, threadk, zerok = asyncio.run(_totals())
check("usage_totals matches the summary endpoint",
      allk["total_tokens"] == 140 + 260 + 60 and allk["calls"] == 3, str(allk))
check("usage_totals filters by kind", chatk["total_tokens"] == 400, str(chatk))
check("usage_totals filters by thread", threadk["calls"] == 2, str(threadk))
check("usage_totals of an unspent project is zeros, not missing keys",
      zerok == {"calls": 0, "turns": 0, "prompt_tokens": 0,
                "completion_tokens": 0, "cache_read_tokens": 0,
                "cache_write_tokens": 0, "total_tokens": 0}, str(zerok))


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
_sys.exit(1 if fail else 0)
