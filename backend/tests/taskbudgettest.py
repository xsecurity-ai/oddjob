"""Per-task LLM budgets and the noise governor (feat-02).

Three parts. The first two are pure -- the budget's decisions and the
noise profiles, asserted against the functions themselves, no server.
The third drives the HTTP surface: the per-project noise profile is
accepted, validated and audited, and the chat route refuses to start a
run once the engagement's token budget is spent -- read back from
feat-08's call log, which is why a restart cannot forget it.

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


# =============================================================== part 1
# The budget's decisions, from two numbers and the caps.
from app.agent.taskbudget import Budget  # noqa: E402

check("no caps configured is an inactive budget",
      not Budget.from_config({}).active)

b = Budget(task_tokens=1000, run_tokens=200, run_turns=5, hard_step_cap=12)
check("a configured cap makes the budget active", b.active)

v = b.assess({"total_tokens": 100, "turns": 2})
check("under budget: a run may start", v.may_start, str(v))
check("step ceiling is the per-run turn cap under budget",
      v.step_ceiling == 5, str(v))
check("remaining task tokens are reported", v.task_tokens_left == 900, str(v))

# 850 spent of 1000 leaves 150, and a run may use up to 200: a run that
# must stop halfway is refused rather than started.
v = b.assess({"total_tokens": 850, "turns": 2})
check("remaining below a whole run is refused", not v.may_start, str(v))
check("refusal says the budget cannot cover a run",
      "cover a run" in v.reason, v.reason)

# Spent to the ceiling: nothing starts, with a different reason.
v = b.assess({"total_tokens": 1000, "turns": 2})
check("task token ceiling reached refuses the run", not v.may_start, str(v))
check("refusal names the token budget", "token budget reached" in v.reason,
      v.reason)

# Turn budget tightens the step ceiling as it nears -- the wrap-up.
bt = Budget(task_turns=10, run_turns=8, hard_step_cap=12)
v = bt.assess({"total_tokens": 0, "turns": 7})
check("near the turn ceiling the run is handed fewer steps",
      v.may_start and v.step_ceiling == 3, str(v))
v = bt.assess({"total_tokens": 0, "turns": 10})
check("turn ceiling reached refuses the run", not v.may_start, str(v))
check("refusal names the turn budget", "turn budget reached" in v.reason,
      v.reason)

# The budget only ever tightens the operator's own step cap, never widens it.
bw = Budget(run_turns=40, hard_step_cap=12)
check("per-run cap never exceeds the operator's hard step cap",
      bw.assess({"total_tokens": 0, "turns": 0}).step_ceiling == 12)

# Environment fallback, for a container that sets limits itself.
os.environ["ODDJOB_TASK_TOKEN_BUDGET"] = "777"
check("env fills a cap left at the default",
      Budget.from_config({}).task_tokens == 777)
check("a configured setting beats the env fallback",
      Budget.from_config({"agent.task_token_budget": 42}).task_tokens == 42)
del os.environ["ODDJOB_TASK_TOKEN_BUDGET"]

# A nonsense cap does not enforce a nonsense number.
check("a negative cap reads as no limit",
      Budget.from_config({"agent.task_turn_budget": -5}).task_turns == 0)


# =============================================================== part 2
# The noise profiles: words to numbers, back-off, and the governor's
# throttle feedback.
from app import noise  # noqa: E402

check("quiet is one request at a time",
      noise.pacing_for("quiet").in_flight == 1)
check("aggressive runs several at a host",
      noise.pacing_for("aggressive").in_flight == 8)
check("quiet is slower than aggressive",
      noise.pacing_for("quiet").rate < noise.pacing_for("aggressive").rate)
check("an unknown profile defaults to balanced, never crashes",
      noise.pacing_for("loud").rate == noise.pacing_for("balanced").rate)
check("the three profile words are the vocabulary",
      noise.NOISE_PROFILES == ("quiet", "balanced", "aggressive"))

check("first throttle waits the base", noise.backoff_delay(1, 5, 120) == 5)
check("each throttle doubles", noise.backoff_delay(3, 5, 120) == 20)
check("back-off is capped", noise.backoff_delay(10, 5, 120) == 120)
check("429 and 503 are throttles, 200 is not",
      noise.is_throttle(429) and noise.is_throttle(503)
      and not noise.is_throttle(200))

gov = noise.NoiseGovernor(noise.pacing_for("quiet"))
check("a throttle arms the host's cooldown",
      gov.note_status("h.acme.example", 429) == 5.0)
check("a second throttle lengthens it",
      gov.note_status("h.acme.example", 429) == 10.0)
check("a clean response clears the streak",
      gov.note_status("h.acme.example", 200) == 0.0)
check("one host's throttle does not touch another",
      gov.note_status("other.acme.example", 429) == 5.0)


# The governor paces a real burst: three fetches at one host under a
# one-at-a-time profile cannot all be in flight at once.
async def _paced():
    g = noise.NoiseGovernor(noise.pacing_for("quiet"))
    live = {"now": 0, "max": 0}

    async def one():
        async with g.slot("h.acme.example"):
            live["now"] += 1
            live["max"] = max(live["max"], live["now"])
            await asyncio.sleep(0.01)
            live["now"] -= 1

    await asyncio.gather(one(), one(), one())
    return live["max"]


check("quiet holds one request in flight per host",
      asyncio.run(_paced()) == 1)


# =============================================================== part 3
# The HTTP surface: the project profile, and enforcement on /chat.
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})
assert admin[0] in (200, 201), admin
token = admin[1]["access_token"]

call("/api/projects", "POST", {"code": "ACME", "name": "Acme"}, token=token)
call("/api/projects", "POST", {"code": "EMPTY", "name": "Empty"}, token=token)

# A fresh project is balanced by default.
st, pr = call("/api/projects/ACME", token=token)
check("a new project defaults to the balanced profile",
      st == 200 and pr["noise_profile"] == "balanced", str((st, pr)))

# The profile is settable and round-trips.
st, pr = call("/api/projects/ACME", "PATCH",
              {"noise_profile": "quiet"}, token=token)
check("the noise profile can be set", st == 200 and pr["noise_profile"] == "quiet",
      str((st, pr)))
st, pr = call("/api/projects/ACME", token=token)
check("the set profile is read back", pr["noise_profile"] == "quiet", str(pr))

# An unknown profile is refused, not coerced.
st, _ = call("/api/projects/ACME", "PATCH",
             {"noise_profile": "loud"}, token=token)
check("an unknown profile is a 422", st == 422, str(st))
st, pr = call("/api/projects/ACME", token=token)
check("the refused write left the profile alone", pr["noise_profile"] == "quiet",
      str(pr))

# The change is on the audit trail.
st, j = call("/audit/json?limit=1000&source=ui", token=token)
acts = {e["action"] for e in (j or {}).get("entries", [])}
check("setting the profile is audited", "project.noise_profile" in acts, str(acts))

# ---- enforcement on /chat ------------------------------------------
# A local provider so /chat has something to resolve; its URL is the
# discard port, which refuses at once -- it is only ever reached when
# the budget lets a run start, and the budget tests below do not.
cfg = {
    "agent.provider": "local",
    "agent.local_base_url": "http://127.0.0.1:9/v1",
    "agent.local_model": "stub-model",
    "agent.max_steps": 12,
    "agent.task_token_budget": 500,
    "agent.run_token_budget": 200,
}
st, _ = call("/api/settings", "PATCH", {"values": cfg}, token=token)
check("budget + local provider settings saved", st == 200, str(st))

with connect() as con:
    pid = con.execute("SELECT id FROM projects WHERE code='ACME'").fetchone()[0]

    def spend(project_id, total):
        con.execute(
            "INSERT INTO llm_calls (project_id, kind, provider, model,"
            " prompt_tokens, completion_tokens, cache_read_tokens,"
            " cache_write_tokens, total_tokens, turns, stop_reason,"
            " created_at, updated_at)"
            " VALUES (%s,'chat','local','stub-model',%s,0,0,0,%s,1,"
            " 'end_turn', now(), now())",
            (project_id, total, total))

    # 450 of 500 spent: only 50 left, below a whole 200-token run.
    spend(pid, 450)

st, body = call("/api/agent/chat?project=ACME", "POST",
                {"message": "carry on"}, token=token)
check("a run the remaining budget cannot cover is refused",
      st == 409, str((st, body)))
check("the refusal explains the budget",
      isinstance(body, dict) and "budget" in str(body.get("detail", "")).lower(),
      str(body))

# Spend past the ceiling: a different refusal.
with connect() as con:
    pid = con.execute("SELECT id FROM projects WHERE code='ACME'").fetchone()[0]
    con.execute(
        "INSERT INTO llm_calls (project_id, kind, provider, model,"
        " prompt_tokens, completion_tokens, cache_read_tokens,"
        " cache_write_tokens, total_tokens, turns, stop_reason,"
        " created_at, updated_at)"
        " VALUES (%s,'chat','local','stub-model',100,0,0,0,100,1,"
        " 'end_turn', now(), now())", (pid,))
st, body = call("/api/agent/chat?project=ACME", "POST",
                {"message": "again"}, token=token)
check("spending to the ceiling refuses the run", st == 409, str((st, body)))

# A project that has spent nothing is NOT blocked: the gate opens and
# the run proceeds to the (unreachable) model, which is a 502, not the
# budget's 409. Proves the budget is what blocks above, not the plumbing.
st, body = call("/api/agent/chat?project=EMPTY", "POST",
                {"message": "hello"}, token=token)
check("an unspent project is not blocked by the budget",
      st != 409, str((st, body)))


# The same decision in process, read straight from the committed rows --
# the accounting feat-08 records, which is why spend survives a restart.
from app.agent.accounting import usage_totals  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.routers.settings import load_all  # noqa: E402


async def _decide():
    async with SessionLocal() as s:
        allcfg = await load_all(s)
        spent = await usage_totals(s, project_id=pid)
        bud = Budget.from_config(allcfg, hard_step_cap=12)
        return bud, spent


bud, spent = asyncio.run(_decide())
check("the in-process budget reads the saved caps",
      bud.task_tokens == 500 and bud.run_tokens == 200, str(bud))
check("it reads the spend from the call log (survives a restart)",
      spent["total_tokens"] == 550, str(spent))
check("and refuses the run on that spend",
      not bud.assess(spent).may_start, str(bud.assess(spent)))


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
_sys.exit(1 if fail else 0)
