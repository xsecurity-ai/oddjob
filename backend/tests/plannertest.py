"""The autonomous planner loop (feat-06), first slice.

Two halves, tested as two. First the PURE ranking over a frontier --
asserted against `app.agent.planner.rank` directly, no server: worst
first (advance an open intent before probing a dark host), a genuinely
dark host is actionable, a host that already carries an open intent is
not. Then the engine over HTTP:

  * propose records a plan as a planner goal + intents, and the frontier
    picks them up as open intents on the next read;
  * one bounded cycle executes, records, and re-reads the frontier -- and
    a second cycle on the now-covered host reports `no_frontier`;
  * autonomy OFF only proposes (step refuses with `autonomy_off`);
  * a task budget that cannot cover a cycle stops it (`no_budget`);
  * a deny rule blocks the planned action (`gate`), recording nothing;
  * missing halves are named (`no_model`).

All hosts are `*.acme.example`; the admin (a site admin) is `admin` on
every project, so no per-project ACL user is needed.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8111")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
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


def qs(**kw):
    return "?" + urllib.parse.urlencode({k: v for k, v in kw.items()
                                         if v is not None})


# ====================================================================
# Part 1: the pure ranking, asserted against the function directly.
# ====================================================================
print("== pure ranking over a frontier ==")
from app.agent.planner import (  # noqa: E402
    ADVANCE,
    PROBE,
    RECHECK,
    first_actionable,
    rank,
)
from app.schemas import (  # noqa: E402
    FrontierAsset,
    FrontierFact,
    FrontierIntent,
    FrontierOut,
)

fro = FrontierOut(
    project="PURE", generated_at="2026-12-16T00:00:00+00:00",
    open_intents=[FrontierIntent(node_id=1, title="finish the SQLi",
                                 host="busy.acme.example", age_hours=10.0)],
    untested_assets=[
        FrontierAsset(host="dark.acme.example", target_id=11, intents=0,
                      scanned=False, reason="never explored"),
        FrontierAsset(host="busy.acme.example", target_id=12, intents=1,
                      scanned=False, reason="never explored"),
        FrontierAsset(host="scanned.acme.example", target_id=13, intents=0,
                      scanned=True, reason="scanned, not probed")],
    stale_facts=[FrontierFact(host="amber.acme.example", target_id=14,
                              inconclusive_facts=2)],
    counts={"open_intents": 1, "untested_assets": 3, "stale_facts": 1})

steps = rank(fro)
check("the open intent ranks first, as an advance move", steps[0].kind == ADVANCE,
      steps[0].kind)
check("...and an advance move is NOT auto-actionable in this slice",
      steps[0].actionable is False, steps[0])
by_host = {s.host: s for s in steps}
check("a genuinely dark host is a probe move, actionable",
      by_host["dark.acme.example"].kind == PROBE
      and by_host["dark.acme.example"].actionable, by_host.get("dark.acme.example"))
check("a host that already has an open intent is NOT actionable (dedup)",
      by_host["busy.acme.example"].actionable is False,
      by_host.get("busy.acme.example"))
check("a stale (only-inconclusive) host is a recheck move, actionable",
      by_host["amber.acme.example"].kind == RECHECK
      and by_host["amber.acme.example"].actionable, by_host.get("amber.acme.example"))
check("the top actionable move is the dark host, not the open intent",
      first_actionable(steps).host == "dark.acme.example",
      first_actionable(steps))
check("an empty frontier has no actionable move",
      first_actionable(rank(FrontierOut(
          project="E", generated_at="x", open_intents=[], untested_assets=[],
          stale_facts=[], counts={}))) is None)

# fire_probes (slice 2) raises an open intent from proposed to actionable,
# and it is then the TOP move (advance before probe). It changes nothing
# else: a probe/recheck move is unaffected.
steps_fire = rank(fro, fire_probes=True)
_adv = next(s for s in steps_fire if s.kind == ADVANCE)
check("with fire_probes on, the open intent becomes actionable",
      _adv.actionable is True, _adv)
check("...carrying the intent node id and the host to fire against",
      _adv.intent_node_id == 1 and _adv.host == "busy.acme.example", _adv)
check("with fire_probes on, the top actionable move is the open intent",
      first_actionable(steps_fire).kind == ADVANCE, first_actionable(steps_fire))
check("fire_probes off leaves the advance move proposed-only",
      next(s for s in rank(fro, fire_probes=False)
           if s.kind == ADVANCE).actionable is False)
check("fire_probes does not change what a dark-host probe move is",
      {s.host: s.actionable for s in steps_fire}["dark.acme.example"] is True)


# ====================================================================
# Part 2: the engine over HTTP.
# ====================================================================
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]


def project(code, autonomy=None):
    call("/api/projects", "POST", {"code": code, "name": code, "client": "Acme"},
         token=admin)
    call(f"/api/projects/{code}/scope", "POST", {"lines": ["*.acme.example"]},
         token=admin)
    if autonomy is not None:
        st, pr = call(f"/api/projects/{code}", "PATCH",
                      {"autonomy_max_cycles": autonomy}, token=admin)
        check(f"set up: {code} autonomy_max_cycles={autonomy} saved",
              st == 200 and pr.get("autonomy_max_cycles") == autonomy,
              f"{st} {pr.get('autonomy_max_cycles') if isinstance(pr, dict) else pr}")


def add(code, host):
    st, _ = call(f"/api/targets?project={code}", "POST", {"host": host},
                 token=admin)
    check(f"set up: {host} added to {code}", st == 201, f"{st} {_}")


# --- missing half: no model configured -- asserted BEFORE a site token is
# set, so "no model" is genuinely the state, not a contrived override.
print("\n== missing half: no model configured ==")
project("PLANF", autonomy=2)
add("PLANF", "f1.acme.example")
st, plan = call("/api/planner/plan" + qs(project="PLANF"), token=admin)
check("with no model anywhere, the plan reports blocked=no_model",
      plan["blocked"] == "no_model" and plan["model_configured"] is False, plan)
st, cyc = call("/api/planner/step" + qs(project="PLANF"), "POST", token=admin)
check("a step with no model is refused with no_model",
      cyc["executed"] is False and cyc["blocked"] == "no_model", cyc)

# Now a model and writes, site-wide. The planner never calls the model (its
# cycle is deterministic), but it refuses to act with none configured, so
# one is set to get past that half for the rest of the suite.
st, _ = call("/api/settings", "PATCH",
             {"values": {"agent.anthropic_token": "sk-ant-test-key",
                         "agent.allow_writes": True}}, token=admin)
check("set up: a site model token and writes-on are saved", st == 200, st)


print("\n== propose: rank the frontier and record the plan ==")
project("PLANA", autonomy=0)      # autonomy OFF: proposal-only
add("PLANA", "a1.acme.example")
add("PLANA", "a2.acme.example")
st, plan = call("/api/planner/plan" + qs(project="PLANA"), "POST", token=admin)
check("a plan is proposed", st == 200 and isinstance(plan, dict), f"{st} {plan}")
check("the plan ranks both dark hosts as actionable probe moves",
      sum(1 for s in plan["steps"] if s["actionable"]) == 2, plan.get("steps"))
check("every step carries a rationale",
      all(s["rationale"] for s in plan["steps"]), plan.get("steps"))
check("proposing recorded a planner goal and two intents under it",
      plan["goal_id"] and plan["recorded"] == 2, plan)
check("autonomy is off, so the plan reports blocked=autonomy_off",
      plan["blocked"] == "autonomy_off", plan.get("blocked"))
# The frontier picks the recorded intents up as open intents.
st, fr = call("/api/exploration/frontier" + qs(project="PLANA"), token=admin)
opens = {i["host"] for i in fr["open_intents"] if i["host"]}
check("the recorded intents now read as open intents on the frontier",
      {"a1.acme.example", "a2.acme.example"} <= opens, opens)

# A GET never records, whatever `record` says.
st, planb = call("/api/planner/plan" + qs(project="PLANA"), token=admin)
check("a GET plan records nothing (goal_id null, recorded 0)",
      st == 200 and planb["goal_id"] is None and planb["recorded"] == 0, planb)

print("\n== autonomy OFF: step only proposes, never acts ==")
st, cyc = call("/api/planner/step" + qs(project="PLANA"), "POST", token=admin)
check("stepping with autonomy off is refused with autonomy_off",
      st == 200 and cyc["executed"] is False and cyc["blocked"] == "autonomy_off",
      cyc)
check("...and it ran zero cycles", cyc["cycles_run"] == 0, cyc)

print("\n== one bounded cycle: execute, record, re-read ==")
project("PLANB", autonomy=3)
add("PLANB", "b1.acme.example")   # exactly one dark host
st, cyc = call("/api/planner/step" + qs(project="PLANB"), "POST", token=admin)
check("one cycle executes and records a probe intent",
      st == 200 and cyc["executed"] and cyc["recorded_id"]
      and cyc["step"]["kind"] == PROBE, cyc)
check("the cycle re-read the frontier -- open intents went up",
      cyc["frontier_after"]["open_intents"] > cyc["frontier_before"]["open_intents"],
      f"{cyc.get('frontier_before')} -> {cyc.get('frontier_after')}")
check("exactly one cycle ran", cyc["cycles_run"] == 1, cyc)
# The dark host now has an open intent, so the next cycle has nothing to do.
st, cyc2 = call("/api/planner/step" + qs(project="PLANB"), "POST", token=admin)
check("a second cycle on the now-covered host reports no_frontier",
      st == 200 and cyc2["executed"] is False and cyc2["blocked"] == "no_frontier",
      cyc2)

print("\n== a deny rule blocks the planned action ==")
project("PLANE", autonomy=3)
add("PLANE", "e1.acme.example")
st, _ = call("/api/approval-rules" + qs(project="PLANE"), "POST",
             {"name": "no planner writes", "pattern_type": "string",
              "pattern": "add_exploration_step", "effect": "deny"}, token=admin)
check("a deny rule on add_exploration_step is written", st == 200, f"{st} {_}")
st, cyc = call("/api/planner/step" + qs(project="PLANE"), "POST", token=admin)
check("the cycle is stopped by the gate, not worked around",
      st == 200 and cyc["executed"] is False and cyc["blocked"] == "gate",
      cyc)
check("...and the gate's own sentence is carried back",
      bool(cyc.get("gate_reason")), cyc.get("gate_reason"))
# Nothing was recorded: the host is still a dark untested asset.
st, fr = call("/api/exploration/frontier" + qs(project="PLANE"), token=admin)
check("a denied cycle recorded no intent (host still dark)",
      "e1.acme.example" in {a["host"] for a in fr["untested_assets"]}
      and not any(i["host"] == "e1.acme.example" for i in fr["open_intents"]),
      fr.get("open_intents"))

print("\n== fire a probe: advance an open intent (feat-06 slice 2) ==")
project("PLANP", autonomy=3)
add("PLANP", "p1.acme.example")
# cycle 1 records the intent -- fire_probes still off, so NO packets.
st, c1 = call("/api/planner/step" + qs(project="PLANP"), "POST", token=admin)
check("cycle 1 records the probe intent and fires nothing",
      c1["executed"] and c1["step"]["kind"] == PROBE
      and c1.get("task_id") is None, c1)
# the host now carries an open intent; with fire_probes OFF it is NOT actionable.
st, c2 = call("/api/planner/step" + qs(project="PLANP"), "POST", token=admin)
check("with fire_probes off, the open intent is not actionable (no_frontier)",
      c2["executed"] is False and c2["blocked"] == "no_frontier", c2)
# turn the second switch on.
st, prp = call("/api/projects/PLANP", "PATCH",
               {"autonomy_fire_probes": True}, token=admin)
check("set up: autonomy_fire_probes saved",
      st == 200 and prp.get("autonomy_fire_probes") is True, f"{st} {prp}")
st, plan = call("/api/planner/plan" + qs(project="PLANP"), token=admin)
check("the plan now reports fire_probes on and the advance move actionable",
      plan.get("fire_probes") is True
      and any(s["kind"] == ADVANCE and s["actionable"] for s in plan["steps"]),
      plan)
# the fired cycle queues a real portscan and marks the intent concluded.
st, c3 = call("/api/planner/step" + qs(project="PLANP"), "POST", token=admin)
check("a fired cycle queues a portscan and advances the open intent",
      c3["executed"] and c3["step"]["kind"] == ADVANCE
      and c3.get("task_id") and c3.get("probe_kind") == "portscan", c3)
check("firing drops the intent off the open-intents frontier",
      c3["frontier_after"]["open_intents"] < c3["frontier_before"]["open_intents"],
      f"{c3.get('frontier_before')} -> {c3.get('frontier_after')}")
# the queued task is real, pooled, and a portscan against the host.
st, tasks = call("/api/ghosts/tasks" + qs(project="PLANP"), token=admin)
fired = [t for t in (tasks or []) if t.get("id") == c3["task_id"]]
check("the fired cycle created a real queued portscan task",
      len(fired) == 1 and fired[0].get("kind") == "portscan", tasks)
# no double-fire: the concluded intent is gone, nothing else is actionable.
st, c4 = call("/api/planner/step" + qs(project="PLANP"), "POST", token=admin)
check("the planner never fires twice at the same intent (no_frontier)",
      c4["executed"] is False and c4["blocked"] == "no_frontier", c4)

print("\n== fire path: the gate stops a probe and leaves the intent open ==")
project("PLANG", autonomy=3)
add("PLANG", "g1.acme.example")
call("/api/planner/plan" + qs(project="PLANG"), "POST", token=admin)  # record intent
call("/api/projects/PLANG", "PATCH", {"autonomy_fire_probes": True}, token=admin)
st, _ = call("/api/approval-rules" + qs(project="PLANG"), "POST",
             {"name": "hold probes", "pattern_type": "string",
              "pattern": "task_ghost", "effect": "deny"}, token=admin)
check("a deny rule on task_ghost is written", st == 200, f"{st} {_}")
st, cg = call("/api/planner/step" + qs(project="PLANG"), "POST", token=admin)
check("the gate stops the fired probe (blocked=gate), not worked around",
      cg["executed"] is False and cg["blocked"] == "gate"
      and cg.get("gate_reason"), cg)
# the intent is still open and NO portscan was queued.
st, fr = call("/api/exploration/frontier" + qs(project="PLANG"), token=admin)
check("a gated probe left the intent open",
      any(i["host"] == "g1.acme.example" for i in fr["open_intents"]),
      fr.get("open_intents"))
st, tasks = call("/api/ghosts/tasks" + qs(project="PLANG"), token=admin)
check("...and queued no portscan",
      not any(t.get("kind") == "portscan" for t in (tasks or [])), tasks)

print("\n== fire path: a closed engagement window refuses (roe) ==")
project("PLANW", autonomy=3)
add("PLANW", "w1.acme.example")
call("/api/planner/plan" + qs(project="PLANW"), "POST", token=admin)  # record intent
call("/api/projects/PLANW", "PATCH", {"autonomy_fire_probes": True}, token=admin)
st, _ = call("/api/projects/PLANW", "PATCH",
             {"engagement_ends_at": "2020-01-01T00:00:00+00:00"}, token=admin)
check("set up: the engagement window is closed", st == 200, f"{st} {_}")
st, cw = call("/api/planner/step" + qs(project="PLANW"), "POST", token=admin)
check("a closed window refuses the probe (blocked=roe)",
      cw["executed"] is False and cw["blocked"] == "roe", cw)
st, tasks = call("/api/ghosts/tasks" + qs(project="PLANW"), token=admin)
check("...and queued no portscan",
      not any(t.get("kind") == "portscan" for t in (tasks or [])), tasks)

print("\n== missing half: the budget cannot cover a cycle ==")
# Site-wide: a task budget smaller than one run's cap means a run can
# never be covered, so a cycle refuses rather than starting one it cannot
# finish. Set last, so the acting tests above ran unbudgeted.
st, _ = call("/api/settings", "PATCH",
             {"values": {"agent.task_token_budget": 100,
                         "agent.run_token_budget": 1000}}, token=admin)
check("a tight task budget is saved", st == 200, st)
project("PLAND", autonomy=3)
add("PLAND", "d1.acme.example")
st, cyc = call("/api/planner/step" + qs(project="PLAND"), "POST", token=admin)
check("the cycle stops at the budget ceiling (no_budget)",
      st == 200 and cyc["executed"] is False and cyc["blocked"] == "no_budget",
      cyc)
st, plan = call("/api/planner/plan" + qs(project="PLAND"), token=admin)
check("the plan reports budget_ok false and blocked=no_budget",
      plan["budget_ok"] is False and plan["blocked"] == "no_budget", plan)

print("\n== scoping / isolation ==")
st, _ = call("/api/planner/plan", token=admin)
check("the planner requires a project (422 without one)", st == 422, st)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
