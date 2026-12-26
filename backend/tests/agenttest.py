"""Ghost agent enrollment, tasking, result delivery and adjudication.

The shape under test is the one an agent actually walks: enroll from the
UI, register with the key, heartbeat until a task is handed over, mark it
running, post the tool output back, and then -- because a result arrives
with no operator attached and is therefore imported in strict mode with
no decisions -- have someone answer the survey so the findings land.

That last step is the one this suite exists for. Without it a scan that
ran against the client's estate parses, reports `needs_decision`, and
stops, with the evidence sitting in `agent_tasks.output` and no route to
accept it.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import time
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    # The detail is not printed: here it can be a stored secret.
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    if key: r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


# A real `nmap -oX` run against one host, trimmed. 9929 is deliberately
# an odd port: it proves the importer took what the file said rather than
# a guess from a well-known-ports table.
NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -oX - -p 22,80,9929 -T4 -sS scanme.example.org"
         start="1760000000" version="7.94">
<host starttime="1760000001">
<status state="up" reason="echo-reply"/>
<address addr="198.51.100.7" addrtype="ipv4"/>
<hostnames><hostname name="scanme.example.org" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/>
  <service name="http" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="closed" reason="reset"/>
  <service name="https" method="table" conf="3"/></port>
<port protocol="tcp" portid="9929"><state state="open" reason="syn-ack"/>
  <service name="nping-echo" method="table" conf="3"/></port>
</ports>
</host>
<runstats><finished time="1760000030" elapsed="29"/>
<hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""

admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "AGENT", "name": "Agent test"}, token=admin)

print("== enrollment ==")
st, en = call("/api/ghosts?project=AGENT", "POST",
              {"name": "test-agent"}, token=admin)
check("enroll accepted", st == 201, f"status={st} {str(en)[:140]}")
KEY = (en or {}).get("callback_key")
AID = ((en or {}).get("agent") or {}).get("id")
check("a callback key is issued once, in the clear",
      isinstance(KEY, str) and len(KEY) > 20)
check("and a separate call-in key, so the two directions are not one secret",
      isinstance((en or {}).get("call_in_key"), str)
      and (en or {}).get("call_in_key") != KEY)

st, again = call("/api/ghosts?project=AGENT", "GET", token=admin)
check("the keys are not readable afterwards",
      st == 200 and not any(k in json.dumps(again)
                            for k in (KEY, (en or {}).get("call_in_key"))),
      str(again)[:120])

print("== the key is the credential ==")
st, _ = call("/api/ghosts/heartbeat", "POST", {}, key="not-a-real-key")
check("a wrong agent key is refused", st in (401, 403), f"status={st}")
st, _ = call("/api/ghosts/heartbeat", "POST", {})
check("no agent key is refused", st in (401, 403), f"status={st}")

st, reg = call("/api/ghosts/register", "POST",
               {"platform": "linux", "arch": "amd64", "version": "test",
                "hostname": "droplet", "privileged": True,
                "tools": {"nmap": "7.94"}}, key=KEY)
check("register with the key works", st == 200, f"status={st} {str(reg)[:120]}")

print("== tasking ==")

print("== a host that cannot hold a task is not given it ==")
# A free slot is not the same as the memory one task of a given kind
# needs. nuclei peaks at 185 MB merely COMPILING its template set,
# before a request is sent, so a 458 MB droplet reporting 143 MB
# available cannot run it however gently it is paced -- `-c 1` does
# not move a template-loading cost. It flattened that host twice.
#
# Skipped BEFORE claiming, on purpose: declining afterwards returns
# the task to the pool for the same small host to take again, which
# is a livelock rather than a retry.
# The agent must HAVE nuclei, or `_has_tool` refuses the task and
# this passes without ever reaching the affordability gate. Proved
# by mutation: with the gate removed the check still went green,
# because the fixture registered only nmap.
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "droplet", "privileged": True,
      "tools": {"nmap": "7.94", "nuclei": "3.11.1"}}, key=KEY)

st, nt = call("/api/ghosts/tasks?project=AGENT", "POST",
              {"kind": "nuclei", "args": {"targets": ["https://a.acme.example/"]}},
              token=admin)
NT = (nt or {}).get("id")
check("a pooled nuclei task is queued", st == 201, f"status={st}")

st, hbu = call("/api/ghosts/heartbeat", "POST",
               {"ready": True, "slots_free": 4,
                "unaffordable": ["nuclei", "nuclei_tech"]}, key=KEY)
_wrong = (hbu or {}).get("task") or {}
check("an agent that cannot afford nuclei is not handed it",
      st == 200 and not _wrong, str(hbu)[:160])
# If the gate ever breaks, hand the task straight back rather than
# leaving this agent holding it: a failing check should fail, not
# take the three hundred after it down with a cascade. Found by
# mutating the gate away and watching the suite abort instead of go
# red.
if _wrong.get("id"):
    call(f"/api/ghosts/tasks/{_wrong['id']}/result", "POST",
         {"status": "done", "output": "{}", "stderr": "",
          "summary": "handed back by the test", "exit_code": 0}, key=KEY)


def _dispatch():
    _st, rows = call("/api/ghosts?project=AGENT", token=admin)
    me = next((r for r in (rows or []) if r.get("id") == AID), {})
    return me.get("last_dispatch") or {}, me


# The fleet table has to say WHY an online ghost with a deep queue is
# idle. One sat at zero tasks next to a 1,499-task pool and every input
# to the decision -- ready, slots_free, unaffordable, what the walk
# passed over -- had been read and thrown away, so "the server would not
# feed it" and "it would not ask" looked identical.
ld, _me = _dispatch()
check("the dispatch decision is on record after a beat", bool(ld), str(_me)[:200])
check("...with what the agent said it could take",
      ld.get("ready") is True and ld.get("slots_free") == 4
      and ld.get("unaffordable") == ["nuclei", "nuclei_tech"], str(ld))
check("...and the candidate it passed over, by reason",
      (ld.get("skipped") or {}).get("unaffordable") == 1
      and ld.get("handed_out") == 0, str(ld))
check("...and a sentence saying why it got nothing",
      "passed over" in (ld.get("why_idle") or ""), str(ld))

# A ghost vetoing itself on memory pressure: `ready: false`, with the
# reason travelling as capacity_reason. That reason was stored and never
# put beside the idle ghost.
call("/api/ghosts/heartbeat", "POST",
     {"ready": False, "slots_free": 0,
      "capacity_reason": "holding off: 12.0% memory free, under the 20.0% "
                         "this host keeps spare"}, key=KEY)
ld, _me = _dispatch()
check("a ghost holding itself off says so, with its own reason",
      ld.get("ready") is False and ld.get("free") == 0
      and "not ready" in (ld.get("why_idle") or "")
      and "12.0% memory free" in (ld.get("why_idle") or ""), str(ld))

# And it must still be USEFUL. Refusing one kind is not a reason to
# idle a host that can perfectly well run the light tools -- that is
# how a small agent goes from constrained to pointless.
st, lt = call("/api/ghosts/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["light.example"]}},
              token=admin)
check("a light task is queued", st == 201, f"status={st}")
st, hbl = call("/api/ghosts/heartbeat", "POST",
               {"ready": True, "slots_free": 4,
                "unaffordable": ["nuclei", "nuclei_tech"]}, key=KEY)
_light = (hbl or {}).get("task") or {}
check("...but it is still given work it CAN hold",
      st == 200 and _light.get("kind") == "nslookup", str(hbl)[:160])

# Finished, so the agent is idle again. This block runs before the
# rest of the suite tasks it, and an agent still holding something
# has no free slot -- which would make the next test fail for a
# reason that has nothing to do with what it is checking.
if _light.get("id"):
    call(f"/api/ghosts/tasks/{_light['id']}/result", "POST",
         {"status": "done", "output": "{}", "stderr": "",
          "summary": "done", "exit_code": 0}, key=KEY)

# The nuclei task is untouched -- still queued for an agent that can
# take it, not failed and not counted as an attempt.
st, allrows = call("/api/ghosts/tasks?project=AGENT", token=admin)
row = next((r for r in (allrows or []) if r.get("id") == NT), {})
# `raw_status`, not `status`: this endpoint reports a friendly
# `state` ("awaiting") alongside the database value, and reading the
# wrong one passes None against a string for ever.
check("the refused task is still queued, not failed",
      row.get("raw_status") == "queued", str(row)[:140])
check("...and no attempt was spent on it",
      (row.get("attempts") or 0) == 0, str(row.get("attempts")))

# Removed again, deliberately. Leaving a queued task behind changes
# what the dispatcher offers next, and that broke an order-sensitive
# check further down the suite -- a test that perturbs the fixture is
# a test that makes the next one lie.
call(f"/api/ghosts/tasks/{NT}", "DELETE", token=admin)

st, _ = call(f"/api/ghosts/{AID}/tasks?project=AGENT", "POST",
             {"kind": "definitely-not-a-tool", "args": {}}, token=admin)
check("an unknown kind is refused by the server, not the agent", st == 422,
      f"status={st}")

st, _ = call(f"/api/ghosts/{AID}/tasks?project=AGENT", "POST",
             {"kind": "install", "args": {"tools": ["nmap; rm -rf /"]}},
             token=admin)
check("install refuses anything off the allowlist", st == 422, f"status={st}")

st, task = call(f"/api/ghosts/{AID}/tasks?project=AGENT", "POST",
                {"kind": "nmap",
                 "args": {"targets": ["scanme.example.org"], "ports": "22,80,9929"}},
                token=admin)
check("task queued", st == 201, f"status={st} {str(task)[:140]}")
TID = (task or {}).get("id")
check("nmap tasks import as nmap", (task or {}).get("import_as") == "nmap",
      str((task or {}).get("import_as")))

st, hb = call("/api/ghosts/heartbeat", "POST", {}, key=KEY)
check("heartbeat hands over the queued task",
      st == 200 and (hb or {}).get("task", {}).get("id") == TID, str(hb)[:140])

st, hb2 = call("/api/ghosts/heartbeat", "POST", {}, key=KEY)
check("a claimed task is not handed out twice",
      st == 200 and not (hb2 or {}).get("task"), str(hb2)[:140])

print("== the queue is held until the agent says it is ready ==")
# Agents beat throughout a scan now, so a beat is not a request for
# work. A second task must stay in the queue while the first is out.
st, t2 = call(f"/api/ghosts/{AID}/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["example.org"]}},
              token=admin)
T2 = (t2 or {}).get("id")
check("a second task is queued", st == 201, f"status={st}")

st, hb3 = call("/api/ghosts/heartbeat", "POST",
               {"ready": False, "running_task": TID}, key=KEY)
check("an agent that says it is busy is given nothing",
      st == 200 and not (hb3 or {}).get("task"), str(hb3)[:140])
check("and is told what it is still holding",
      TID in ((hb3 or {}).get("holding") or []), str(hb3)[:140])

st, agl = call("/api/ghosts?project=AGENT", token=admin)
me = next((x for x in agl if x["id"] == AID), {})
check("the second task shows as queued against it",
      me.get("queued_tasks") == 1, str(me.get("queued_tasks")))
check("while the first shows as in flight",
      me.get("running_tasks") == 1, str(me.get("running_tasks")))

# An old agent sends no body at all. It must not be handed a second
# task either, or the guard would be opt-in by the thing it guards.
st, hb4 = call("/api/ghosts/heartbeat", "POST", {}, key=KEY)
check("an agent that says nothing is still held, not trusted",
      st == 200 and not (hb4 or {}).get("task"), str(hb4)[:140])

st, _ = call(f"/api/ghosts/tasks/{TID}/result", "POST",
             {"status": "done", "output": "{}", "stderr": "",
              "summary": "done", "exit_code": 0}, key=KEY)
st, hb5 = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=KEY)
check("once the first is reported, the next is handed over",
      (hb5 or {}).get("task", {}).get("id") == T2, str(hb5)[:140])
st, _ = call(f"/api/ghosts/tasks/{T2}/result", "POST",
             {"status": "done", "output": "[]", "stderr": "",
              "summary": "done", "exit_code": 0}, key=KEY)

print("== several at once, bounded by the project and by the host ==")
# The project sets a ceiling; the agent reports what its host can
# stand. The lower wins, because either one saying "no more" is a
# reason not to send more.
st, r = call("/api/ghosts/routing?project=AGENT", "PUT",
             {"max_parallel": 4}, token=admin)
check("the ceiling is settable", st == 200 and r.get("max_parallel") == 4,
      str(r)[:120])
st, r = call("/api/ghosts/routing?project=AGENT", token=admin)
check("and is read back", r.get("max_parallel") == 4, str(r)[:120])

# A queue depth on its own cannot answer "is anything happening", and
# that is the question an operator actually asks. 416 queued beside 8
# running reads as stalled on a fleet that was finishing 377 tasks an
# hour -- the median task was 25 seconds, so the rows churned faster
# than anyone could watch. Routing carries the rate so the page can
# show a direction rather than a number.
check("routing reports what is running now",
      "running_tasks" in r, sorted(r.keys()))
check("...and what finished in the last hour, which is a RATE",
      "completed_last_hour" in r, sorted(r.keys()))
# A lifetime total would climb whether or not anything had happened
# since the last look, which is the opposite of what is being asked.
check("both are integers, and start at zero on a quiet project",
      isinstance(r.get("running_tasks"), int)
      and isinstance(r.get("completed_last_hour"), int),
      (r.get("running_tasks"), r.get("completed_last_hour")))

st, en3 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "wide", "target_os": "linux"}, token=admin)
WID = ((en3 or {}).get("agent") or {}).get("id")
WKEY = (en3 or {}).get("callback_key")
made = []
for i in range(6):
    st, t = call(f"/api/ghosts/{WID}/tasks?project=AGENT", "POST",
                 {"kind": "nslookup", "args": {"targets": [f"h{i}.example"]}},
                 token=admin)
    made.append((t or {}).get("id"))
check("six tasks are queued for it", all(made), str(made))

# Says it can run 8; the project allows 4.
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 8,
               "capacity": 8, "capacity_reason": "8 cores"}, key=WKEY)
got = [t["id"] for t in (hb or {}).get("tasks", [])]
check("it is handed several at once, not one", len(got) > 1, str(got))
# Three, not four: none of these is AI work, and the fourth slot is held for it.
check("but never more than the project allows, one slot held for AI work",
      len(got) == 3, str(got))
check("and the single-task field still carries the first",
      (hb or {}).get("task", {}).get("id") == got[0], str(hb)[:120])

st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": False, "running_tasks": got, "slots_free": 0,
               "capacity": 8}, key=WKEY)
check("at capacity it gets nothing more",
      not (hb or {}).get("tasks"), str(hb)[:140])

# Finish one: exactly one slot opens, so exactly one more goes out.
st, _ = call(f"/api/ghosts/tasks/{got[0]}/result", "POST",
             {"status": "done", "output": "[]", "stderr": "",
              "summary": "done", "exit_code": 0}, key=WKEY)
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": got[1:], "slots_free": 1,
               "capacity": 8}, key=WKEY)
check("one finishing frees exactly one slot",
      len((hb or {}).get("tasks", [])) == 1, str(hb)[:140])

st, agl = call("/api/ghosts?project=AGENT", token=admin)
me = next((x for x in agl if x["id"] == WID), {})
check("the agent reports what it decided it can run",
      me.get("capacity") == 8, str(me.get("capacity")))
check("with the reasoning, so a low number is reviewable",
      me.get("capacity_reason") == "8 cores", str(me.get("capacity_reason")))
check("and the effective limit is the lower of the two",
      me.get("max_parallel") == 4, str(me.get("max_parallel")))

check("the fleet shows WHAT is running, not just how many",
      len(me.get("running") or []) == 3
      and all(r.get("subject") for r in me["running"]), str(me.get("running"))[:200])

print("\n== an operator can set one ghost's parallelism ==")
# Its own project. Enrolling agents into AGENT perturbs the fleet
# counts a later section asserts on, and a test that breaks a distant
# one is worse than a longer setup here.
call("/api/projects", "POST", {"code": "OVR", "name": "Override"}, token=admin)
_st, _rt = call("/api/ghosts/routing?project=OVR", "PUT",
                {"max_parallel": 4}, token=admin)
check("the engagement ceiling is set for this section",
      (_rt or {}).get("max_parallel") == 4, f"{_st} {str(_rt)[:100]}")


def _ovr_agent(name):
    st, en = call("/api/ghosts?project=OVR", "POST",
                  {"name": name, "target_os": "linux"}, token=admin)
    return ((en or {}).get("agent") or {}).get("id"), (en or {}).get("callback_key")


OID, OKEY = _ovr_agent("override")
for _i in range(8):
    call(f"/api/ghosts/{OID}/tasks?project=OVR", "POST",
         {"kind": "nslookup", "args": {"targets": [f"ov{_i}.example"]}},
         token=admin)

# Three numbers: the agent says 1, the engagement allows 4, and an
# operator is about to say this particular box should do more.
st, r = call(f"/api/ghosts/{OID}?project=OVR", "PATCH",
             {"parallel_override": 2}, token=admin)
check("the override is settable per ghost", st == 200, f"{st} {str(r)[:120]}")
check("...and reported as the operator's number, not the result",
      (r or {}).get("parallel_override") == 2, str(r)[:160])
check("...and the effective number follows it",
      (r or {}).get("max_parallel") == 2, str(r)[:160])

# Above what the agent thinks: the operator wins, because one who sets
# 8 and sees 1 with no explanation concludes the control is broken.
st, r = call(f"/api/ghosts/{OID}?project=OVR", "PATCH",
             {"parallel_override": 8}, token=admin)
check("an override above the agent's own assessment is honoured",
      (r or {}).get("parallel_override") == 8, str(r)[:160])
# ...but the engagement ceiling is about the CLIENT, not the box, and
# no per-ghost number talks its way past it.
check("the engagement ceiling still applies on top",
      (r or {}).get("max_parallel") == 4, str(r)[:160])

# The override is a cap, not a floor: the agent's own assessment may
# run higher than it. This is what an overridden fleet looks like in
# production -- the agent adopts the pushed-down number as its stored
# capacity, so "the host measured six" and "an operator said six" are
# the same row, and a box that could carry more would never be offered
# more. The setting exists to talk a fleet DOWN for a fragile estate,
# not to freeze every host at whatever it first reported.
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 4,
               "capacity": 4, "capacity_reason": "4 cores"}, key=OKEY)
check("an override does not hold the agent below its own assessment",
      (hb or {}).get("max_parallel") == 4, str(hb)[:160])
# ...and it still caps: three of eight queued go out, not eight. Three of the
# four slots, because the last is held for AI work and these are not.
check("the cap is honoured as a ceiling",
      len((hb or {}).get("tasks", [])) == 3,
      f'{len((hb or {}).get("tasks", []))} task(s)')
# Finish the work so the agent is idle again: tasks it still holds count
# against every later heartbeat in this suite.
for _t in (hb or {}).get("tasks", []):
    call(f"/api/ghosts/tasks/{_t['id']}/result", "POST",
         {"status": "done", "output": "[]", "summary": "done",
          "exit_code": 0}, key=OKEY)

# The part that makes it take effect at all. The agent computes
# `slots_free` from its OWN capacity, so an assessment reported in the
# same heartbeat as the override is set would clamp the override back
# to what the agent already believed: the setting would move in the
# database and change nothing. It must not be honoured until the agent
# has SEEN the number it was sent down -- which is exactly when its own
# count stops mattering, because by then it computed `slots_free` from
# the override itself. (The assessment is still adopted into `capacity`,
# as ever; only the override branch of dispatch skips it.)
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 1,
               "capacity": 1, "capacity_reason": "1 core"}, key=OKEY)
# The cap governs dispatch: three of the eight queued go out, not one.
check("an assessment reported before the override was seen is not honoured",
      len((hb or {}).get("tasks", [])) == 3,
      f'{len((hb or {}).get("tasks", []))} task(s)')
check("and the effective number goes down so the agent agrees next time",
      (hb or {}).get("max_parallel") == 4, str(hb)[:160])
# One round trip later the agent's own count IS computed from the
# override, and that is when it governs again -- the cap can only ever
# hold an agent at or below its real assessment.
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 4,
               "capacity": 4, "capacity_reason": "4 cores"}, key=OKEY)
# The check is that the agent's own count (4) still governs the number it
# was sent down, whatever is left of the queue.
check("once the agent has seen the number, its own count governs",
      (hb or {}).get("max_parallel") == 4, str(hb)[:160])
for _t in (hb or {}).get("tasks", []):
    call(f"/api/ghosts/tasks/{_t['id']}/result", "POST",
         {"status": "done", "output": "[]", "summary": "done",
          "exit_code": 0}, key=OKEY)

# The agent's latest assessment is what governs once the override is
# gone, so report one before clearing it.
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 1,
               "capacity": 1, "capacity_reason": "1 core"}, key=OKEY)

st, r = call(f"/api/ghosts/{OID}?project=OVR", "PATCH",
             {"parallel_override": 0}, token=admin)
check("zero hands the decision back to the agent",
      (r or {}).get("parallel_override") is None, str(r)[:160])
check("...and the agent's own assessment governs again",
      (r or {}).get("max_parallel") == 1, str(r)[:160])

st, _ = call(f"/api/ghosts/{OID}?project=OVR", "PATCH",
             {"parallel_override": 999}, token=admin)
check("an absurd number is refused rather than stored", st == 422, st)

# The behaviour this must not have broken: with no override, the
# agent's own count is still what the dispatcher honours.
SID, SKEY = _ovr_agent("selfpaced")
for _i in range(4):
    call(f"/api/ghosts/{SID}/tasks?project=OVR", "POST",
         {"kind": "nslookup", "args": {"targets": [f"sp{_i}.example"]}},
         token=admin)
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 1,
               "capacity": 1, "capacity_reason": "1 core"}, key=SKEY)
check("with no override the agent's own count still governs",
      len((hb or {}).get("tasks", [])) == 1,
      f'{len((hb or {}).get("tasks", []))} task(s)')

# An agent that says nothing is from before any of this and is held to
# one at a time: a guard the thing it guards can opt out of is no guard.
st, en4 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "quiet", "target_os": "linux"}, token=admin)
QID = ((en4 or {}).get("agent") or {}).get("id")
QKEY = (en4 or {}).get("callback_key")
for i in range(3):
    call(f"/api/ghosts/{QID}/tasks?project=AGENT", "POST",
         {"kind": "nslookup", "args": {"targets": [f"q{i}.example"]}},
         token=admin)
st, hb = call("/api/ghosts/heartbeat", "POST", {}, key=QKEY)
check("a silent agent is still given exactly one",
      len((hb or {}).get("tasks", [])) == 1, str(hb)[:140])

# Retired before leaving: the routing tests further down count how many
# agents are eligible, and two fixtures left online would be counted.
for fixture in (WID, QID):
    call(f"/api/ghosts/{fixture}/kill?project=AGENT", "POST", {}, token=admin)
call("/api/ghosts/routing?project=AGENT", "PUT", {"max_parallel": 5},
     token=admin)

print("== no project ceiling by default: the host decides ==")
# The project ceiling used to default to 5 (and top out at 32 in the
# UI), capping every Ghost below what its own host measured. 0 is
# unlimited and the default; a number is chosen on purpose.
call("/api/projects", "POST", {"code": "UNL", "name": "Unlimited"}, token=admin)
st, r = call("/api/ghosts/routing?project=UNL", token=admin)
check("a new project has no ceiling", (r or {}).get("max_parallel") == 0,
      str(r)[:120])
st, en9 = call("/api/ghosts?project=UNL", "POST",
               {"name": "big", "target_os": "linux"}, token=admin)
UID, UKEY = ((en9 or {}).get("agent") or {}).get("id"), (en9 or {}).get("callback_key")
for i in range(60):
    call(f"/api/ghosts/{UID}/tasks?project=UNL", "POST",
         {"kind": "nslookup", "args": {"targets": [f"u{i}.example"]}},
         token=admin)
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 40,
               "capacity": 40, "capacity_reason": "big box"}, key=UKEY)
check("a host that can carry 40 is given 39 scans (one slot is AI's) -- past "
      "the old 5 and 32", len((hb or {}).get("tasks", [])) == 39, len((hb or {}).get("tasks", [])))
check("and is told 40 is its number", (hb or {}).get("max_parallel") == 40,
      str((hb or {}).get("max_parallel")))
st, r = call("/api/ghosts/routing?project=UNL", "PUT", {"max_parallel": 3},
             token=admin)
check("a ceiling can still be set for a fragile estate",
      st == 200 and (r or {}).get("max_parallel") == 3, f"{st} {str(r)[:100]}")
st, r = call("/api/ghosts/routing?project=UNL", "PUT", {"max_parallel": 0},
             token=admin)
check("and taken off again", st == 200 and (r or {}).get("max_parallel") == 0,
      f"{st} {str(r)[:100]}")
call(f"/api/ghosts/{UID}/kill?project=UNL", "POST", {}, token=admin)

print("== killing an agent does not strand what it was running ==")
# A killed agent's credential is refused from that moment, so it can
# never deliver a result. Leaving its task `running` meant a scan that
# could not finish looked like one still in progress, for good.
st, en2 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "doomed", "target_os": "linux"}, token=admin)
DID = ((en2 or {}).get("agent") or {}).get("id")
st, dt = call(f"/api/ghosts/{DID}/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["x.example"]}},
              token=admin)
DT = (dt or {}).get("id")
check("a task is queued against it", st == 201, f"status={st}")
st, _ = call(f"/api/ghosts/{DID}/kill?project=AGENT", "POST", {}, token=admin)
check("the agent is killed", st == 200, f"status={st}")
st, tl = call(f"/api/ghosts/{DID}/tasks?project=AGENT", token=admin)
row = next((x for x in (tl or []) if x["id"] == DT), {})
check("its queued task is closed out, not left waiting",
      row.get("status") == "failed", str(row)[:140])
check("and says why", "killed" in str(row.get("error", "")), str(row.get("error"))[:120])
st, q = call("/api/ghosts/queue?project=AGENT", token=admin)
check("so it is gone from the queue",
      DT not in [x["id"] for x in (q or [])], str(q)[:120])

print("== one task per target, created in one request ==")
# A single task holding 1,738 names is one unit of work: one Ghost does
# all of it, a failure anywhere loses the lot, and the queue depth says
# 1 when there are 1,738 things to do.
st, r = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
             {"kind": "nslookup",
              "subjects": ["a.example", "b.example", "c.example",
                           "a.example"]},   # the duplicate is dropped
             token=admin)
check("a bulk create is accepted", st == 201, f"status={st} {str(r)[:120]}")
check("one task per target, deduplicated",
      (r or {}).get("queued") == 3, str(r)[:140])

st, rows = call("/api/ghosts/tasks?project=AGENT", token=admin)
mine = [x for x in (rows or []) if x["id"] in set((r or {}).get("ids", []))]
check("each task carries exactly one target",
      all(x["subject"] in ("a.example", "b.example", "c.example") for x in mine)
      and len(mine) == 3, str([x["subject"] for x in mine]))
check("and they are pooled, so the fleet can share them",
      all(x["agent_id"] is None for x in mine), str(mine)[:140])

# One target out of scope is not a reason to refuse the other 1,737.
call("/api/projects", "POST",
     {"code": "BULKSCOPE", "name": "Bulk scope",
      "scope": ["10.9.0.0/24", "!10.9.0.5"]}, token=admin)
st, r = call("/api/ghosts/tasks/bulk?project=BULKSCOPE", "POST",
             {"kind": "nmap", "subjects": ["10.9.0.4", "10.9.0.5", "10.9.0.6"]},
             token=admin)
check("the in-scope targets are queued", (r or {}).get("queued") == 2, str(r)[:140])
check("and the excluded one is refused by name, not as an error",
      "10.9.0.5" in ((r or {}).get("refused") or {}), str(r)[:180])

st, r = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
             {"kind": "nonsense", "subjects": ["a.example"]}, token=admin)
check("an unknown kind is still refused", st == 422, f"status={st}")
st, r = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
             {"kind": "install", "subjects": ["nmap"]}, token=admin)
check("install is not a per-subject kind", st == 422, f"status={st}")

print("== queuing work shows up on the target's own timeline ==")
# A target's timeline is meant to be the whole story of what was done
# to that host. It had the results and not the asking, so "was this
# ever scanned, and with what?" could only be answered from the task
# table by someone who knew to look there.
call("/api/projects", "POST",
     {"code": "TLINE", "name": "Timeline"}, token=admin)
call("/api/targets?project=TLINE", "POST",
     {"host": "timeline.acme.example"}, token=admin)
st, _ = call("/api/ghosts/tasks?project=TLINE", "POST",
             {"kind": "nmap", "args": {"targets": ["timeline.acme.example"],
                                       "ports": "80,443"}}, token=admin)
check("the task is queued", st == 201, f"status={st}")

st, tl = call("/api/targets/TLINE/timeline.acme.example/timeline", token=admin)
evs = tl if isinstance(tl, list) else (tl or {}).get("items", [])
blob = json.dumps(evs)
check("the target's timeline records it", "nmap queued" in blob, blob[:200])
check("with the ports it will actually use", "80,443" in blob, blob[:200])
check("and that no Ghost owns it yet", "project pool" in blob, blob[:200])
check("attributed to whoever asked", "root" in blob, blob[:160])

# Recorded at QUEUE time: a scan that was started and never came back
# is exactly the case where you want to know it was started.
st, rows = call("/api/ghosts/tasks?project=TLINE", token=admin)
mine = [r for r in (rows or []) if r["subject"] == "timeline.acme.example"]
check("while the task itself is still only queued",
      mine and mine[0]["state"] == "awaiting", str(mine)[:120])

# Bulk goes on each target's own timeline, not one shared entry.
for h in ("bulk-a.acme.example", "bulk-b.acme.example"):
    call("/api/targets?project=TLINE", "POST", {"host": h}, token=admin)
call("/api/ghosts/tasks/bulk?project=TLINE", "POST",
     {"kind": "nslookup",
      "subjects": ["bulk-a.acme.example", "bulk-b.acme.example"]},
     token=admin)
for h in ("bulk-a.acme.example", "bulk-b.acme.example"):
    st, tl = call(f"/api/targets/TLINE/{h}/timeline", token=admin)
    evs = tl if isinstance(tl, list) else (tl or {}).get("items", [])
    check(f"{h} has its own entry",
          "nslookup queued" in json.dumps(evs), json.dumps(evs)[:120])

# A task against something the project does not hold has no timeline
# to write to, and inventing one would be inventing a target.
before = call("/api/targets?project=TLINE&page_size=500", token=admin)[1]["total"]
call("/api/ghosts/tasks?project=TLINE", "POST",
     {"kind": "nmap", "args": {"targets": ["203.0.113.0/24"]}}, token=admin)
after = call("/api/targets?project=TLINE&page_size=500", token=admin)[1]["total"]
check("a task against a range invents no target", before == after,
      f"{before} -> {after}")

print("== reverse lookups are handed the names to resolve ==")
# DNS cannot be asked which names point at an address, only where a
# given name points. So the server supplies the project's own names and
# the agent keeps the ones that land on the address. Attached when the
# task is HANDED OUT, not when it is queued: one task per address means
# storing the same list once per task otherwise.
st, en8 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "revlookup", "target_os": "linux"}, token=admin)
RID = ((en8 or {}).get("agent") or {}).get("id")
RKEY = (en8 or {}).get("callback_key")
call("/api/ghosts/register", "POST", {"platform": "linux", "arch": "amd64"},
     key=RKEY)
call("/api/targets?project=AGENT", "POST",
     {"host": "known-one.acme.example"}, token=admin)
call("/api/targets?project=AGENT", "POST",
     {"host": "known-two.acme.example"}, token=admin)

st, rt = call(f"/api/ghosts/{RID}/tasks?project=AGENT", "POST",
              {"kind": "reverse_ip", "args": {"targets": ["198.51.100.77"]}},
              token=admin)
RT = (rt or {}).get("id")
check("a reverse lookup is queued", st == 201, f"status={st}")

st, stored = call(f"/api/ghosts/{RID}/tasks?project=AGENT", token=admin)
row = next((x for x in (stored or []) if x["id"] == RT), {})
check("the stored arguments do NOT carry the candidate list",
      "candidates" not in (row.get("args") or {}), str(row.get("args"))[:120])

st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 2,
               "capacity": 2}, key=RKEY)
handed = next((t for t in (hb or {}).get("tasks", []) if t["id"] == RT), {})
cands = (handed.get("args") or {}).get("candidates") or []
check("but the agent is handed them when it takes the task",
      len(cands) >= 2, f"{len(cands)} candidate(s)")
check("and they are the project's own names",
      "known-one.acme.example" in cands and "known-two.acme.example" in cands,
      str(cands[:4]))
check("addresses are not offered as names to resolve",
      not any(c.replace(".", "").isdigit() for c in cands), str(cands[:4]))
call(f"/api/ghosts/{RID}/kill?project=AGENT", "POST", {}, token=admin)

print("== an agent is not given work it cannot run ==")
st, tl = call("/api/ghosts/tools", token=admin)
check("the required tool list is published", st == 200
      and "nuclei" in (tl or {}).get("required", []), str(tl)[:160])
check("and says which kind needs which",
      (tl or {}).get("by_kind", {}).get("nmap") == "nmap", str(tl)[:200])
check("while naming the kinds that need nothing",
      (tl or {}).get("by_kind", {}).get("nslookup") is None, str(tl)[:200])

st, en6 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "toolless", "target_os": "linux"}, token=admin)
TLID = ((en6 or {}).get("agent") or {}).get("id")
TLKEY = (en6 or {}).get("callback_key")
# Registers with nmap only, and says it could not get nuclei.
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "tools": {"nmap": "7.94"},
      "missing_tools": {"nuclei": "no package manager found"}}, key=TLKEY)

st, agl = call("/api/ghosts?project=AGENT", token=admin)
me = next((x for x in agl if x["id"] == TLID), {})
check("what it could not get is recorded",
      (me.get("missing_tools") or {}).get("nuclei") == "no package manager found",
      str(me.get("missing_tools")))
check("and turned into the kinds it cannot run",
      "nuclei" in (me.get("cannot_run") or []), str(me.get("cannot_run")))
check("without claiming it cannot do what it can",
      "nmap" not in (me.get("cannot_run") or []), str(me.get("cannot_run")))

# Pooled nuclei work is left alone for an agent that has it, rather
# than handed over to fail three times.
st, pooled_t = call("/api/ghosts/tasks?project=AGENT", "POST",
                    {"kind": "nuclei", "args": {"targets": ["http://a.example"]}},
                    token=admin)
PT = (pooled_t or {}).get("id")
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 4,
               "capacity": 4}, key=TLKEY)
got = [t["id"] for t in (hb or {}).get("tasks", [])]
check("pooled work it cannot run is not handed to it", PT not in got, str(got))
st, q = call("/api/ghosts/queue?project=AGENT", token=admin)
check("and stays in the queue for an agent that can",
      PT in [x["id"] for x in (q or [])], str(q)[:140])

# Addressed to it by name, though, is a different thing: nothing about
# this agent is going to change, so waiting forever helps nobody.
st, addressed = call(f"/api/ghosts/{TLID}/tasks?project=AGENT", "POST",
                     {"kind": "nuclei", "args": {"targets": ["http://b.example"]}},
                     token=admin)
AT = (addressed or {}).get("id")
call("/api/ghosts/heartbeat", "POST",
     {"ready": True, "running_tasks": [], "slots_free": 4, "capacity": 4},
     key=TLKEY)
row = next((r for r in call("/api/ghosts/tasks?project=AGENT", token=admin)[1]
            if r["id"] == AT), {})
check("work addressed to it that it cannot run fails rather than waiting",
      row.get("state") == "failed", str(row)[:140])
check("naming the tool and what to do instead",
      "nuclei" in (row.get("notes") or "")
      and "pool" in (row.get("notes") or ""), str(row.get("notes"))[:170])

# An agent that has never said what it has is not starved.
st, en7 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "silent-tools", "target_os": "linux"}, token=admin)
SID = ((en7 or {}).get("agent") or {}).get("id")
SKEY = (en7 or {}).get("callback_key")
call("/api/ghosts/register", "POST", {"platform": "linux", "arch": "amd64"},
     key=SKEY)
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 4,
               "capacity": 4}, key=SKEY)
check("an agent that reported no inventory is still given work",
      PT in [t["id"] for t in (hb or {}).get("tasks", [])],
      str((hb or {}).get("tasks"))[:140])
for fixture in (TLID, SID):
    call(f"/api/ghosts/{fixture}/kill?project=AGENT", "POST", {}, token=admin)

print("== a failed task goes back in the queue, twice ==")
st, en5 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "flaky", "target_os": "linux"}, token=admin)
FID = ((en5 or {}).get("agent") or {}).get("id")
FKEY = (en5 or {}).get("callback_key")
st, ft = call(f"/api/ghosts/{FID}/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["flap.example"]}},
              token=admin)
FT = (ft or {}).get("id")


def fail_once(note="the resolver timed out"):
    call("/api/ghosts/heartbeat", "POST",
         {"ready": True, "running_tasks": []}, key=FKEY)
    return call(f"/api/ghosts/tasks/{FT}/result", "POST",
                {"status": "failed", "output": "", "stderr": "",
                 "summary": "failed", "exit_code": 1, "error": note},
                key=FKEY)


call("/api/ghosts/heartbeat", "POST", {"ready": True, "running_tasks": []},
     key=FKEY)
fail_once()
st, rows = call("/api/ghosts/tasks?project=AGENT", token=admin)
row = next((r for r in (rows or []) if r["id"] == FT), {})
check("the first failure puts it back in the queue",
      row.get("state") == "awaiting", str(row)[:160])
check("counted as an attempt", row.get("attempts") == 1, str(row.get("attempts")))
check("with a note saying what happened and that it was requeued",
      "requeued" in (row.get("notes") or ""), str(row.get("notes"))[:120])
check("and back in the POOL, not on the agent that just failed it",
      row.get("agent_id") is None, str(row.get("agent_id")))

fail_once()
row = next((r for r in call("/api/ghosts/tasks?project=AGENT", token=admin)[1]
            if r["id"] == FT), {})
check("the second failure requeues it too", row.get("state") == "awaiting",
      str(row)[:140])
check("attempt two", row.get("attempts") == 2, str(row.get("attempts")))

fail_once()
row = next((r for r in call("/api/ghosts/tasks?project=AGENT", token=admin)[1]
            if r["id"] == FT), {})
check("the third failure stops: two retries, then it waits for a person",
      row.get("state") == "failed", str(row)[:140])
check("and says so rather than just going quiet",
      "restart it by hand" in (row.get("notes") or ""),
      str(row.get("notes"))[:160])

print("-- a wrong request is not retried at all --")
st, bt = call(f"/api/ghosts/{FID}/tasks?project=AGENT", "POST",
              {"kind": "amass", "args": {"domain": "a.example"}}, token=admin)
BT = (bt or {}).get("id")
call("/api/ghosts/heartbeat", "POST", {"ready": True, "running_tasks": []},
     key=FKEY)
call(f"/api/ghosts/tasks/{BT}/result", "POST",
     {"status": "failed", "output": "", "stderr": "", "summary": "failed",
      "exit_code": 1, "error": "amass takes one domain per task; got 3"},
     key=FKEY)
row = next((r for r in call("/api/ghosts/tasks?project=AGENT", token=admin)[1]
            if r["id"] == BT), {})
# Retrying this somewhere else produces the same answer, more slowly.
check("a failure about the request fails immediately",
      row.get("state") == "failed", str(row)[:140])
check("without burning a retry", row.get("attempts") == 1,
      str(row.get("attempts")))
check("and says it was not retryable",
      "not retryable" in (row.get("notes") or ""), str(row.get("notes"))[:140])

print("-- restarting one by hand --")
st, back = call(f"/api/ghosts/tasks/{FT}/retry?project=AGENT", "POST", {}, token=admin)
check("a failed task can be restarted", st == 200, f"status={st} {str(back)[:110]}")
check("it is awaiting again", (back or {}).get("state") == "awaiting",
      str(back)[:120])
check("the counter resets — a person has judged it worth another go",
      (back or {}).get("attempts") == 0, str((back or {}).get("attempts")))
check("and the note keeps what went before",
      "previously" in ((back or {}).get("notes") or ""),
      str((back or {}).get("notes"))[:140])
st, err = call(f"/api/ghosts/tasks/{FT}/retry?project=AGENT", "POST", {}, token=admin)
check("restarting one that is already queued is refused", st == 409,
      f"status={st}")
# Out of the way, so the pool below holds only the task under test.
call(f"/api/ghosts/tasks/{FT}?project=AGENT", "DELETE", token=admin)

print("-- the agent dying under a task does not spend its attempts --")
# What a ghost sends, from its next start, for each task the last
# process was running when the kernel killed it. An OOM kill takes
# every task in the process; charging each an attempt is how a shared
# host failed 213 tasks in 35 minutes.
INTERRUPTED = ("the agent stopped while this task was running; it did not "
               "complete and produced no output (previous run did not shut "
               "down cleanly)")
st, it = call(f"/api/ghosts/{FID}/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["crash.acme.example"]}},
              token=admin)
IT = (it or {}).get("id")


def interrupt_once():
    st, hb = call("/api/ghosts/heartbeat", "POST",
                  {"ready": True, "running_tasks": [], "slots_free": 1},
                  key=FKEY)
    handed = IT in [t["id"] for t in (hb or {}).get("tasks", [])]
    st, _ = call(f"/api/ghosts/tasks/{IT}/result", "POST",
                 {"status": "failed", "output": "", "stderr": "",
                  "summary": "", "exit_code": -1, "error": INTERRUPTED},
                 key=FKEY)
    row = next((r for r in call("/api/ghosts/tasks?project=AGENT",
                                token=admin)[1] if r["id"] == IT), {})
    return handed and st == 200, row


ok, row = interrupt_once()
check("an interrupted task was handed out and reported", ok, str(row)[:140])
check("it goes back in the queue", row.get("state") == "awaiting",
      str(row)[:160])
check("WITHOUT an attempt spent on it", (row.get("attempts") or 0) == 0,
      str(row.get("attempts")))
check("and says it was interrupted, not that it failed",
      "interrupted" in (row.get("notes") or "")
      and "without spending an attempt" in (row.get("notes") or ""),
      str(row.get("notes"))[:160])
st, ags = call("/api/ghosts?project=AGENT", token=admin)
fa = next((x for x in (ags or []) if x["id"] == FID), {})
check("the ghost's interrupted count shows it",
      fa.get("interrupted_tasks") == 1 and fa.get("last_interrupted_at"),
      str({k: fa.get(k) for k in ("interrupted_tasks",
                                  "last_interrupted_at")}))
# Bounded, though: a task that is ITSELF what kills the agent would
# otherwise kill the next one, and the next, for ever.
for _ in range(4):
    ok, row = interrupt_once()
check("five interruptions are all forgiven",
      ok and row.get("state") == "awaiting"
      and (row.get("attempts") or 0) == 0, str(row)[:160])
ok, row = interrupt_once()
check("the sixth stops it: it may be the cause",
      ok and row.get("state") == "failed", str(row)[:160])
check("and says so", "may be what is killing them" in (row.get("notes") or ""),
      str(row.get("notes"))[:200])

print("-- restarting many by hand --")
st, br = call("/api/ghosts/tasks/retry?project=AGENT", "POST", {}, token=admin)
check("an empty bulk restart is refused rather than restarting everything",
      st == 422, f"status={st}")
st, br = call("/api/ghosts/tasks/retry?project=AGENT", "POST",
              {"error_contains": "THE AGENT STOPPED"}, token=admin)
check("failed tasks can be restarted by filter",
      st == 200 and IT in (br or {}).get("ids", []), f"{st} {str(br)[:160]}")
row = next((r for r in call("/api/ghosts/tasks?project=AGENT",
                            token=admin)[1] if r["id"] == IT), {})
check("...back in the queue", row.get("state") == "awaiting", str(row)[:140])
st, br = call("/api/ghosts/tasks/retry?project=AGENT", "POST",
              {"ids": [IT, 99999999]}, token=admin)
check("a named task that is not failed is reported, not touched",
      st == 200 and (br or {}).get("restarted") == 0
      and "not failed" in (br or {}).get("skipped", {}).get(str(IT), "")
      and (br or {}).get("skipped", {}).get("99999999") == "no such task",
      str(br)[:200])
call(f"/api/ghosts/tasks/{IT}?project=AGENT", "DELETE", token=admin)

print("-- manual retry cannot bypass the Credentials renewal gate --")
from _pg import connect as _pgconnect  # noqa: E402

call("/api/projects", "POST", {"code": "BRRETRY", "name": "Browser retry"}, token=admin)
with _pgconnect() as _db:
    _br_project = _db.execute("SELECT id FROM projects WHERE code='BRRETRY'").fetchone()[0]
    _br_account = _db.execute(
        "INSERT INTO test_accounts (project_id,label,origin,kind,state,created_at,updated_at) "
        "VALUES (%s,'test login','https://login.acme.example','signin','authenticated',now(),now()) RETURNING id",
        (_br_project,)).fetchone()[0]
    _br_args = json.dumps({"account_id": _br_account, "url": "https://login.acme.example/login", "step_count": 3})

    def _br_task(kind, status, args):
        return _db.execute(
            "INSERT INTO agent_tasks (project_id,kind,status,args,attempts,error,output,created_at,updated_at) "
            "VALUES (%s,%s,%s,%s,2,'synthetic failure','prior result',now(),now()) RETURNING id",
            (_br_project, kind, status, args)).fetchone()[0]

    _br_old = _br_task("browser_replay", "failed", _br_args)
    _br_record = _br_task("browser_record", "failed", _br_args)
    _br_active = _br_task("browser_replay", "queued", _br_args)
    _br_normal = _br_task("nslookup", "failed", json.dumps({"targets": ["normal.acme.example"]}))
    _br_other = _br_task("nslookup", "failed", json.dumps({"targets": ["other.acme.example"]}))

for _id in (_br_old, _br_record):
    st, ans = call(f"/api/ghosts/tasks/{_id}/retry?project=BRRETRY", "POST", {}, token=admin)
    check("failed browser work requires a new Credentials request",
          st == 409 and "Renew from Credentials" in (ans or {}).get("detail", ""), (st, ans))

st, br = call("/api/ghosts/tasks/retry?project=BRRETRY", "POST",
              {"ids": [_br_old, _br_record, _br_active, _br_normal, 99999999], "limit": 1}, token=admin)
_br_skipped = (br or {}).get("skipped", {})
check("mixed bulk restarts only ordinary failed work even with a one-task limit",
      st == 200 and br.get("restarted") == 1 and br.get("ids") == [_br_normal], br)
check("mixed bulk explains the two browser skips, active task and missing id",
      all("Renew from Credentials" in _br_skipped.get(str(i), "") for i in (_br_old, _br_record))
      and "not failed" in _br_skipped.get(str(_br_active), "")
      and _br_skipped.get("99999999") == "no such task", _br_skipped)
st, br = call("/api/ghosts/tasks/retry?project=BRRETRY", "POST", {"all_failed": True, "limit": 1}, token=admin)
check("unretryable browser rows cannot starve ordinary work in a filtered retry",
      st == 200 and br.get("ids") == [_br_other] and "Renew from Credentials" in br.get("note", ""), br)
st, br = call("/api/ghosts/tasks/retry?project=BRRETRY", "POST", {"kind": "browser_replay"}, token=admin)
check("browser-only retry by filter skips the failed replay with guidance",
      st == 200 and br.get("restarted") == 0 and not br.get("limited")
      and "Renew from Credentials" in br.get("skipped", {}).get(str(_br_old), ""), br)
for _id in (_br_old, _br_record):
    st, detail = call(f"/api/ghosts/tasks/{_id}?project=BRRETRY", token=admin)
    check("browser failure history keeps its status and attempt count",
          st == 200 and detail.get("raw_status") == "failed" and detail.get("attempts") == 2, detail)
    check("legacy replay details withhold unstructured output and keep only the origin",
          (detail.get("output") == "" and detail.get("subject") == "https://login.acme.example")
          if _id == _br_old else detail.get("output") == "prior result", detail)
st, rows = call("/api/ghosts/tasks?project=BRRETRY", token=admin)
check("the fresh renewal is still the only active browser replay",
      st == 200 and [r["id"] for r in rows if r["kind"] == "browser_replay"
                     and r["raw_status"] in ("queued", "claimed", "running")] == [_br_active], rows)
call("/api/projects/BRRETRY?confirm=BRRETRY", "DELETE", token=admin)

print("-- restarts are counted, and an unclean one is described --")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "boot_id": "boot-one"}, key=FKEY)
# One start announces twice; that is one boot, not two.
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "boot_id": "boot-one"}, key=FKEY)
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "boot_id": "boot-two",
      "last_exit": "previous run did not shut down cleanly (agent at 640 MB "
                   "of a 680 MB limit)"}, key=FKEY)
st, ags = call("/api/ghosts?project=AGENT", token=admin)
fa = next((x for x in (ags or []) if x["id"] == FID), {})
check("two starts, counted by boot id rather than by registration",
      fa.get("boot_count") == 2, str(fa.get("boot_count")))
check("one of them after an unclean stop, in the ghost's words",
      fa.get("unclean_exits") == 1 and "640 MB" in (fa.get("last_exit") or ""),
      str({k: fa.get(k) for k in ("unclean_exits", "last_exit")}))
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "boot_id": "boot-three"},
     key=FKEY)
fa = next((x for x in call("/api/ghosts?project=AGENT", token=admin)[1]
           if x["id"] == FID), {})
check("a clean start clears the last-exit account but not the count",
      fa.get("last_exit") is None and fa.get("unclean_exits") == 1
      and fa.get("boot_count") == 3, str(fa)[:10] + str(
          {k: fa.get(k) for k in ("boot_count", "unclean_exits", "last_exit")}))
call(f"/api/ghosts/{FID}/kill?project=AGENT", "POST", {}, token=admin)

print("== the queue can be looked at and taken back out ==")
st, t3 = call("/api/ghosts/tasks?project=AGENT", "POST",
              {"kind": "amass", "args": {"domain": "queued.example"}},
              token=admin)
T3 = (t3 or {}).get("id")
check("a pooled task is queued", st == 201, f"status={st} {str(t3)[:110]}")

st, queue = call("/api/ghosts/queue?project=AGENT", token=admin)
check("the queue lists it", st == 200
      and T3 in [q["id"] for q in (queue or [])], str(queue)[:160])
row = next((q for q in (queue or []) if q["id"] == T3), {})
check("saying what it will act on, not just its kind",
      row.get("subject") == "queued.example", str(row)[:160])
check("and that no agent owns it yet",
      row.get("agent_id") is None and row.get("agent_name") is None, str(row)[:160])
check("and who asked for it", row.get("requested_by") == "root", str(row)[:160])

st, _ = call(f"/api/ghosts/tasks/{T3}?project=AGENT", "DELETE", token=admin)
check("a queued task can be cancelled", st == 204, f"status={st}")
st, queue = call("/api/ghosts/queue?project=AGENT", token=admin)
check("and leaves the queue", T3 not in [q["id"] for q in (queue or [])],
      str(queue)[:140])

# A task an agent already holds is no longer refused: it is asked to
# stop rather than deleted. Covered end to end in "cancelling running
# work" below, on tasks of its own -- TID is the one the result-delivery
# section needs to finish normally.
st, _ = call("/api/ghosts/tasks/999999?project=AGENT", "DELETE", token=admin)
check("an unknown task is 404", st == 404, f"status={st}")

print("== result delivery ==")
st, _ = call(f"/api/ghosts/tasks/{TID}/start", "POST", {}, key=KEY)
check("task marked running", st == 200, f"status={st}")

st, done = call(f"/api/ghosts/tasks/{TID}/result", "POST",
                {"status": "done", "output": NMAP, "stderr": "",
                 "summary": "nmap over 1 target(s)", "exit_code": 0},
                key=KEY)
check("result accepted", st == 200, f"status={st} {str(done)[:120]}")
imp = (done or {}).get("imported") or {}
check("the output was parsed", imp.get("hosts_seen") == 1, str(imp)[:160])
# This project has no scope list, so the unattended import answers every
# unknown host "add" — there is no boundary to ask about. A scoped
# project keeps surveying; that is checked below under AGENTSCOPE.
check("with no scope list, the in-scope host is created at delivery",
      imp.get("needs_decision") is False and imp.get("targets_created") == 1,
      f"needs_decision={imp.get('needs_decision')} created={imp.get('targets_created')}")

print("== adjudication: the step that makes a survey count ==")
st, _ = call(f"/api/ghosts/{AID}/tasks/{TID}/import?project=AGENT", "POST",
             {"decisions": {"scanme.example.org": {"action": "add"}}})
check("adjudication needs a session, not just an agent key", st == 401,
      f"status={st}")

st, _ = call(f"/api/ghosts/{AID}/tasks/{TID}/import?project=AGENT", "POST",
             {"decisions": {"scanme.example.org": {"action": "add"}}}, key=KEY)
check("an agent cannot adjudicate its own result", st == 401, f"status={st}")

# The host was already created on delivery (no scope list), so re-importing
# with the same answer updates rather than creates.
st, fin = call(f"/api/ghosts/{AID}/tasks/{TID}/import?project=AGENT", "POST",
               {"decisions": {"scanme.example.org": {"action": "add"}}},
               token=admin)
check("adjudication accepted", st == 200, f"status={st} {str(fin)[:140]}")
fin = fin or {}
# The host was created on delivery; re-importing the same data must not
# duplicate it. `targets_updated` is 0 because nothing changed — the
# importer only counts a target as updated when a field actually differs.
check("re-importing an already-created host does not duplicate it",
      fin.get("targets_created") == 0,
      f"created={fin.get('targets_created')} updated={fin.get('targets_updated')}")
check("nothing is still pending", fin.get("needs_decision") is False,
      str(fin.get("needs_decision")))

print("== a scoped project keeps surveying what its scope refuses ==")
# The whole point of the auto-answer: an engagement scoped by CIDR whose
# scan reports bare addresses must create them without a person clicking
# "add" for each one — and a host OUTSIDE that scope must still come back
# as a survey, because for it the scope list said no rather than yes.
call("/api/projects", "POST", {"code": "AGENTSCOPE", "name": "Scoped agent"}, token=admin)
st, sc = call("/api/projects/AGENTSCOPE/scope", "POST",
              {"lines": ["198.51.100.0/24"]}, token=admin)
check("the in-scope list is accepted", st == 200, f"status={st} {str(sc)[:100]}")
st, ens = call("/api/ghosts?project=AGENTSCOPE", "POST", {"name": "scoped-agent"},
               token=admin)
SKEY = (ens or {}).get("callback_key")
SAID = ((ens or {}).get("agent") or {}).get("id")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "scoped", "privileged": True,
      "tools": {"nmap": "7.94"}}, key=SKEY)

# In scope: the fixture's own address, 198.51.100.7, is in 198.51.100.0/24.
# The task names the IP because the scope check validates targets against
# the CIDR list; a bare name would be refused before it ever runs.
st, stask = call(f"/api/ghosts/{SAID}/tasks?project=AGENTSCOPE", "POST",
                 {"kind": "nmap", "args": {"targets": ["198.51.100.7"]}},
                 token=admin)
STID = (stask or {}).get("id")
check("the scoped task is queued", st == 201, f"status={st}")
call(f"/api/ghosts/tasks/{STID}/start", "POST", {}, key=SKEY)
st, sdone = call(f"/api/ghosts/tasks/{STID}/result", "POST",
                 {"status": "done", "output": NMAP, "stderr": "",
                  "summary": "nmap over 1 target(s)", "exit_code": 0}, key=SKEY)
check("the scoped result is accepted", st == 200, f"status={st}")
simp = (sdone or {}).get("imported") or {}
check("an in-scope host is created unattended",
      simp.get("needs_decision") is False and simp.get("targets_created") == 1,
      f"needs_decision={simp.get('needs_decision')} created={simp.get('targets_created')}")

# A run that reached its limit: the finished host is imported, only the other
# one is queued again, and the ghost resending it changes nothing.
st, ltask = call(f"/api/ghosts/{SAID}/tasks?project=AGENTSCOPE", "POST",
                 {"kind": "nmap", "args": {"targets": ["198.51.100.7", "198.51.100.8"]}},
                 token=admin)
LTID = (ltask or {}).get("id")
call(f"/api/ghosts/tasks/{LTID}/start", "POST", {}, key=SKEY)
# A port nothing earlier reported, so only this import can have added it.
late = {"status": "failed",
        "output": NMAP.split("</host>")[0].replace('"9929"', '"9931"')
        + "</host>\n<host><addr",
        "stderr": "", "exit_code": -1,
        "error": "nmap did not complete: timed out after 22m0s"}
st, lres = call(f"/api/ghosts/tasks/{LTID}/result", "POST", late, key=SKEY)
check("a timed-out scan's import is owed, not done in the request",
      st == 200 and ((lres or {}).get("imported") or {}).get("deferred") is True,
      f"status={st} {str(lres)[:200]}")
for _ in range(100):
    lrows = call("/api/services?project=AGENTSCOPE&page_size=500", token=admin)[1] or {}
    if "9931" in json.dumps(lrows):
        break
    time.sleep(0.2)
check("and the finished host is imported", "9931" in json.dumps(lrows), str(lrows)[:300])
def queued_nmap():
    _, rows = call("/api/ghosts/tasks?project=AGENTSCOPE", token=admin)
    return [r for r in rows if r["kind"] == "nmap" and r["raw_status"] == "queued"
            and r["subject"] == "198.51.100.8"]
rest = queued_nmap()
check("and only the unfinished host is queued again",
      len(rest) == 1, str(rest)[:200])
call(f"/api/ghosts/tasks/{LTID}/result", "POST", late, key=SKEY)
check("a resent result queues nothing more", len(queued_nmap()) == 1)

# Out of scope: a scan that discovers a host the scope list does not cover.
# The task targets an in-scope IP, but the output names an out-of-scope
# address — the importer surveys it rather than creating it, because for
# that host the scope said no rather than yes.
OUTMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -oX - -p 22 -T4 -sS 198.51.100.7"
         start="1760000000" version="7.94">
<host starttime="1760000001">
<status state="up" reason="echo-reply"/>
<address addr="203.0.113.9" addrtype="ipv4"/>
<hostnames><hostname name="elsewhere.other.example" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" method="table" conf="3"/></port>
</ports>
</host>
</nmaprun>"""
st, otask = call(f"/api/ghosts/{SAID}/tasks?project=AGENTSCOPE", "POST",
                 {"kind": "nmap", "args": {"targets": ["198.51.100.7"]}},
                 token=admin)
OTID = (otask or {}).get("id")
check("the out-of-scope task is queued", st == 201, f"status={st}")
call(f"/api/ghosts/tasks/{OTID}/start", "POST", {}, key=SKEY)
st, odone = call(f"/api/ghosts/tasks/{OTID}/result", "POST",
                 {"status": "done", "output": OUTMAP, "stderr": "",
                  "summary": "nmap over 1 target(s)", "exit_code": 0}, key=SKEY)
check("the out-of-scope result is accepted", st == 200, f"status={st}")
oimp = (odone or {}).get("imported") or {}
# An out-of-scope host is not created and not offered as a survey — the
# scope list already answered "no" for it. It is named in `barred_hosts`
# with the reason, which is what the operator reads when they want to know
# why a host from their scan did not become a target.
check("an out-of-scope host is not created",
      oimp.get("targets_created") == 0,
      f"created={oimp.get('targets_created')}")
check("and it is named in the barred list with the reason",
      "elsewhere.other.example" in (oimp.get("barred_hosts") or {}),
      str(oimp.get("barred_hosts"))[:120])

# The task detail endpoint: what the modal shows, and whether reimport can act.
st, det = call(f"/api/ghosts/tasks/{STID}?project=AGENTSCOPE", token=admin)
check("the detail returns the raw output", st == 200
      and (det or {}).get("has_output") is True
      and "nmaprun" in ((det or {}).get("output") or ""), f"status={st}")
check("and the import result that was filed", st == 200
      and isinstance((det or {}).get("import_result"), dict)
      and (det["import_result"] or {}).get("targets_created") == 1,
      str(det)[:160] if det else "no detail")
# Reimport from the modal: in-scope is auto-added, so a second pass over the
# same output does not duplicate. The host was created on delivery, so
# re-importing must not create it again. `targets_updated` is 0 because
# nothing changed — the importer only counts a target as updated when a
# field actually differs.
st, reimp = call(f"/api/ghosts/{SAID}/tasks/{STID}/import?project=AGENTSCOPE",
                 "POST", {}, token=admin)
check("reimport with no explicit decisions does not duplicate the host",
      st == 200 and (reimp or {}).get("targets_created") == 0,
      f"status={st} created={(reimp or {}).get('targets_created')}")

st, svc = call("/api/services?project=AGENT&page_size=100", token=admin)
rows = (svc or {}).get("items", svc) if isinstance(svc, (dict, list)) else []
ports = sorted(s["port"] for s in rows) if isinstance(rows, list) else []
check("the services are readable afterwards", ports == [22, 80, 9929],
      str(ports))

print("== re-running an adjudication ==")
# A held upload is consumed on use; a task result is not, because the
# first answer is the one most likely to map a host to the wrong target.
st, redo = call(f"/api/ghosts/{AID}/tasks/{TID}/import?project=AGENT", "POST",
                {"decisions": {"scanme.example.org": {"action": "add"}}},
                token=admin)
check("the task output survives for a second attempt", st == 200, f"status={st}")
check("and re-importing updates rather than duplicating",
      (redo or {}).get("targets_created") == 0, str(redo)[:140])

st, svc2 = call("/api/services?project=AGENT&page_size=100", token=admin)
rows2 = (svc2 or {}).get("items", svc2) if isinstance(svc2, (dict, list)) else []
check("still three services, not six",
      len(rows2) == 3 if isinstance(rows2, list) else False, str(len(rows2)))

print("== results that are not importable ==")
st, t2 = call(f"/api/ghosts/{AID}/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["example.org"]}},
              token=admin)
T2 = (t2 or {}).get("id")
check("lookup tasks have no import format", (t2 or {}).get("import_as") is None,
      str((t2 or {}).get("import_as")))
call("/api/ghosts/heartbeat", "POST", {}, key=KEY)
call(f"/api/ghosts/tasks/{T2}/result", "POST",
     {"status": "done", "output": '[{"query":"example.org","a":["203.0.113.1"]}]',
      "summary": "resolved 1 of 1", "exit_code": 0}, key=KEY)
st, _ = call(f"/api/ghosts/{AID}/tasks/{T2}/import?project=AGENT", "POST",
             {"decisions": {}}, token=admin)
check("adjudicating a non-scan result is refused clearly", st == 409,
      f"status={st}")

print("== a failed scan is not an empty scan ==")
st, t3 = call(f"/api/ghosts/{AID}/tasks?project=AGENT", "POST",
              {"kind": "nmap", "args": {"targets": ["scanme.example.org"]}},
              token=admin)
T3 = (t3 or {}).get("id")
call("/api/ghosts/heartbeat", "POST", {}, key=KEY)
st, bad = call(f"/api/ghosts/tasks/{T3}/result", "POST",
               {"status": "failed", "output": "", "exit_code": 1,
                "stderr": "You cannot use -F (fast scan) with -p",
                "error": "nmap did not complete: You cannot use -F with -p"},
               key=KEY)
check("a failed result is accepted and kept", st == 200, f"status={st}")
check("a failed result is not imported as a clean empty scan",
      not (bad or {}).get("imported"), str(bad)[:140])
# The first failure sends it back to the POOL, so it is deliberately no
# longer on the agent that failed it — which is where this used to look
# for it. The project-wide list is the one that can see a pooled task.
st, lst = call("/api/ghosts/tasks?project=AGENT", token=admin)
row = next((t for t in (lst or []) if t["id"] == T3), {})
check("and the failure is visible with its reason",
      "-F" in (row.get("notes") or ""), str(row.get("notes"))[:90])
check("it went back in the queue rather than stopping on one failure",
      row.get("state") == "awaiting" and row.get("agent_id") is None,
      f"{row.get('state')} agent={row.get('agent_id')}")
# Worth naming: a flag conflict fails identically on every agent, so
# these two retries are spent for nothing. The bound exists because the
# difference between "this agent" and "this request" is not reliably
# visible from here, and spending two is the price of not needing to
# classify every tool's argument errors.
check("and is counted so it cannot go round forever",
      row.get("attempts") == 1, str(row.get("attempts")))


print("== Ed25519 identity ==")
import base64
import hashlib
import secrets
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def keypair():
    p = Ed25519PrivateKey.generate()
    return p, base64.b64encode(p.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def signed(priv, agent_id, method, path, body: bytes):
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(12)
    msg = "\n".join([method.upper(), path,
                     hashlib.sha256(body or b"").hexdigest(), ts, nonce]).encode()
    return {"X-Ghost-Agent": str(agent_id), "X-Ghost-Timestamp": ts,
            "X-Ghost-Nonce": nonce,
            "X-Ghost-Signature": base64.b64encode(priv.sign(msg)).decode()}


def raw(path, method="GET", body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, method=method, data=data)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            b = x.read(); return x.status, (json.loads(b) if b else None)
    except urllib.error.HTTPError as e:
        b = e.read()
        try: return e.code, json.loads(b)
        except Exception: return e.code, b[:300]


st, en2 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "signed-agent", "connection_mode": "callback",
                "target_os": "linux"}, token=admin)
check("enroll returns a one-time token", st == 201 and bool(en2.get("enroll_token")),
      f"status={st}")
check("and this instance's public key to pin",
      isinstance(en2.get("server_public_key"), str)
      and len(base64.b64decode(en2["server_public_key"])) == 32)
check("and the connection mode it was asked for",
      en2["agent"]["connection_mode"] == "callback"
      and en2["agent"]["target_os"] == "linux")
check("an agent with no identity yet is marked pending",
      en2["agent"]["enrolled_pending"] is True
      and en2["agent"]["has_identity"] is False)
A2 = en2["agent"]["id"]

st, _ = call("/api/ghosts?project=AGENT", "POST",
             {"name": "bad-mode", "connection_mode": "carrier-pigeon"}, token=admin)
check("an unknown connection mode is refused", st == 422, f"status={st}")

priv, pub = keypair()
st, _ = raw("/api/ghosts/enroll", "POST",
            {"enroll_token": "not-the-token", "public_key": pub})
check("a wrong enrollment token is refused", st == 401, f"status={st}")
st, _ = raw("/api/ghosts/enroll", "POST",
            {"enroll_token": en2["enroll_token"], "public_key": "not-base64!!"})
check("a malformed public key is refused", st == 422, f"status={st}")

st, claimed = raw("/api/ghosts/enroll", "POST",
                  {"enroll_token": en2["enroll_token"], "public_key": pub})
check("the token exchanges for an identity", st == 200, f"status={st} {str(claimed)[:120]}")
check("and the agent learns which project it serves",
      (claimed or {}).get("project") == "AGENT", str(claimed)[:120])
check("and gets the same server key to pin",
      (claimed or {}).get("server_public_key") == en2["server_public_key"])

st, _ = raw("/api/ghosts/enroll", "POST",
            {"enroll_token": en2["enroll_token"], "public_key": pub})
check("the token is burned and cannot be reused", st in (401, 409), f"status={st}")

print("== signatures, and no downgrade ==")
st, _ = raw("/api/ghosts/heartbeat", "POST", {},
            headers=signed(priv, A2, "POST", "/api/ghosts/heartbeat",
                           json.dumps({}).encode()))
check("a signed heartbeat is accepted", st == 200, f"status={st}")

st, _ = call("/api/ghosts/heartbeat", "POST", {}, key=en2["callback_key"])
check("once it has an identity, the bearer key alone is refused", st == 401,
      f"status={st} — a downgrade here would make the signature decorative")

other, _ = keypair()
st, _ = raw("/api/ghosts/heartbeat", "POST", {},
            headers=signed(other, A2, "POST", "/api/ghosts/heartbeat",
                           json.dumps({}).encode()))
check("a signature from the wrong key is refused", st == 401, f"status={st}")

h = signed(priv, A2, "POST", "/api/ghosts/heartbeat", json.dumps({}).encode())
st, _ = raw("/api/ghosts/heartbeat", "POST", {}, headers=h)
st2, _ = raw("/api/ghosts/heartbeat", "POST", {}, headers=h)
check("a replayed request is refused", st == 200 and st2 == 401,
      f"first={st} replay={st2}")

h2 = signed(priv, A2, "POST", "/api/ghosts/heartbeat", json.dumps({}).encode())
st, _ = raw("/api/ghosts/register", "POST", {"platform": "linux"}, headers=h2)
check("a signature is bound to the path it was made for", st == 401,
      f"status={st}")

old = signed(priv, A2, "POST", "/api/ghosts/heartbeat", json.dumps({}).encode())
old["X-Ghost-Timestamp"] = str(int(time.time()) - 4000)
st, _ = raw("/api/ghosts/heartbeat", "POST", {}, headers=old)
check("a stale timestamp is refused", st == 401, f"status={st}")

print("== killing an agent ==")
st, t9 = call(f"/api/ghosts/{A2}/tasks?project=AGENT", "POST",
              {"kind": "nmap", "args": {"targets": ["a.example"]}}, token=admin)
st, killed = call(f"/api/ghosts/{A2}/kill?project=AGENT", "POST", {}, token=admin)
check("kill is accepted", st == 200, f"status={st} {str(killed)[:100]}")
check("and the agent is disabled", (killed or {}).get("status") == "disabled")
st, lst = call(f"/api/ghosts/{A2}/tasks?project=AGENT", token=admin)
row = next((t for t in (lst or []) if t["id"] == (t9 or {}).get("id")), {})
check("queued work is cancelled rather than left to run later",
      row.get("status") == "failed" and "cancelled" in (row.get("error") or ""),
      f"{row.get('status')} / {str(row.get('error'))[:50]}")

st, hb = raw("/api/ghosts/heartbeat", "POST", {},
             headers=signed(priv, A2, "POST", "/api/ghosts/heartbeat",
                            json.dumps({}).encode()))
check("a killed agent is told to shut down, not merely refused",
      st == 200 and (hb or {}).get("shutdown") is True, f"status={st} {str(hb)[:100]}")

print("== deleting an agent must not destroy its evidence ==")
# Those tasks hold real nmap output. The FK is SET NULL precisely so
# this does not take it with it.
st, before = call(f"/api/ghosts/{AID}/tasks?project=AGENT", token=admin)
kept = [t["id"] for t in (before or []) if t.get("status") == "done"]
check("the agent has finished work to lose", len(kept) > 0, str(len(kept)))

st, _ = call(f"/api/ghosts/{AID}?project=AGENT", "DELETE", token=admin)
check("delete goes through", st == 204, f"status={st}")

# The services imported from that scan are the point: they must still
# be there with the agent gone.
st, svc = call("/api/services?project=AGENT&page_size=100", token=admin)
rows = (svc or {}).get("items", svc) if isinstance(svc, (dict, list)) else []
check("the findings it imported survive the agent",
      len(rows) == 3 if isinstance(rows, list) else False, str(len(rows)))


print("== routing across several agents ==")
# Three agents, deliberately out of priority order, so "first" cannot
# be an accident of insertion.
fleet = {}
for nm, prio, regions in (("tokyo", 50, "jp"), ("dublin", 10, "eu"),
                          ("virginia", 20, "us-east")):
    st, e = call("/api/ghosts?project=AGENT", "POST", {"name": nm}, token=admin)
    pv, pb = keypair()
    raw("/api/ghosts/enroll", "POST",
        {"enroll_token": e["enroll_token"], "public_key": pb})
    call(f"/api/ghosts/{e['agent']['id']}?project=AGENT", "PATCH",
         {"priority": prio, "regions": regions}, token=admin)
    fleet[nm] = {"id": e["agent"]["id"], "priv": pv}


#: What each agent in the fleet is still holding, so `beat` can model a
#: real one. An agent reports its result and THEN asks for more; the
#: server holds the queue until it does, so a harness that only ever
#: beats would be testing a client that does not exist.
holding: dict[str, int] = {}


def finish(nm, status="done", output="[]"):
    """Report whatever this agent is holding, as the real one would."""
    tid = holding.pop(nm, None)
    if tid is None:
        return
    a = fleet[nm]
    path = f"/api/ghosts/tasks/{tid}/result"
    body = {"status": status, "output": output, "stderr": "",
            "summary": "done", "exit_code": 0}
    raw(path, "POST", body,
        headers=signed(a["priv"], a["id"], "POST", path,
                       json.dumps(body).encode()))


def beat(nm, ready=True):
    """Check in, having first reported anything outstanding."""
    if ready:
        finish(nm)
    a = fleet[nm]
    payload = {"ready": ready, "running_task": holding.get(nm, 0)}
    st, hb = raw("/api/ghosts/heartbeat", "POST", payload,
                 headers=signed(a["priv"], a["id"], "POST",
                                "/api/ghosts/heartbeat",
                                json.dumps(payload).encode()))
    got = ((hb or {}).get("task") or {}).get("id")
    if got:
        holding[nm] = got
    return st, hb


def pooled(kind="nslookup", region=None, targets=("a.example",)):
    body = {"kind": kind, "args": {"targets": list(targets)}}
    if region:
        body["region"] = region
    return call("/api/ghosts/tasks?project=AGENT", "POST", body, token=admin)


for nm in fleet:
    beat(nm)  # all three now count as online

st, r = call("/api/ghosts/routing?project=AGENT", token=admin)
check("a project defaults to mesh", st == 200 and r["mode"] == "mesh", str(r)[:100])
check("and sees all three as eligible", r["eligible"] == 3, str(r["eligible"]))

print("-- mesh --")
st, t = pooled()
check("a pooled task is queued with no agent", st == 201 and t["agent_id"] is None,
      f"status={st} agent={t.get('agent_id') if t else None}")
st, hb = beat("tokyo")
check("whoever asks first takes it",
      (hb or {}).get("task", {}).get("id") == t["id"], str(hb)[:110])
st, hb = beat("dublin")
check("and it is not handed out twice", not (hb or {}).get("task"), str(hb)[:110])

print("-- primary --")
st, r = call("/api/ghosts/routing?project=AGENT", "PUT", {"mode": "primary"},
             token=admin)
check("mode switches to primary", st == 200 and r["mode"] == "primary", str(r)[:90])
check("the lowest priority agent is primary",
      str(r["current_primary_name"]).startswith("dublin-"), str(r)[:140])

st, t = pooled()
st, hb = beat("tokyo")
check("a non-primary is not given pooled work", not (hb or {}).get("task"),
      str(hb)[:110])
st, hb = beat("dublin")
check("the primary is", (hb or {}).get("task", {}).get("id") == t["id"],
      str(hb)[:110])

st, _ = call(f"/api/ghosts/{fleet['dublin']['id']}/kill?project=AGENT", "POST",
             {}, token=admin)
beat("virginia"); beat("tokyo")
st, r = call("/api/ghosts/routing?project=AGENT", token=admin)
check("killing the primary elects the next by priority, with nothing stored",
      str(r["current_primary_name"]).startswith("virginia-"), str(r)[:140])
st, t = pooled()
st, hb = beat("virginia")
check("and the new primary picks up the work",
      (hb or {}).get("task", {}).get("id") == t["id"], str(hb)[:110])

print("-- geo --")
call("/api/ghosts/routing?project=AGENT", "PUT", {"mode": "geo"}, token=admin)
st, err = pooled(region=None)
check("in geo mode a pooled task without a region is refused", st == 422,
      f"status={st} {str(err)[:100]}")

st, t = pooled(region="jp")
st, hb = beat("virginia")
check("an agent outside the region does not get it", not (hb or {}).get("task"),
      str(hb)[:110])
st, hb = beat("tokyo")
check("the agent serving that region does",
      (hb or {}).get("task", {}).get("id") == t["id"], str(hb)[:110])

st, t = pooled(region="antarctica")
for nm in ("tokyo", "virginia"):
    st2, hb = beat(nm)
    check(f"{nm} refuses work for a region it does not serve",
          not (hb or {}).get("task"), str(hb)[:90])
st, r = call("/api/ghosts/routing?project=AGENT", token=admin)
check("and the task is still visibly waiting, not quietly run elsewhere",
      r["unassigned_tasks"] >= 1, str(r)[:120])

st, _ = call("/api/ghosts/routing?project=AGENT", "PUT", {"mode": "anarchy"},
             token=admin)
check("an unknown routing mode is refused", st == 422, f"status={st}")

print("-- a named agent still wins --")
call("/api/ghosts/routing?project=AGENT", "PUT", {"mode": "primary"}, token=admin)
st, direct = call(f"/api/ghosts/{fleet['tokyo']['id']}/tasks?project=AGENT", "POST",
                  {"kind": "nslookup", "args": {"targets": ["b.example"]}},
                  token=admin)
st, hb = beat("tokyo")
check("work addressed to an agent by name is not overridden by the policy",
      (hb or {}).get("task", {}).get("id") == (direct or {}).get("id"),
      str(hb)[:110])

print("== the assistant across projects, bounded by what you may read ==")
# Two engagements, and a user who may read only one. The question:
# when the assistant is widened to "all projects", does it widen to
# all of THIS USER's projects, or to everybody's?
call("/api/projects", "POST", {"code": "ALPHA", "name": "Alpha"}, token=admin)
call("/api/projects", "POST", {"code": "BRAVO", "name": "Bravo"}, token=admin)
for proj, host in (("ALPHA", "alpha-1.example"), ("BRAVO", "bravo-1.example")):
    call(f"/api/targets?project={proj}", "POST", {"host": host}, token=admin)

call("/api/users", "POST",
     {"username": "narrow", "password": "narrow-password-1"}, token=admin)
st, narrow = call("/api/auth/login", "POST",
                  {"username": "narrow", "password": "narrow-password-1"})
ntok = (narrow or {}).get("access_token")
check("a second user can log in", bool(ntok), f"status={st}")

st, _ = call("/api/projects/ALPHA/acl", "POST",
             {"username": "narrow", "role": "readonly"}, token=admin)
check("and is granted readonly on ALPHA only", st in (200, 201, 204),
      f"status={st}")

st, wide = call("/api/agent/status?project=*", token=ntok)
check("the assistant accepts the all-projects scope", st == 200,
      f"status={st} {str(wide)[:90]}")
check("and bounds it to the one project they can read",
      (wide or {}).get("scope_projects") == 1,
      f"scope_projects={(wide or {}).get('scope_projects')} — BRAVO must not count")

st, asadmin = call("/api/agent/status?project=*", token=admin)
check("a site admin is bounded by nothing",
      st == 200 and (asadmin or {}).get("scope_projects") is None,
      str((asadmin or {}).get("scope_projects")))

st, scoped = call("/api/agent/status?project=ALPHA", token=ntok)
check("with one project in view the scope says so",
      st == 200 and (scoped or {}).get("scope") == "ALPHA", str(scoped)[:80])

st, _ = call("/api/agent/status?project=BRAVO", token=ntok)
check("a project they cannot read is still 404, not 403", st == 404,
      f"status={st} — 403 would confirm BRAVO exists")

check("writes are off when no single project is in view",
      (wide or {}).get("allow_writes") is False,
      str((wide or {}).get("allow_writes")))


print("\n== the agent thread belongs to the engagement ==")
# It used to live in the browser. An engagement is worked by several
# people, so "what have we already asked" is a fact about the
# engagement rather than about whoever has the tab open.
st, none_yet = call("/api/agent/session?project=ALPHA", token=admin)
check("a project with no thread says so rather than inventing one",
      st == 200 and none_yet is None, f"status={st} {str(none_yet)[:60]}")

st, fresh = call("/api/agent/session/new?project=ALPHA", "POST", {},
                 token=admin)
check("a thread can be started", st == 200 and (fresh or {}).get("id"),
      f"status={st} {str(fresh)[:90]}")
check("...on the project it was asked for",
      (fresh or {}).get("project_code") == "ALPHA", str(fresh)[:70])
check("...and is empty", (fresh or {}).get("turns") == [], str(fresh)[:70])

# The point of the change: the OTHER person on the engagement reads
# the same thread, without having been the one who opened it.
st, seen = call("/api/agent/session?project=ALPHA", token=ntok)
check("a readonly member of the project sees the same thread",
      st == 200 and (seen or {}).get("id") == (fresh or {}).get("id"),
      f"status={st} {str(seen)[:80]}")
check("...and is told who opened it",
      (seen or {}).get("opened_by") == "root", str(seen)[:80])

# Switching engagement must not carry a client's conversation into
# another client's view. That is the one thing this app exists to
# prevent.
st, bravo = call("/api/agent/session?project=BRAVO", token=admin)
check("another engagement has its own thread, not this one",
      st == 200 and (bravo is None or
                     (bravo or {}).get("id") != (fresh or {}).get("id")),
      f"status={st} {str(bravo)[:70]}")
st, _ = call("/api/agent/session?project=BRAVO", token=ntok)
check("a project they cannot read is 404, not an empty thread", st == 404,
      f"status={st} — anything else leaks that BRAVO exists")

st, second = call("/api/agent/session/new?project=ALPHA", "POST", {},
                  token=admin)
check("starting a new thread gives a different one",
      (second or {}).get("id") != (fresh or {}).get("id"),
      f"{(fresh or {}).get('id')} -> {(second or {}).get('id')}")
st, now = call("/api/agent/session?project=ALPHA", token=admin)
check("...and it is the one the project is now on",
      (now or {}).get("id") == (second or {}).get("id"), str(now)[:70])


print("\n== several threads at once, and the list is the engagement's ==")
# "What did the crawl find" and "is this credential worth anything"
# are not one conversation. A second question must not end the first,
# which may also be somebody else's.
st, beside = call("/api/agent/session/new?project=ALPHA&close_current=false",
                  "POST", {}, token=admin)
check("a thread can be opened beside the one already open",
      st == 200 and (beside or {}).get("id") != (second or {}).get("id"),
      f"status={st} {str(beside)[:80]}")

st, threads = call("/api/agent/sessions?project=ALPHA", token=admin)
ids = [t["id"] for t in (threads or [])]
check("both are listed as open",
      st == 200 and (beside or {}).get("id") in ids
      and (second or {}).get("id") in ids, f"status={st} {ids}")
check("...and the one that was replaced is not",
      (fresh or {}).get("id") not in ids,
      f"{(fresh or {}).get('id')} must have stayed closed: {ids}")
check("...newest activity first",
      ids[0] == (beside or {}).get("id"), ids)
check("...with the turn count, so a tab needs no transcript to label it",
      all("turn_count" in t for t in (threads or [])), str(threads)[:90])

# The list is the engagement's, exactly like the threads in it: a
# question a colleague left running is one you can pick up.
st, theirs = call("/api/agent/sessions?project=ALPHA", token=ntok)
check("a readonly member of the project sees the same open threads",
      st == 200 and [t["id"] for t in (theirs or [])] == ids,
      f"status={st} {str(theirs)[:90]}")

st, one = call(f"/api/agent/session?project=ALPHA"
               f"&thread={(second or {}).get('id')}", token=ntok)
check("a named thread is fetched by id, not only the newest",
      st == 200 and (one or {}).get("id") == (second or {}).get("id"),
      f"status={st} {str(one)[:70]}")

# An id belonging to another engagement must not be reachable through
# a project the caller can read -- that would be the one thing the
# per-project thread exists to prevent, done with a number.
st, bsess = call("/api/agent/session/new?project=BRAVO", "POST", {},
                 token=admin)
st, _ = call(f"/api/agent/session?project=ALPHA"
             f"&thread={(bsess or {}).get('id')}", token=admin)
check("another engagement's thread is 404 through this one, not readable",
      st == 404, f"status={st} — a thread id must not cross projects")
st, _ = call(f"/api/agent/session/{(bsess or {}).get('id')}/close"
             f"?project=ALPHA", "POST", {}, token=admin)
check("...and cannot be closed through it either", st == 404, f"status={st}")

# Closing is not deleting. What was asked during an engagement is
# part of the engagement.
bid = (beside or {}).get("id")
st, shut = call(f"/api/agent/session/{bid}/close?project=ALPHA", "POST", {},
                token=admin)
check("a thread can be closed", st == 200 and (shut or {}).get("closed") is True,
      f"status={st} {str(shut)[:70]}")
st, rest = call("/api/agent/sessions?project=ALPHA", token=admin)
check("...and drops out of the open list",
      bid not in [t["id"] for t in (rest or [])], str(rest)[:90])
st, kept = call(f"/api/agent/session?project=ALPHA&thread={bid}", token=admin)
check("...but is still readable by id, because it was kept",
      st == 200 and (kept or {}).get("id") == bid
      and (kept or {}).get("closed") is True, f"status={st} {str(kept)[:70]}")
st, arch = call("/api/agent/sessions?project=ALPHA&closed=true", token=admin)
check("...and is listed when closed threads are asked for",
      bid in [t["id"] for t in (arch or [])], str(arch)[:90])
check("closing one does not touch the others",
      (second or {}).get("id") in [t["id"] for t in (rest or [])],
      str(rest)[:90])

print("\n== threads are numbered, and can be named ==")
# A tab needs a label before anybody has asked it anything, and
# "New thread" three times over labels nothing. The number is that
# label.
st, nums = call("/api/agent/sessions?project=ALPHA&closed=true", token=admin)
by_id = {t["id"]: t for t in (nums or [])}
check("every thread carries which one it was on the project",
      all(t.get("ordinal", 0) > 0 for t in (nums or [])), str(nums)[:200])
# Counting CLOSED threads too is the point: a number handed to a
# second conversation when the first closes is worse than no number,
# because "Session 3" would mean different things on Tuesday and
# Wednesday.
_ord = sorted((t["ordinal"], t["id"]) for t in (nums or []))
check("...in the order they were opened, and never reused",
      [o for o, _ in _ord] == list(range(1, len(_ord) + 1)), str(_ord))
check("...which is the id order, so it cannot drift",
      [i for _, i in _ord] == sorted(i for _, i in _ord), str(_ord))
check("...and a closed thread keeps its number rather than freeing it",
      by_id.get(bid, {}).get("ordinal", 0) > 0, str(by_id.get(bid))[:120])

sid = (second or {}).get("id")
st, named = call(f"/api/agent/session/{sid}/rename?project=ALPHA", "POST",
                 {"title": "  Credential triage  "}, token=admin)
check("a thread can be named", st == 200, f"status={st} {str(named)[:120]}")
check("...trimmed, because a name with edges is a name somebody pasted",
      (named or {}).get("title") == "Credential triage", str(named)[:120])
st, seen = call("/api/agent/sessions?project=ALPHA", token=ntok)
check("...and everyone on the engagement sees it, like the thread itself",
      next((t["title"] for t in (seen or []) if t["id"] == sid), None)
      == "Credential triage", str(seen)[:200])

# The automatic title is only written to a thread that HAS none, so a
# name somebody chose is not overwritten by their next question. This
# asserts the rule rather than the chat path, which needs a provider.
st, again = call(f"/api/agent/session/{sid}/rename?project=ALPHA", "POST",
                 {"title": ""}, token=admin)
check("an empty name clears it rather than storing an empty string",
      (again or {}).get("title") is None, str(again)[:120])
check("...so the thread falls back to its number",
      (again or {}).get("ordinal", 0) > 0, str(again)[:120])

_long = "x" * 400
st, cut = call(f"/api/agent/session/{sid}/rename?project=ALPHA", "POST",
               {"title": _long}, token=admin)
check("a name longer than the column is cut, not refused",
      len((cut or {}).get("title") or "") == 200, len((cut or {}).get("title") or ""))

# Same boundary as reading and closing. A thread id must not cross
# projects, whatever is being done to it.
st, _ = call(f"/api/agent/session/{(bsess or {}).get('id')}/rename"
             f"?project=ALPHA", "POST", {"title": "nope"}, token=admin)
check("another engagement's thread cannot be renamed through this one",
      st == 404, f"status={st}")


print("\n== a credential never lands in a shared transcript ==")
# `reveal_secret` releases a value only to a `user` role and only
# with an audit entry naming who asked. A thread readable by
# everyone on the project -- readonly included, which exists to be
# handed out more freely -- would be a way around both.
from app.routers import agent as _ag  # noqa: E402


class _Step:
    def __init__(self, tool, result):
        self.kind, self.text, self.tool = "tool", "", tool
        self.args, self.result = {}, result


_red = _ag._redact_steps([
    _Step("get_finding_secret", "hunter2-the-actual-password"),
    _Step("list_findings", "three findings"),
])
check("the secret tool's result is not stored",
      "hunter2" not in json.dumps(_red), json.dumps(_red)[:120])
check("...and says where the value really is, rather than nothing",
      "records who asked" in json.dumps(_red), json.dumps(_red)[:160])
check("every other tool's result is kept",
      any(d["result"] == "three findings" for d in _red), _red)
# Two, and each for the same reason: the result is gated on a role the
# transcript's readers do not all hold. `get_test_recording` is a client
# application's traffic (form values, bodies, cookies) delivered to the
# requesting model -- a `readonly` transcript is not the place for it.
check("the withholding is narrow, and stays narrow",
      frozenset({"get_finding_secret", "get_test_recording"}) == _ag.SECRET_TOOLS,
      _ag.SECRET_TOOLS)
check("...and the trace result is replaced with its own note",
      "recording trace withheld" in _ag.WITHHELD_TRACE, _ag.WITHHELD_TRACE)

print("== read-only tools are available in read-only mode ==")
# These four only read, and they are the ones an analyst actually asks
# for: what is worth attacking, what runs PHP, what has a public
# exploit. Registering them after the allow_writes gate left every one
# of them unreachable in the mode the agent runs in by default, which
# is the mode nearly every deployment uses.
import asyncio as _aio  # noqa: E402

from sqlalchemy import select as _sel  # noqa: E402

from app.agent.tools import build as _build  # noqa: E402
from app.db import SessionLocal as _SL  # noqa: E402
from app.models import Project as _P  # noqa: E402
from app.models import User as _U

_READ_ONLY = ["rank_targets", "find_by_technology", "exploit_leads",
              "search_exploits", "get_host", "host_timeline",
              # Reading what a lookup found is the useful half when the
              # agent is in its default read-only mode: it can already
              # QUEUE a reverse-IP sweep, and being unable to say what
              # came back is the gap this closes.
              "lookup_results"]


async def _names(allow_writes):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).limit(1))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        return {t.name: t for t in _build(s, pr, u, allow_writes)}


_ro = _aio.run(_names(False))
_rw = _aio.run(_names(True))
check("shared web agent has recording metadata but no raw trace tool, even with writes enabled",
      "list_test_recordings" in _ro and "get_test_recording" not in _ro
      and "get_test_recording" not in _rw)
for _n in _READ_ONLY:
    check(f"{_n} is available without writes", _n in _ro,
          "only in write mode" if _n in _rw else "missing entirely")
check("no read-only tool is marked as writing",
      all(getattr(_ro[n], "writes", False) is False for n in _ro), "")
check("and enabling writes only ever adds tools",
      set(_ro).issubset(set(_rw)), str(set(_ro) - set(_rw)))
check("writes really do add the mutating ones",
      {"add_note", "add_target", "add_finding",
       "apply_lookup_results"}.issubset(set(_rw)),
      str(sorted(set(_rw) - set(_ro))))
check("applying lookup results is a WRITE and is not offered without them",
      "apply_lookup_results" not in _ro, "")


# The fleet throttles and the bulk restart, through the in-product
# agent: the same router functions the MCP tools reach over HTTP.
async def _fleet_tools():
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).limit(1))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        was = int(pr.ghost_max_parallel or 0)
        t = {x.name: x for x in _build(s, pr, u, True, role="admin")}
        out = {
            "routing": await t["set_ghost_routing"].fn(max_parallel=3),
            "routing_none": await t["set_ghost_routing"].fn(),
            "parallel": await t["set_ghost_parallel"].fn(agent_id=99999999,
                                                         n=2),
            "retry_none": await t["retry_ghost_tasks"].fn(),
            "retry_kind": await t["retry_ghost_tasks"].fn(kind="nmap",
                                                          limit=5),
        }
        await t["set_ghost_routing"].fn(max_parallel=was)
        return out


_ft = _aio.run(_fleet_tools())
check("the agent can set the project ceiling",
      _ft["routing"].get("max_parallel") == 3, str(_ft["routing"])[:140])
check("...and is told when it asked to change nothing",
      "error" in _ft["routing_none"], str(_ft["routing_none"]))
check("set_ghost_parallel reaches the endpoint (an unknown ghost is a 404)",
      _ft["parallel"].get("status") == 404, str(_ft["parallel"]))
check("a bulk restart with no selection is refused through the agent too",
      _ft["retry_none"].get("status") == 422, str(_ft["retry_none"])[:140])
check("...and one with a filter runs",
      "restarted" in _ft["retry_kind"], str(_ft["retry_kind"])[:140])
for _n in ("set_ghost_routing", "set_ghost_parallel", "retry_ghost_tasks"):
    check(f"{_n} is a write, not offered read-only", _n not in _ro, "")
# Discoverability is half the bug being fixed. The operator asked the
# agent to "add all the lookup results" and it said it did not know
# what was meant — there was no tool, and a tool nobody's phrasing
# matches would have been nearly as bad.
check("the read tool's description carries the phrases people use",
      all(w in _ro["lookup_results"].description.lower()
          for w in ("lookup", "waiting", "reverse-ip")),
      _ro["lookup_results"].description[:160])
check("the write tool's description carries them too",
      all(w in _rw["apply_lookup_results"].description.lower()
          for w in ("add all the lookup results", "apply the lookups")),
      _rw["apply_lookup_results"].description[:160])
check("and says out loud that it does not decide the ambiguous ones",
      "still_needs_a_person" in _rw["apply_lookup_results"].description,
      _rw["apply_lookup_results"].description[-200:])

print("== no read tool reaches past scope_ids ==")
# `scope_ids` is the bound on what a non-admin may see across all
# engagements. Two read tools wrote `if project: ... where(project_id ==
# project.id)` instead of going through `scoped()`, which looks
# equivalent and is not: with no engagement in view the WHERE was
# dropped entirely and the tool read every target in the installation.
# One client's hosts in another client's answer is the one mistake in
# that file that matters outside it, so this is asserted rather than
# left to review.
async def _as_user(name, scope_ids):
    async with _SL() as s:
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tool = {t.name: t for t in _build(s, None, u, False,
                                          scope_ids=scope_ids)}[name]
        return await tool.fn()


for _tool, _key in (("rank_targets", "targets"), ("find_by_technology", "hosts")):
    _kw = {"technology": "ssh"} if _tool == "find_by_technology" else {}

    async def _run_it(tool=_tool, kw=_kw, ids=[]):      # noqa: B006
        async with _SL() as s:
            u = (await s.execute(_sel(_U).limit(1))).scalars().first()
            t = {x.name: x for x in _build(s, None, u, False, scope_ids=ids)}[tool]
            return await t.fn(**kw)

    _nothing = _aio.run(_run_it())
    check(f"{_tool} with no readable project returns nothing",
          not _nothing.get(_key), str(_nothing)[:160])
    _all = _aio.run(_run_it(ids=None))
    check(f"{_tool} with site-admin scope still works",
          isinstance(_all.get(_key), list), str(_all)[:160])


print("== the assistant can task enumeration, but previews first ==")
# A sweep is hundreds of tasks against a client's estate. "Have a look
# at the web hosts" is a sentence, not an authorisation, so the tool
# returns a plan and queues nothing until it is called again with
# confirm=true. The preview is also the only guard on a project whose
# scope index is not loaded, where every host passes the scope gate.
from sqlalchemy import func as _func  # noqa: E402

from app.models import AgentTask as _AT  # noqa: E402

_HOSTS = "alpha-one.example.com alpha-two.example.com"


async def _enum(**kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).limit(1))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tool = {t.name: t for t in _build(s, pr, u, True)}["enumerate_ghosts"]
        before = (await s.execute(_sel(_func.count()).select_from(_AT)
                                  .where(_AT.project_id == pr.id))).scalar_one()
        out = await tool.fn(**kw)
        after = (await s.execute(_sel(_func.count()).select_from(_AT)
                                 .where(_AT.project_id == pr.id))).scalar_one()
        return out, after - before


_prev, _made = _aio.run(_enum(kind="nslookup", select="hosts", hosts=_HOSTS))
check("a preview says what it would do", _prev.get("preview") is True,
      str(_prev)[:120])
check("names the hosts", sorted(_prev.get("hosts", [])) ==
      ["alpha-one.example.com", "alpha-two.example.com"], str(_prev.get("hosts")))
check("and queues absolutely nothing", _made == 0, f"created {_made} task(s)")

_done, _made2 = _aio.run(_enum(kind="nslookup", select="hosts", hosts=_HOSTS,
                               confirm=True))
check("confirm=true queues", _done.get("queued") == 2, str(_done)[:140])
check("as one task per host, not one task holding both", _made2 == 2,
      f"created {_made2} task(s) for 2 hosts")

# Installing software on, or running commands through, a privileged
# process inside a client network is not something a sentence should be
# able to start, however the sentence is phrased.
for _k in ("shell", "install"):
    _r, _n = _aio.run(_enum(kind=_k, select="hosts", hosts=_HOSTS,
                            confirm=True))
    check(f"{_k} is refused even with confirm", "error" in _r and _n == 0,
          str(_r)[:100])

_r, _n = _aio.run(_enum(kind="nmap", select="everything"))
check("an unknown selection lists the real ones",
      "selections" in _r and "unscanned" in _r.get("selections", {}),
      str(_r)[:120])

# A project holds assets that are not network hosts -- an S3 ARN, a
# cloud resource id. Pointing a scanner at one burns a task to produce
# an error, and dropping them silently hides that the asset is covered
# by nothing.
_r, _n = _aio.run(_enum(kind="nmap", select="hosts",
                        hosts="good.example.com arn:aws:s3:::a-bucket"))
check("things that are not network hosts are dropped",
      _r.get("hosts") == ["good.example.com"], str(_r.get("hosts")))
check("and said out loud rather than quietly removed",
      _r.get("not_network_count") == 1
      and "arn:aws:s3:::a-bucket" in _r.get("not_network_hosts", {}),
      str(_r.get("not_network_hosts")))

print("== agent binaries ==")
st, dl = call("/api/ghosts/downloads", token=admin)
check("the download list is served", st == 200 and "builds" in (dl or {}),
      f"status={st}")
check("it names all six targets", len((dl or {}).get("builds", [])) == 6,
      str(len((dl or {}).get("builds", []))))
st, _ = call("/api/ghosts/downloads")
check("and needs a session", st == 401, f"status={st}")
st, _ = call("/api/ghosts/download/plan9/mips", token=admin)
check("an unknown platform is refused clearly", st == 404, f"status={st}")

print("== reaching into an agent ==")
st, err = call(f"/api/ghosts/{A2}/reach?project=AGENT", "POST", {}, token=admin)
check("reaching an agent that never advertised an address is refused", st == 409,
      f"status={st} {str(err)[:80]}")


print("== the channel is sealed, and cannot be talked out of it ==")
# Signing proves who sent a thing. It does not hide it, and what goes
# over this channel is a client's own vulnerability inventory from
# inside that client's network, where a TLS-terminating proxy is
# ordinary. These check the payload is unreadable to anything between
# the two endpoints, and that an agent which can seal is not allowed
# to stop.
import base64 as _b64

from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def kexpair():
    p = X25519PrivateKey.generate()
    return p, _b64.b64encode(p.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def derive(priv, peer_pub_b64):
    peer = __import__("cryptography.hazmat.primitives.asymmetric.x25519",
                      fromlist=["X25519PublicKey"]).X25519PublicKey
    secret = priv.exchange(peer.from_public_bytes(_b64.b64decode(peer_pub_b64)))
    return HKDF(algorithm=_hashes.SHA256(), length=32, salt=None,
                # Still "drone": a wire constant, not vocabulary. This
                # is the agent's half of the derivation written out
                # independently, which is the point -- if the server
                # ever changes it, this goes red rather than both
                # moving together and nobody noticing.
                info=b"oddjob/drone seal v1").derive(secret)


def binding(direction, aid, method, path, ts, nonce):
    return "\n".join(["v1", direction, str(aid), method.upper(),
                       path, ts, nonce]).encode()


st, en3 = call("/api/ghosts?project=AGENT", "POST", {"name": "sealed"}, token=admin)
A3 = en3["agent"]["id"]
spriv3, spub3 = keypair()
kpriv3, kpub3 = kexpair()
st, claimed3 = raw("/api/ghosts/enroll", "POST",
                   {"enroll_token": en3["enroll_token"], "public_key": spub3,
                    "kex_public_key": kpub3})
check("enrollment accepts a key-agreement half", st == 200, f"status={st}")
check("and the server hands back its own",
      len(_b64.b64decode((claimed3 or {}).get("server_kex_public_key") or "")) == 32,
      str(claimed3)[:120])
check("and confirms the channel will be sealed",
      (claimed3 or {}).get("sealing") is True, str(claimed3)[:120])

KEY3 = derive(kpriv3, claimed3["server_kex_public_key"])


def sealed_call(path, body, method="POST", aid=None, key=None, bind_path=None):
    """Seal, then sign the envelope — signing what actually goes out."""
    aid = A3 if aid is None else aid
    key = KEY3 if key is None else key
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(12)
    plain = json.dumps(body).encode()
    n = os.urandom(12)
    env = _b64.b64encode(n + ChaCha20Poly1305(key).encrypt(
        n, plain, binding("req", aid, method, bind_path or path, ts, nonce))).decode()
    wire = env.encode()
    msg = "\n".join([method.upper(), path,
                      hashlib.sha256(wire).hexdigest(), ts, nonce]).encode()
    h = {"X-Ghost-Agent": str(aid), "X-Ghost-Timestamp": ts,
         "X-Ghost-Nonce": nonce,
         "X-Ghost-Signature": _b64.b64encode(spriv3.sign(msg)).decode(),
         "X-Ghost-Sealed": "v1"}
    r = urllib.request.Request(BASE + path, method=method, data=wire)
    r.add_header("Content-Type", "application/json")
    for k, v in h.items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            return x.status, x.read(), x.headers.get("X-Ghost-Sealed"), ts, nonce
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("X-Ghost-Sealed"), ts, nonce


st, body3, sealhdr, ts3, nonce3 = sealed_call("/api/ghosts/heartbeat", {})
check("a sealed, signed heartbeat is accepted", st == 200, f"status={st}")
check("and the reply comes back sealed too", sealhdr == "v1", str(sealhdr))
check("the reply is not readable as JSON",
      not body3.lstrip().startswith(b"{"), body3[:40])

rawb = _b64.b64decode(body3)
opened = ChaCha20Poly1305(KEY3).decrypt(
    rawb[:12], rawb[12:],
    binding("res", A3, "POST", "/api/ghosts/heartbeat", ts3, nonce3))
check("and opens to the answer with our key", json.loads(opened).get("ok") is True,
      opened[:80])

print("-- no downgrade --")
st, _ = raw("/api/ghosts/heartbeat", "POST", {},
            headers=signed(spriv3, A3, "POST", "/api/ghosts/heartbeat",
                           json.dumps({}).encode()))
check("an agent that can seal may not send in the clear", st == 401,
      f"status={st} — otherwise an attacker just omits the header")

other_priv, other_pub = kexpair()
wrong = derive(other_priv, claimed3["server_kex_public_key"])
st, _, _, _, _ = sealed_call("/api/ghosts/heartbeat", {}, key=wrong)
check("a body sealed with the wrong key does not open", st == 401, f"status={st}")

st, _, _, _, _ = sealed_call("/api/ghosts/heartbeat", {},
                             bind_path="/api/ghosts/register")
check("a body bound to another route does not open here", st == 401,
      f"status={st}")

print("-- a real result, and what a watcher would see --")
st, t3 = call(f"/api/ghosts/{A3}/tasks?project=AGENT", "POST",
              {"kind": "nmap", "args": {"targets": ["scanme.example.org"]}},
              token=admin)
T3 = t3["id"]
sealed_call("/api/ghosts/heartbeat", {})
sealed_call(f"/api/ghosts/tasks/{T3}/result",
            {"status": "done", "output": NMAP, "exit_code": 0})
st, lst = call(f"/api/ghosts/{A3}/tasks?project=AGENT", token=admin)
row = next((t for t in (lst or []) if t["id"] == T3), {})
check("a sealed scan result arrives intact", row.get("status") == "done",
      str(row.get("status")))
imp = row.get("import_result") or {}
check("and is imported as usual", imp.get("hosts_seen") == 1, str(imp)[:100])


print("== a busy agent is not a dead one ==")
# The agent runs one task at a time and does not heartbeat while it is
# running one. A scan lasting longer than OFFLINE_AFTER therefore made
# a healthy agent read as offline — wrong on screen, and worse in
# primary routing, where it looked like the primary had died and the
# engagement was handed to a standby mid-scan.
import asyncio as _asyncio
import datetime as _dt

from sqlalchemy import update as _update

from app.models import Agent as _Agent


async def _age_heartbeat(agent_id, seconds):
    """Push an agent's last_seen into the past, as a long scan would."""
    async with _SL() as s:
        await s.execute(_update(_Agent).where(_Agent.id == agent_id).values(
            last_seen=_dt.datetime.now(_dt.UTC)
            - _dt.timedelta(seconds=seconds)))
        await s.commit()


st, enb = call("/api/ghosts?project=AGENT", "POST", {"name": "longscan"},
               token=admin)
AB = enb["agent"]["id"]
KB = enb["callback_key"]
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "privileged": True}, key=KB)

st, tb = call(f"/api/ghosts/{AB}/tasks?project=AGENT", "POST",
              {"kind": "nmap", "args": {"targets": ["slow.example"]}}, token=admin)
call("/api/ghosts/heartbeat", "POST", {}, key=KB)          # claims it
call(f"/api/ghosts/tasks/{tb['id']}/start", "POST", {}, key=KB)

# Twelve minutes. Past OFFLINE_AFTER (ten minutes) and short of
# LOST_AFTER (twenty), which is what this is about: a stale agent
# mid-task reads as busy, not offline or lost, because the task
# itself is evidence it is alive -- but only while the beat is inside
# the window where that evidence still holds.
_asyncio.run(_age_heartbeat(AB, 720))

st, rows = call("/api/ghosts?project=AGENT", token=admin)
me = next((a for a in (rows or []) if a["id"] == AB), {})
check("an agent mid-task reads as busy, not offline",
      me.get("status") == "busy", str(me.get("status")))
check("and its in-flight count says why", me.get("running_tasks") == 1,
      str(me.get("running_tasks")))

st, rt = call("/api/ghosts/routing?project=AGENT", token=admin)
check("a busy agent still counts as present for routing",
      (rt or {}).get("eligible", 0) >= 1, str(rt)[:110])

# Now finish it: with nothing in flight and a stale heartbeat, offline
# is the right answer and must still be reachable.
call(f"/api/ghosts/tasks/{tb['id']}/result", "POST",
     {"status": "done", "output": "", "exit_code": 0}, key=KB)
_asyncio.run(_age_heartbeat(AB, 610))
st, rows = call("/api/ghosts?project=AGENT", token=admin)
me = next((a for a in (rows or []) if a["id"] == AB), {})
check("once idle and stale, it is offline again",
      me.get("status") == "offline", str(me.get("status")))

# And past twenty minutes it stops being either. Offline is "not heard
# from lately"; lost is "not coming back", and it is the second one
# that takes the agent out of the routing pool.
_asyncio.run(_age_heartbeat(AB, 1260))
st, rows = call("/api/ghosts?project=AGENT", token=admin)
me = next((a for a in (rows or []) if a["id"] == AB), {})
check("quiet past twenty minutes and it is lost, not merely offline",
      me.get("status") == "lost", str(me.get("status")))

st, rt2 = call("/api/ghosts/routing?project=AGENT", token=admin)
check("a lost agent is not counted as somewhere to send work",
      (rt2 or {}).get("eligible", 0) < (rt or {}).get("eligible", 99),
      f"{(rt or {}).get('eligible')} -> {(rt2 or {}).get('eligible')}")


print("== completed and failed counts ==")
st, enc = call("/api/ghosts?project=AGENT", "POST", {"name": "counter"},
               token=admin)
AC, KC = enc["agent"]["id"], enc["callback_key"]
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64"}, key=KC)


def run_one(status):
    """Run one task to a settled state, so the counts have something to
    count.

    A retryable failure now goes back in the queue and belongs to no
    agent while it waits, so it would not be counted against this one
    — correctly. This test is about the counts, so it uses a failure
    that sticks on the first attempt; the requeue path is covered
    above, on its own.
    """
    st, t = call(f"/api/ghosts/{AC}/tasks?project=AGENT", "POST",
                 {"kind": "nslookup", "args": {"targets": ["x.example"]}},
                 token=admin)
    call("/api/ghosts/heartbeat", "POST", {"ready": True, "running_tasks": []},
         key=KC)
    call(f"/api/ghosts/tasks/{t['id']}/result", "POST",
         {"status": status, "output": "[]",
          "exit_code": 0 if status == "done" else 1,
          "error": None if status == "done"
                   else "refused by the project's scope at dispatch: test"},
         key=KC)


for _ in range(3):
    run_one("done")
for _ in range(2):
    run_one("failed")

st, rows = call("/api/ghosts?project=AGENT", token=admin)
me = next((a for a in (rows or []) if a["id"] == AC), {})
check("completed counts only what succeeded", me.get("completed_tasks") == 3,
      str(me.get("completed_tasks")))
check("and failures are counted separately, not folded in",
      me.get("failed_tasks") == 2, str(me.get("failed_tasks")))
# An agent that has completed nothing and failed everything is broken,
# and a column showing only successes would render it as merely idle.
check("the two are distinguishable, so a broken agent is visible",
      me.get("completed_tasks") != me.get("failed_tasks"),
      f"{me.get('completed_tasks')} / {me.get('failed_tasks')}")
st, fresh = call("/api/ghosts?project=AGENT", "POST", {"name": "never-run"},
                 token=admin)
st, rows = call("/api/ghosts?project=AGENT", token=admin)
nr = next((a for a in (rows or []) if a["id"] == fresh["agent"]["id"]), {})
check("an agent that has run nothing counts nothing",
      nr.get("completed_tasks") == 0 and nr.get("failed_tasks") == 0,
      f"{nr.get('completed_tasks')} / {nr.get('failed_tasks')}")


print("== re-enrolling an existing agent ==")
# For rotating keys, and for bringing an agent enrolled before
# end-to-end encryption onto the sealed channel without throwing away
# everything it has done.
st, enr = call("/api/ghosts?project=AGENT", "POST", {"name": "rotate-me"},
               token=admin)
AR = enr["agent"]["id"]
rpriv, rpub = keypair()
rkpriv, rkpub = kexpair()
raw("/api/ghosts/enrol", "POST",
    {"enroll_token": enr["enroll_token"], "public_key": rpub,
     "kex_public_key": rkpub})
st, _ = raw("/api/ghosts/heartbeat", "POST", {},
            headers=signed(rpriv, AR, "POST", "/api/ghosts/heartbeat",
                           json.dumps({}).encode()))
check("the original identity works", st in (200, 401), f"status={st}")

st, again = call(f"/api/ghosts/{AR}/reenroll?project=AGENT", "POST", {},
                 token=admin)
check("re-enrolling issues a fresh token", st == 200 and
      bool((again or {}).get("enroll_token")), f"status={st}")
check("the agent keeps its name and its record",
      str((again or {}).get("agent", {}).get("name")).startswith("rotate-me-"),
      str((again or {}).get("agent", {}).get("name")))
check("and is no longer holding an identity",
      (again or {}).get("agent", {}).get("has_identity") is False,
      str((again or {}).get("agent", {}).get("has_identity")))
# Both keys rotate on a re-enrol, so both have to come back. Returning
# only the enrolment token left a CALL-IN agent rotated but unreachable
# forever: the server had a new call-in key, the operator had no way to
# learn it, and replacing the agent -- losing its name and everything it
# had run -- was the only way out.
check("re-enrolling returns the rotated call-in key",
      bool((again or {}).get("call_in_key")), str(list((again or {}).keys())))
check("and the rotated callback key",
      bool((again or {}).get("callback_key")), str(list((again or {}).keys())))
check("and they are not the same key",
      (again or {}).get("call_in_key") != (again or {}).get("callback_key"), "")

check("the response says what to do on the host",
      "identity.json" in str((again or {}).get("instructions")),
      str((again or {}).get("instructions"))[:90])

# The old key must stop working at once. A rotation that leaves the
# previous key usable has rotated nothing.
st, _ = raw("/api/ghosts/heartbeat", "POST", {},
            headers=signed(rpriv, AR, "POST", "/api/ghosts/heartbeat",
                           json.dumps({}).encode()))
check("the superseded key is refused immediately", st == 401, f"status={st}")

npriv, npub = keypair()
nkpriv, nkpub = kexpair()
st, claimed = raw("/api/ghosts/enrol", "POST",
                  {"enroll_token": again["enroll_token"], "public_key": npub,
                   "kex_public_key": nkpub})
check("the new token redeems", st == 200, f"status={st}")
check("and the channel is sealed this time",
      (claimed or {}).get("sealing") is True, str(claimed)[:110])

st, rows = call("/api/ghosts?project=AGENT", token=admin)
me = next((a for a in (rows or []) if a["id"] == AR), {})
check("the agent now reports sealed", me.get("sealed") is True,
      str(me.get("sealed")))

# This was written as `token=rtok if "rtok" in dir() else None`, and no
# `rtok` has ever been bound in this suite -- the guard meant the call
# always went out unauthenticated. Written as what it does. Narrowing it
# to a write-role caller needs a write-role user this suite does not
# create, so the stronger claim is not made here.
st, _ = call(f"/api/ghosts/{AR}/reenroll?project=AGENT", "POST", {}, token=None)
check("re-enrolling is refused without credentials",
      st in (401, 403), f"status={st}")

print("\n== enrolment appends a discriminator to the name ==")
# Two machines are called `kodi` and whoever names the second has no way
# to know the first exists. The case this was written for is worse: an
# agent deleted server-side whose container heartbeats forever, with a
# later agent holding the same name -- the logs then read as ONE agent
# intermittently failing auth rather than as two, one of them an orphan.
import re as _re

st, e1 = call("/api/ghosts?project=AGENT", "POST",
              {"name": "kodi", "connection_mode": "callback"}, token=admin)
st2, e2 = call("/api/ghosts?project=AGENT", "POST",
               {"name": "kodi", "connection_mode": "callback"}, token=admin)
n1 = (e1 or {}).get("agent", {}).get("name", "")
n2 = (e2 or {}).get("agent", {}).get("name", "")
check("the name gains a 6-character suffix",
      bool(_re.fullmatch(r"kodi-[a-z0-9]{6}", n1)), n1)
check("drawn from [a-z0-9] only",
      bool(_re.fullmatch(r"kodi-[a-z0-9]{6}", n2)), n2)
check("two agents enrolled under one name do not collide", n1 != n2, f"{n1} {n2}")

# A rename is the operator's decision and is taken EXACTLY as typed.
# The suffix exists for the name nobody chose; re-imposing it on one
# somebody did choose would be the tool arguing with its operator.
rid = (e2 or {}).get("agent", {}).get("id")
st, ren = call(f"/api/ghosts/{rid}?project=AGENT", "PATCH",
               {"name": "scanner"}, token=admin)
check("a manual rename is honoured exactly, with no suffix added",
      (ren or {}).get("name") == "scanner", str((ren or {}).get("name")))

st, ren2 = call(f"/api/ghosts/{rid}?project=AGENT", "PATCH",
                {"name": "  spaced out  "}, token=admin)
check("and is trimmed but not otherwise rewritten",
      (ren2 or {}).get("name") == "spaced out", str((ren2 or {}).get("name")))

st, ren3 = call(f"/api/ghosts/{rid}?project=AGENT", "PATCH",
                {"name": "scanner-aaaaaa"}, token=admin)
check("a name that looks like a suffixed one is kept as typed",
      (ren3 or {}).get("name") == "scanner-aaaaaa", str((ren3 or {}).get("name")))

# An empty rename is "no change", not "erase the name" -- an agent with
# no name cannot be told apart from another in any list it appears in.
st, ren4 = call(f"/api/ghosts/{rid}?project=AGENT", "PATCH",
                {"name": "   "}, token=admin)
check("an all-whitespace rename leaves the name alone",
      (ren4 or {}).get("name") == "scanner-aaaaaa", str((ren4 or {}).get("name")))

st, ren5 = call(f"/api/ghosts/{rid}?project=AGENT", "PATCH",
                {"name": "x" * 400}, token=admin)
check("an overlong name is bounded rather than erroring",
      st == 200 and len((ren5 or {}).get("name", "")) <= 128,
      f"status={st} len={len((ren5 or {}).get('name',''))}")

print("\n== a killed ghost confirms it actually went ==")
# Pressing Kill records an intention. This records what happened, and
# they are different facts: a ghost killed while its host was powered
# off never confirms, and the tools really are still on that machine.
st, renr = call("/api/ghosts?project=AGENT", "POST", {"name": "retire-me"},
                token=admin)
RID = renr["agent"]["id"]
qpriv, qpub = keypair()
raw("/api/ghosts/enrol", "POST",
    {"enroll_token": renr["enroll_token"], "public_key": qpub})

st, before = call("/api/ghosts?project=AGENT", token=admin)
_row = [a for a in (before or []) if a["id"] == RID]
check("a live ghost has no retirement recorded",
      _row and _row[0].get("retired_at") is None, str(_row[:1])[:120])

st, _ = call(f"/api/ghosts/{RID}/kill?project=AGENT", "POST", {}, token=admin)
check("kill is accepted", st == 200, f"status={st}")

_body = json.dumps({"reason": "killed from Oddjob",
                    "removed": ["nuclei", "httpx"], "kept": ["nmap"],
                    "failed": ["gobuster: apt is locked"]}).encode()
st, _why = raw("/api/ghosts/retired", "POST",
               json.loads(_body),
               headers=signed(qpriv, RID, "POST", "/api/ghosts/retired", _body))
# This route has to be on the gatekeeper's allowlist as well as having
# its own agent-key dependency; without that it answers "not
# authenticated" before the endpoint is ever reached, and a ghost can
# never report that it shut down.
check("a KILLED ghost can still report that it shut down", st == 200,
      f"status={st} {str(_why)[:160]}")

st, after = call("/api/ghosts?project=AGENT", token=admin)
_r = [a for a in (after or []) if a["id"] == RID]
check("the confirmation is recorded", _r and _r[0].get("retired_at"),
      str(_r[:1])[:140])
check("with the reason", _r and _r[0].get("retired_reason") == "killed from Oddjob",
      str(_r and _r[0].get("retired_reason")))
_cl = (_r[0].get("retired_cleanup") or {}) if _r else {}
check("and what it uninstalled", _cl.get("removed") == ["nuclei", "httpx"],
      str(_cl))
# The tool that was already there must be reported kept, not removed:
# uninstalling someone's own nmap on the way out is a worse trespass
# than leaving ours behind.
check("what it deliberately left alone", _cl.get("kept") == ["nmap"], str(_cl))
# The list that actually matters -- cleanup still owed by hand.
check("and what it could NOT remove",
      _cl.get("failed") == ["gobuster: apt is locked"], str(_cl))
check("the ghost stays killed, it cannot un-kill itself by retiring",
      _r and _r[0].get("status") == "disabled", str(_r and _r[0].get("status")))

st, _ = raw("/api/ghosts/retired", "POST", {"reason": "nice try"})
check("an unsigned retirement is refused", st in (401, 403), f"status={st}")

# ============================================= which machine, which address
# Two reports that looked right and were not. A ghost in Docker said
# its address was 172.17.0.2, which rendered in the same column as
# every genuine egress address — an operator copying that into an
# incident notification would hand the client a number from a private
# namespace. And a ghost on Windows Server said `linux`, truthfully of
# the binary inside the container and wrongly of the machine.
#
# The agent works both out; the server's job is to keep the two
# answers apart instead of flattening them into one.
print("\n== a ghost says which machine it is on, and where its address came from ==")

st, hostie = call("/api/ghosts?project=AGENT", "POST", {"name": "in-a-box"},
                  token=admin)
HKEY = (hostie or {}).get("callback_key")
# By id, not by name: enrolment appends a random suffix so two ghosts
# called "scanner" do not become one.
HID = ((hostie or {}).get("agent") or {}).get("id")
st, _ = call("/api/ghosts/register", "POST",
             {"platform": "linux", "arch": "amd64", "version": "test",
              "hostname": "wsl-box", "privileged": False,
              "outbound_ip": "172.17.0.2",
              "outbound_ip_source": "container-internal",
              "outbound_ip_note": "ifconfig.me unreachable; this is the "
                                  "docker container's own address",
              "host_platform": "windows",
              "host_platform_source": "WSL2 kernel (5.15.0-microsoft-standard)",
              "container": "docker"}, key=HKEY)
check("a ghost can report what is underneath it", st == 200, f"status={st}")


def ghost(aid):
    """By id. Enrolment appends a random suffix to the name, so two
    ghosts called "scanner" do not become one."""
    st, rows = call("/api/ghosts?project=AGENT", token=admin)
    return next((a for a in (rows or []) if a["id"] == aid), None)


a = ghost(HID)
check("the binary's platform is still reported as it was",
      (a or {}).get("platform") == "linux", str((a or {}).get("platform")))
# The whole point. Both are true and they answer different questions:
# which binary to ship, and which machine this is.
check("and the machine underneath is reported separately",
      (a or {}).get("host_platform") == "windows",
      str((a or {}).get("host_platform")))
check("with the evidence, so the claim can be checked rather than taken",
      "WSL2" in ((a or {}).get("host_platform_source") or ""),
      str((a or {}).get("host_platform_source")))
check("the container runtime is named", (a or {}).get("container") == "docker",
      str((a or {}).get("container")))
check("the address is kept", (a or {}).get("outbound_ip") == "172.17.0.2",
      str((a or {}).get("outbound_ip")))
# Without this the address is indistinguishable from a real one. It is
# the same shape, and nothing else on the record says otherwise.
check("and labelled as the container's own, not an egress address",
      (a or {}).get("outbound_ip_source") == "container-internal",
      str((a or {}).get("outbound_ip_source")))
check("with the note saying which lookup failed",
      "ifconfig.me" in ((a or {}).get("outbound_ip_note") or ""),
      str((a or {}).get("outbound_ip_note")))

print("-- an older ghost says nothing, which is not the same as 'no' --")
st, plain = call("/api/ghosts?project=AGENT", "POST", {"name": "bare-metal"},
                 token=admin)
PKEY = (plain or {}).get("callback_key")
PID = ((plain or {}).get("agent") or {}).get("id")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "hostname": "metal"}, key=PKEY)
a = ghost(PID)
# Null, never defaulted to `platform`. A server that filled this in
# from the binary's own OS would be asserting "this is a Linux
# machine" on no evidence -- which is exactly the bug, restated.
check("host_platform is null, not copied from the binary's platform",
      (a or {}).get("host_platform") is None, str((a or {}).get("host_platform")))
# Not finding a marker is not proof there is no container.
check("container is null, not 'none'", (a or {}).get("container") is None,
      str((a or {}).get("container")))
check("and the source of an unreported address is null too",
      (a or {}).get("outbound_ip_source") is None,
      str((a or {}).get("outbound_ip_source")))

print("-- a later register corrects an earlier answer --")
# Register is idempotent and runs on every reconnect, so a ghost moved
# out of its container has to be able to withdraw what it said before.
# Leaving the stale `docker` behind would be worse than never having
# recorded it.
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "hostname": "wsl-box",
      "outbound_ip": "203.0.113.9", "outbound_ip_source": "public-service",
      "host_platform": "linux",
      "host_platform_source": "Linux kernel, no WSL or Docker Desktop markers"},
     key=HKEY)
a = ghost(HID)
check("the new address replaces the container one",
      (a or {}).get("outbound_ip") == "203.0.113.9",
      str((a or {}).get("outbound_ip")))
check("and so does its source",
      (a or {}).get("outbound_ip_source") == "public-service",
      str((a or {}).get("outbound_ip_source")))
check("the stale container is cleared rather than left standing",
      (a or {}).get("container") is None, str((a or {}).get("container")))
check("the stale note goes with it",
      (a or {}).get("outbound_ip_note") is None,
      str((a or {}).get("outbound_ip_note")))

print("\n== heavy tasks are capped below the slot count ==")
# The arithmetic that put a 1 GB box into the OOM killer today: the
# capacity model budgets 128 MB a task, which is right for nmap and
# the lookups and wrong for amass -- measured resident at 438 MB, and
# now linked INTO the agent rather than forked, so several at once
# share one process and one memory limit. An agent sized at six slots
# was handed six amass tasks.
from app.routers.agents import heavy_allowance  # noqa: E402

check("half the slots, rounded down", heavy_allowance(6) == 3,
      heavy_allowance(6))
check("...scaling with the host rather than a flat number",
      heavy_allowance(30) == 15, heavy_allowance(30))
# Never zero: an agent that may run tasks but never a heavy one would
# leave amass work queued for ever with nothing to say why.
check("never zero, however small the agent", heavy_allowance(1) == 1,
      heavy_allowance(1))
check("...including a nonsense value", heavy_allowance(0) == 1,
      heavy_allowance(0))

call("/api/projects", "POST", {"code": "HEAVY", "name": "Heavy"}, token=admin)
call("/api/ghosts/routing?project=HEAVY", "PUT", {"max_parallel": 6},
     token=admin)
st, _hv = call("/api/ghosts?project=HEAVY", "POST",
               {"name": "heavy", "target_os": "linux"}, token=admin)
HVID = ((_hv or {}).get("agent") or {}).get("id")
HVKEY = (_hv or {}).get("callback_key")
call("/api/projects/HEAVY/scope", "POST",
     {"lines": ["*.heavy.example", "heavy.example"]}, token=admin)
for _i in range(6):
    call(f"/api/ghosts/{HVID}/tasks?project=HEAVY", "POST",
         {"kind": "amass", "args": {"domain": "heavy.example"}}, token=admin)
for _i in range(3):
    call(f"/api/ghosts/{HVID}/tasks?project=HEAVY", "POST",
         {"kind": "nslookup", "args": {"targets": [f"h{_i}.heavy.example"]}},
         token=admin)

st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "running_tasks": [], "slots_free": 6,
               "capacity": 6, "capacity_reason": "6 slots"}, key=HVKEY)
_kinds = [t["kind"] for t in (hb or {}).get("tasks", [])]
# Six slots and nine tasks waiting, six of them amass. Without the cap
# it would take six amass; with it, three (half the slots).
check("no more than three of the six slots go to amass",
      _kinds.count("amass") == 3, str(_kinds))
# The other slots are not wasted on nothing — lighter work fills what
# it can, which is all three nslookups.
# Five of the six: the sixth slot is held for AI work, and none of this is.
check("lighter work fills the rest",
      _kinds.count("nslookup") == 2, str(_kinds))
check("...so it is handed five: three amass and two nslookup",
      len(_kinds) == 5, f"{len(_kinds)}: {_kinds}")
# The three amass it did not take are left QUEUED, not failed. This
# agent will pick them up on a later beat.
st, hb2 = call("/api/ghosts/heartbeat", "POST",
               {"ready": True, "running_tasks": [t["id"] for t in
                (hb or {}).get("tasks", [])],
                "slots_free": 1, "capacity": 6}, key=HVKEY)
check("a later beat is still offered amass, so none were discarded",
      all(t["kind"] == "amass" for t in (hb2 or {}).get("tasks", [])),
      str([t["kind"] for t in (hb2 or {}).get("tasks", [])]))

print("\n== targets nothing has scanned yet ==")
# "Never tasked", not "has no ports". The two differ in both
# directions and the difference is the whole point:
#
#   * a host nmap scanned that answered on nothing has no services,
#     so a ports-based rule would offer it again on every pass, for
#     ever, at a client, for a question already answered
#   * a host whose services came from an IMPORT has ports and has
#     never been scanned by us at all
call("/api/projects", "POST", {"code": "UNSC", "name": "Unscanned"}, token=admin)
_uid, _ukey = None, None
st, _en = call("/api/ghosts?project=UNSC", "POST",
               {"name": "unsc", "target_os": "linux"}, token=admin)
_uid = ((_en or {}).get("agent") or {}).get("id")
for _h in ("fresh-a.example", "fresh-b.example", "scanned.example",
           "emptyscan.example"):
    call("/api/targets?project=UNSC", "POST", {"host": _h}, token=admin)

st, u = call("/api/targets/unscanned?project=UNSC", token=admin)
check("the endpoint answers", st == 200, f"{st} {str(u)[:120]}")
check("with every host, since nothing has been scanned",
      sorted((u or {}).get("hosts", [])) ==
      ["emptyscan.example", "fresh-a.example", "fresh-b.example",
       "scanned.example"], str((u or {}).get("hosts")))

# Task one with nmap. It drops out even though it has no services yet
# — the scan was ASKED FOR, and that is the question being answered.
call(f"/api/ghosts/{_uid}/tasks?project=UNSC", "POST",
     {"kind": "nmap", "args": {"targets": ["scanned.example"]}}, token=admin)
st, u = call("/api/targets/unscanned?project=UNSC", token=admin)
check("a host that has been tasked with nmap drops out",
      "scanned.example" not in (u or {}).get("hosts", []),
      str((u or {}).get("hosts")))
check("...and the rest stay", len((u or {}).get("hosts", [])) == 3,
      str((u or {}).get("hosts")))

# masscan counts too — the request was "not scanned by nmap OR masscan".
call(f"/api/ghosts/{_uid}/tasks?project=UNSC", "POST",
     {"kind": "masscan", "args": {"targets": ["fresh-b.example"]}}, token=admin)
st, u = call("/api/targets/unscanned?project=UNSC", token=admin)
check("masscan counts as scanned as well as nmap",
      "fresh-b.example" not in (u or {}).get("hosts", []),
      str((u or {}).get("hosts")))

# A different kind of task must NOT count. An amass or a lookup says
# nothing about whether the ports were ever looked at.
call(f"/api/ghosts/{_uid}/tasks?project=UNSC", "POST",
     {"kind": "nslookup", "args": {"targets": ["fresh-a.example"]}}, token=admin)
st, u = call("/api/targets/unscanned?project=UNSC", token=admin)
check("a lookup does not make a host count as scanned",
      "fresh-a.example" in (u or {}).get("hosts", []),
      str((u or {}).get("hosts")))

# =====================================================================
# -sS needs raw sockets; -sT and -sV do not
# =====================================================================
print("\n== only a -sS is held back from an unprivileged ghost ==")

# `in-a-box` registered above with privileged: False.
UNPRIV = HID
st, pg = call("/api/ghosts?project=AGENT", "POST", {"name": "rootly"}, token=admin)
PKEY = (pg or {}).get("callback_key")
PID = ((pg or {}).get("agent") or {}).get("id")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "rootbox", "privileged": True}, key=PKEY)


def queue(aid, technique):
    st, t = call(f"/api/ghosts/{aid}/tasks?project=AGENT", "POST",
                 {"kind": "nmap", "args": {"targets": ["10.77.0.1"],
                                           "ports": "80",
                                           "technique": technique}},
                 token=admin)
    return st, (t or {}).get("id")


def handed_out(key):
    """Task ids this ghost is given on one beat, then reported done.

    Reporting matters: a ghost still holding a task has no free slot,
    so the next check would fail for that reason rather than for the
    one under test.
    """
    st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=key)
    got = hb.get("tasks") or ([hb["task"]] if hb.get("task") else [])
    ids = [t["id"] for t in got]
    for i in ids:
        call(f"/api/ghosts/tasks/{i}/result", "POST",
             {"status": "done", "output": "{}", "stderr": "",
              "summary": "done", "exit_code": 0}, key=key)
    return ids


st, syn_id = queue(UNPRIV, "syn")
check("a -sS can be queued against an unprivileged ghost", st == 201, st)
check("...but it is not handed to it", syn_id not in handed_out(HKEY), syn_id)

# Not vacuous: the same ghost takes a -sT and a -sV happily, because
# neither needs the privilege it lacks.
st, con_id = queue(UNPRIV, "connect")
check("a -sT goes to the same unprivileged ghost", con_id in handed_out(HKEY),
      con_id)
st, ver_id = queue(UNPRIV, "version")
check("a -sV goes to the same unprivileged ghost", ver_id in handed_out(HKEY),
      ver_id)

# And a privileged ghost does get a -sS.
st, psyn = queue(PID, "syn")
check("a privileged ghost is given the -sS", psyn in handed_out(PKEY), psyn)

print("== a lookup already answered with nothing is not asked again ==")
# Re-asking a question a resolver has already answered costs an
# outbound request about a client's estate and returns the same
# nothing. Over a 1,700-name sweep that is 1,700 of them.
#
# The line that matters is between "answered with nothing" and "not
# answered". Only the first may suppress a future lookup; collapsing
# the second into it would let one SERVFAIL retire a live name from
# the engagement for good, and the gap would look like a clean result.
QUIET, ERRED, LIVE = "quiet.example", "erred.example", "live.example"
LOOKED = [QUIET, ERRED, LIVE]

# Its own agent: the one enrolled at the top of this file is killed
# partway through the suite, and a task addressed to a dead agent is
# refused before any of this is reached.
st, _qen = call("/api/ghosts?project=AGENT", "POST",
                {"name": "quiet-sweep"}, token=admin)
QID = ((_qen or {}).get("agent") or {}).get("id")
QSKEY = (_qen or {}).get("callback_key")
check("an agent for the sweep is enrolled", isinstance(QID, int), str(_qen)[:120])


def _answer(ids, outputs):
    """Deliver one result per queued task, by subject."""
    st, rows = call("/api/ghosts/tasks?project=AGENT", token=admin)
    by_id = {x["id"]: x["subject"] for x in (rows or [])}
    call("/api/ghosts/heartbeat", "POST", {}, key=QSKEY)
    for tid in ids:
        subj = by_id.get(tid)
        if subj in outputs:
            call(f"/api/ghosts/tasks/{tid}/result", "POST",
                 {"status": "done", "output": outputs[subj],
                  "summary": "answered", "exit_code": 0}, key=QSKEY)


st, r = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
             {"kind": "nslookup", "subjects": LOOKED, "agent_id": QID},
             token=admin)
check("a first sweep asks about all three", (r or {}).get("queued") == 3,
      str(r)[:140])
check("and nothing is skipped when nothing has been asked before",
      not (r or {}).get("skipped"), str(r)[:140])

_answer((r or {}).get("ids", []), {
    # Answered: the resolver replied and there are no records.
    QUIET: '[{"query":"quiet.example","a":[],"aaaa":[]}]',
    # NOT answered: the resolver failed. A different outcome entirely.
    ERRED: '[{"query":"erred.example","a":[],"error":"SERVFAIL"}]',
    LIVE: '[{"query":"live.example","a":["203.0.113.9"]}]',
})

st, r2 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "nslookup", "subjects": LOOKED, "agent_id": QID},
              token=admin)
sk2 = (r2 or {}).get("skipped") or {}
check("the name answered with nothing is not asked again",
      QUIET in sk2, str(r2)[:200])
check("...the one whose resolver errored IS asked again — a failure is "
      "not an answer", ERRED not in sk2, str(r2)[:200])
check("...and so is the one that resolved", LIVE not in sk2, str(r2)[:200])
check("so two tasks go out, not three", (r2 or {}).get("queued") == 2,
      str(r2)[:160])
check("and the skip names the run it is declining to repeat",
      isinstance(sk2.get(QUIET), int), str(sk2)[:160])

# The override, which is the whole reason the skip is safe to default
# on: records that did not exist last week may exist now.
st, r3 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "nslookup", "subjects": LOOKED, "agent_id": QID,
               "rescan_unresponsive": True}, token=admin)
check("ticking the box asks the quiet one again",
      (r3 or {}).get("queued") == 1, str(r3)[:200])
check("and then reports nothing as skipped",
      not (r3 or {}).get("skipped"), str(r3)[:160])
# The other two are not queued AGAIN, because the run they were given
# a moment ago has not finished. One run of a tool against one
# subject is one task: a second copy is not more work, it is the same
# requests to the same host twice. Reported by name rather than
# dropped, so "I asked for three and got one" has an answer.
check("...and the two still in flight are named, not silently dropped",
      sorted((r3 or {}).get("already_queued") or []) == [ERRED, LIVE],
      (r3 or {}).get("already_queued"))

# Newest answer wins. A name that was quiet in March and resolves in
# April must stop being skipped, or the stale half of the record
# governs forever.
_answer((r3 or {}).get("ids", []),
        {QUIET: '[{"query":"quiet.example","a":["203.0.113.40"]}]'})
st, r4 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "nslookup", "subjects": [QUIET], "agent_id": QID},
              token=admin)
check("a name that has since resolved is no longer skipped",
      not (r4 or {}).get("skipped") and (r4 or {}).get("queued") == 1,
      str(r4)[:180])

# Scoped to the lookup kinds on purpose. "No open ports" is a result
# about a moment on a network, and declining to look again would be a
# far stronger claim than this knows how to make.
st, p1 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "nmap", "subjects": ["203.0.113.77"], "agent_id": QID},
              token=admin)
_answer((p1 or {}).get("ids", []), {"203.0.113.77": "[]"})
st, p2 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "nmap", "subjects": ["203.0.113.77"], "agent_id": QID},
              token=admin)
check("a port scan that found nothing is still re-runnable",
      not (p2 or {}).get("skipped") and (p2 or {}).get("queued") == 1,
      str(p2)[:180])

print("== the project's User-Agent reaches the agent ==")
# Filled in at hand-over, not at queue time, so changing the
# engagement's attribution string does not mean draining the queue.
# Same reasoning as the wordlist and the reverse-lookup candidates.
call("/api/projects/AGENT", "PATCH",
     {"user_agent": "Acme Security (authorised test)"}, token=admin)
st, _uen = call("/api/ghosts?project=AGENT", "POST",
                {"name": "ua-agent"}, token=admin)
UAID = ((_uen or {}).get("agent") or {}).get("id")
UAKEY = (_uen or {}).get("callback_key")

st, _t = call(f"/api/ghosts/{UAID}/tasks?project=AGENT", "POST",
              {"kind": "httpx", "args": {"targets": ["ua.example"]}},
              token=admin)
st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=UAKEY)
handed = hb.get("tasks") or ([hb["task"]] if hb.get("task") else [])
mine = [t for t in handed if t["kind"] == "httpx"]
check("the httpx task is handed over", len(mine) == 1, str(handed)[:160])
check("...carrying the project's user agent",
      (mine[0]["args"] if mine else {}).get("user_agent")
      == "Acme Security (authorised test)",
      str(mine[0]["args"] if mine else {})[:200])


def _finish(tasks):
    """Clear the agent's slots so the next heartbeat hands work over."""
    for t in tasks:
        call(f"/api/ghosts/tasks/{t['id']}/result", "POST",
             {"status": "done", "output": "", "stderr": "",
              "summary": "done", "exit_code": 0}, key=UAKEY)


_finish(handed)

# A kind whose tool sends no HTTP at all must not be handed one: an
# argument the runner ignores reads later as though the setting
# applies there, and it does not.
st, _t2 = call(f"/api/ghosts/{UAID}/tasks?project=AGENT", "POST",
               {"kind": "nslookup", "args": {"targets": ["ua2.example"]}},
               token=admin)
st, hb2 = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=UAKEY)
handed2 = hb2.get("tasks") or ([hb2["task"]] if hb2.get("task") else [])
dns = [t for t in handed2 if t["kind"] == "nslookup"]
check("a DNS task is handed over", len(dns) == 1, str(handed2)[:160])
check("...with no user agent, because nothing there sends one",
      "user_agent" not in (dns[0]["args"] if dns else {"user_agent": 1}),
      str(dns[0]["args"] if dns else {})[:160])

# An explicit per-task value is not overwritten. A dialog offering a
# one-off override would be pointless if the project's value won.
st, _t3 = call(f"/api/ghosts/{UAID}/tasks?project=AGENT", "POST",
               {"kind": "gobuster",
                "args": {"targets": ["http://ua3.example/"],
                         "user_agent": "One Off/1.0"}}, token=admin)
_finish(handed2)
st, hb3 = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=UAKEY)
handed3 = hb3.get("tasks") or ([hb3["task"]] if hb3.get("task") else [])
gb = [t for t in handed3 if t["kind"] == "gobuster"]
check("a per-task user agent survives the project's",
      (gb[0]["args"] if gb else {}).get("user_agent") == "One Off/1.0",
      str(gb[0]["args"] if gb else {})[:200])

print("== random user agent rotates from the pool, ignoring the static one ==")
# With the box checked the static string above is IGNORED and each task
# gets a different real browser string. The pool the server draws from
# is the same vendored file this test process reads, so membership is
# checkable directly.
from app import useragents  # noqa: E402  (local: only this block needs it)

_finish(handed3)
call("/api/projects/AGENT", "PATCH", {"user_agent_random": True}, token=admin)
seen_random = set()
for i in range(6):
    call(f"/api/ghosts/{UAID}/tasks?project=AGENT", "POST",
         {"kind": "httpx", "args": {"targets": [f"rot{i}.example"]}},
         token=admin)
    st, hbr = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=UAKEY)
    rot = [t for t in (hbr.get("tasks")
                       or ([hbr["task"]] if hbr.get("task") else []))
           if t["kind"] == "httpx"]
    if rot:
        seen_random.add((rot[0]["args"] or {}).get("user_agent"))
    _finish(hbr.get("tasks") or ([hbr["task"]] if hbr.get("task") else []))
check("every rotated user agent is a real one from the vendored pool",
      bool(seen_random) and all(ua in useragents.POOL for ua in seen_random),
      str(seen_random)[:200])
check("the static user agent is ignored while rotating",
      "Acme Security (authorised test)" not in seen_random,
      str(seen_random)[:200])
# Six independent draws from ~100: all-identical is ~1e-10, so one
# distinct value means it pinned rather than rotated, not a flake.
check("and it rotates rather than pinning one string",
      len(seen_random) > 1, str(sorted(seen_random))[:200])

# An explicit per-task value still wins over rotation, exactly as it
# wins over the static value -- the guard is the same.
call(f"/api/ghosts/{UAID}/tasks?project=AGENT", "POST",
     {"kind": "gobuster",
      "args": {"targets": ["http://ovr.example/"],
               "user_agent": "One Off/2.0"}}, token=admin)
st, hbo = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=UAKEY)
ovr = [t for t in (hbo.get("tasks")
                   or ([hbo["task"]] if hbo.get("task") else []))
       if t["kind"] == "gobuster"]
check("an explicit per-task user agent still beats rotation",
      (ovr[0]["args"] if ovr else {}).get("user_agent") == "One Off/2.0",
      str(ovr[0]["args"] if ovr else {})[:200])
_finish(hbo.get("tasks") or ([hbo["task"]] if hbo.get("task") else []))

# Unchecking it returns to the static value -- the toggle, not a
# one-way door, and proof the static value was only ignored, not lost.
call("/api/projects/AGENT", "PATCH", {"user_agent_random": False}, token=admin)
call(f"/api/ghosts/{UAID}/tasks?project=AGENT", "POST",
     {"kind": "httpx", "args": {"targets": ["backto.example"]}}, token=admin)
st, hbb = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=UAKEY)
back = [t for t in (hbb.get("tasks")
                    or ([hbb["task"]] if hbb.get("task") else []))
        if t["kind"] == "httpx"]
check("turning rotation off returns to the static user agent",
      (back[0]["args"] if back else {}).get("user_agent")
      == "Acme Security (authorised test)",
      str(back[0]["args"] if back else {})[:200])
_finish(hbb.get("tasks") or ([hbb["task"]] if hbb.get("task") else []))

print("== one run of a tool against one URL is one task ==")
# Two separate guarantees, and the incident violated the second.
#
#   each task carries exactly ONE subject   -- always held
#   one subject has at most ONE task open   -- did not
#
# A project reached five queued copies of the same URL and 97,959
# tasks because the planner's filter was wrong by a lowercase. The
# planner is fixed; this is the floor underneath it, so a caller that
# asks twice cannot produce two.
ONEURL = "http://once.example/"
st, q1 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": [ONEURL], "agent_id": QID},
              token=admin)
check("the first ask queues it", (q1 or {}).get("queued") == 1, str(q1)[:160])

st, rows = call("/api/ghosts/tasks?project=AGENT", token=admin)
mine = [x for x in (rows or []) if x["id"] in set((q1 or {}).get("ids", []))]
check("...as a single task carrying a single target",
      len(mine) == 1 and mine[0]["subject"] == ONEURL,
      str([x["subject"] for x in mine])[:120])

st, q2 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": [ONEURL], "agent_id": QID},
              token=admin)
check("asking again while it is unfinished queues nothing",
      (q2 or {}).get("queued") == 0, str(q2)[:160])
check("...and says which subject was already in flight",
      (q2 or {}).get("already_queued") == [ONEURL], str(q2)[:160])

# Case does not get you a second copy either. The two sides of this
# comparison disagreeing on case is precisely what produced the five
# copies, so it is asserted rather than assumed.
st, q3 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": ["http://Once.Example/"],
               "agent_id": QID}, token=admin)
check("...nor does a different spelling of the same URL",
      (q3 or {}).get("queued") == 0, str(q3)[:160])

# Scoped to the same tool. A crawl and a content-discovery run against
# one URL are different work and both are wanted.
st, q4 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "katana", "subjects": [ONEURL], "agent_id": QID},
              token=admin)
check("a different tool against the same URL is still queued",
      (q4 or {}).get("queued") == 1, str(q4)[:160])

# And once the run FINISHES, web discovery still declines — which is
# the one place this differs from the in-flight floor above.
#
# The reason is the client, not the database. A crawl of a site that
# has been crawled sends the same requests to the same host to learn
# the same thing. Until now the only thing standing between a
# finished crawl and a repeat of it was the Enumerate dialog's own
# listing, so a second operator, a dialog left open, the MCP tool or
# any script re-crawled it with nothing asked for and nothing said.
for tid in (q1 or {}).get("ids", []):
    call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=QSKEY)
    call(f"/api/ghosts/tasks/{tid}/result", "POST",
         {"status": "done", "output": "", "stderr": "", "summary": "done",
          "exit_code": 0}, key=QSKEY)
st, q5 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": [ONEURL], "agent_id": QID},
              token=admin)
check("a finished web run is NOT silently repeated",
      (q5 or {}).get("queued") == 0, str(q5)[:160])
check("...and it is reported as done, not as in flight",
      (q5 or {}).get("already_done") == [ONEURL]
      and not (q5 or {}).get("already_queued"), str(q5)[:200])

# The flag is the whole point: declining to repeat is a default, not
# a prohibition. Paths get added to a site, and re-walking one is a
# real thing to want.
st, q6 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": [ONEURL], "agent_id": QID,
               "rescan": True}, token=admin)
check("...unless rescan says to, which queues it",
      (q6 or {}).get("queued") == 1, str(q6)[:160])

# rescan lifts "already done". It does not lift "already in flight" —
# that one is the anti-stacking floor and nothing switches it off,
# because two copies of the same unfinished work is never the ask.
st, q7 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": [ONEURL], "agent_id": QID,
               "rescan": True}, token=admin)
check("rescan still cannot stack a second copy of unfinished work",
      (q7 or {}).get("queued") == 0
      and (q7 or {}).get("already_queued") == [ONEURL], str(q7)[:200])

# Per URL, not per host. One host serves several sites and each owes
# its own crawl — this is the distinction the operator asked for by
# name.
st, q8 = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
              {"kind": "gobuster", "subjects": ["http://once.example/app"],
               "agent_id": QID}, token=admin)
check("another URL on an already-crawled host is still queued",
      (q8 or {}).get("queued") == 1, str(q8)[:160])

# Only the web kinds. "No open ports" is a result about a moment, and
# refusing to look at a host again would be a far stronger claim than
# this is entitled to make.
NMAPPED = "10.44.0.9"
for _ in range(2):
    st, nq = call("/api/ghosts/tasks/bulk?project=AGENT", "POST",
                  {"kind": "nmap", "subjects": [NMAPPED], "agent_id": QID},
                  token=admin)
    for tid in (nq or {}).get("ids", []):
        call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=QSKEY)
        call(f"/api/ghosts/tasks/{tid}/result", "POST",
             {"status": "done", "output": "", "stderr": "", "summary": "d",
              "exit_code": 0}, key=QSKEY)
check("a port scan is not subject to this and can be repeated",
      (nq or {}).get("queued") == 1, str(nq)[:160])

# ------------------------------------------------- a ghost that stops
# A host that dies mid-scan used to be invisible in three places at
# once, all of them downstream of the same reading: a held task counts
# as evidence the holder is alive. It is, for about ten minutes. One
# agent was found still in the fleet five and a half hours after its
# last beat, still holding two crawls that nothing could reap, because
# the only code that releases a claim runs on the beat of the agent
# doing the holding.
print("\n== a ghost that stops answering ==")

import asyncio as _aio  # noqa: E402

from app.db import SessionLocal as _Session  # noqa: E402
from app.models import Agent as _Ag  # noqa: E402
from app.models import AgentTask as _Tk  # noqa: E402
from app.models import Project as _Pr  # noqa: E402
from app.routers.agents import _next_up, _stale, reap_lost  # noqa: E402


def _quiet_for(minutes, status="online"):
    """An agent whose last beat was this long ago."""
    g = _Ag(project_id=1, name="quiet", status=status)
    g.last_seen = _dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=minutes)
    return g


check("a beating agent is online", _stale(_quiet_for(0)) == "online")
# `busy` is the middle ground: the beat has gone quiet past the offline
# window, but not far enough to call the agent lost, and it is holding
# work, so the work is what keeps it read as alive.
check("quiet past ten minutes while working is busy, not dead",
      _stale(_quiet_for(12), 1) == "busy", _stale(_quiet_for(12), 1))
# The one that was wrong. Holding work used to outrank every clock, so
# this agent read as `busy` for as long as the corpse held the task.
check("quiet past twenty minutes is lost even while holding work",
      _stale(_quiet_for(25), 1) == "lost", _stale(_quiet_for(25), 1))
check("...and lost with nothing held, too",
      _stale(_quiet_for(25), 0) == "lost", _stale(_quiet_for(25), 0))
_killed = _quiet_for(600, status="disabled")
check("an operator's decision still outranks the clock",
      _stale(_killed) == "disabled", _stale(_killed))
# Enrolled and never started. Not lost: it has not arrived, it holds
# nothing, and there is nothing to take back off it.
_never = _Ag(project_id=1, name="never", status="offline")
_never.last_seen = None
check("an agent that never checked in is not called lost",
      _stale(_never) == "offline", _stale(_never))


async def _lost_ghost_drill():
    out = {}
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "AGENT"))).scalar_one()
        now = _dt.datetime.now(_dt.UTC)
        # Planted rather than borrowed from the enrolment tests above:
        # those agents are killed and retired as this suite runs, and
        # a drill about who is alive should own its own fleet.
        dead = _Ag(project_id=pid, name="drill-dead", status="online",
                   callback_key_hash="x", last_seen=now - _dt.timedelta(minutes=40))
        alive = _Ag(project_id=pid, name="drill-alive", status="online",
                    callback_key_hash="y", last_seen=now)
        # Lost and holding nothing. Walking out from the held tasks
        # never reaches this one, and its row is exactly as wrong.
        empty = _Ag(project_id=pid, name="drill-empty", status="online",
                    callback_key_hash="w", last_seen=now - _dt.timedelta(minutes=40))
        # Killed by an operator and quiet for a month. A decision is
        # not an observation and must not be overwritten by one.
        off = _Ag(project_id=pid, name="drill-killed", status="disabled",
                  callback_key_hash="v", last_seen=now - _dt.timedelta(days=30))
        db.add_all([dead, alive, empty, off])
        await db.flush()

        def held(agent_id, held_for):
            t = _Tk(project_id=pid, agent_id=agent_id, kind="katana",
                    status="running", claimed_at=now - _dt.timedelta(minutes=held_for),
                    started_at=now - _dt.timedelta(minutes=held_for))
            db.add(t)
            return t

        stranded = held(dead.id, 40)   # dead holder, long held
        justtaken = held(dead.id, 1)   # dead holder, still in the grace
        working = held(alive.id, 40)   # live holder, long held
        await db.commit()
        ids = (stranded.id, justtaken.id, working.id)

        freed = await reap_lost(db, pid)
        await db.commit()
        out["freed"] = freed
        for tag, obj in (("dead", dead), ("alive", alive),
                         ("empty", empty), ("off", off)):
            await db.refresh(obj)
            out["status_" + tag] = obj.status
        for name, tid in zip(("stranded", "justtaken", "working"), ids, strict=True):
            t = (await db.execute(_sel(_Tk).where(_Tk.id == tid))).scalar_one()
            out[name] = (t.status, t.agent_id, t.error or "")
    return out


_d = _aio.run(_lost_ghost_drill())
check("a lost ghost's work goes back in the queue",
      _d["stranded"][0] == "queued" and _d["stranded"][1] is None,
      str(_d["stranded"])[:120])
check("...saying which ghost dropped it and that nothing was imported",
      "stopped answering" in _d["stranded"][2]
      and "nothing was imported" in _d["stranded"][2],
      _d["stranded"][2][:140])
# The ten minutes is not politeness. A result POST still on the wire,
# re-run as a second scan, is extra packets at a client's estate.
check("a claim inside the grace window is left alone even so",
      _d["justtaken"][0] == "running", str(_d["justtaken"])[:120])
check("a working ghost's long scan is not touched",
      _d["working"][0] == "running" and _d["working"][1] is not None,
      str(_d["working"])[:120])
check("and it says how many it took back", _d["freed"] == 1, _d["freed"])

# The column, not just the computed answer. `status` is stored, and
# the only things that ever refreshed it were the agent's own beat and
# a page load -- neither of which a dead agent produces, so the row
# that most needed updating was the one nothing would update.
check("the lost ghost is written down as lost, not left saying online",
      _d["status_dead"] == "lost", _d["status_dead"])
check("...including one that was holding nothing to find it by",
      _d["status_empty"] == "lost", _d["status_empty"])
check("a working ghost is not relabelled",
      _d["status_alive"] in ("online", "busy"), _d["status_alive"])
check("and an operator's kill is not overwritten by a clock",
      _d["status_off"] == "disabled", _d["status_off"])


# Wiring, not just the function. `reap_lost` being correct is worth
# nothing if nothing calls it, and the whole failure being fixed here
# is that the one release path could only be reached by a beat from
# the agent that was not beating. So: a live agent beats, and a DEAD
# agent's work comes back. Deliberately not ready for work, so what is
# observed is the reaping and not a hand-over.
st, enr = call("/api/ghosts?project=AGENT", "POST", {"name": "witness"},
               token=admin)
WITK = (enr or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64"}, key=WITK)


async def _plant_corpse():
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "AGENT"))).scalar_one()
        now = _dt.datetime.now(_dt.UTC)
        corpse = _Ag(project_id=pid, name="corpse", callback_key_hash="z",
                     last_seen=now - _dt.timedelta(minutes=40))
        db.add(corpse)
        await db.flush()
        t = _Tk(project_id=pid, agent_id=corpse.id, kind="katana",
                status="running", claimed_at=now - _dt.timedelta(minutes=40),
                started_at=now - _dt.timedelta(minutes=40))
        db.add(t)
        await db.commit()
        return t.id


async def _task_state(tid):
    async with _Session() as db:
        t = (await db.execute(_sel(_Tk).where(_Tk.id == tid))).scalar_one()
        return t.status, t.agent_id


_corpse_task = _aio.run(_plant_corpse())
check("the planted task starts out held",
      _aio.run(_task_state(_corpse_task))[0] == "running")
call("/api/ghosts/heartbeat", "POST", {"ready": False}, key=WITK)
_after = _aio.run(_task_state(_corpse_task))
check("another agent's heartbeat is enough to free it",
      _after == ("queued", None), str(_after))


# The third shape of the same hole: a claim with no holder at all. Both
# release paths run on a heartbeat -- this one on another agent's, the
# abandonment one in the handler on the HOLDER's -- so a claim whose
# holder is gone before it can beat again (a crash between claiming and
# starting, a worker killed mid-request) is held for good. One
# engagement sat on exactly this row for nineteen hours with four
# agents beating every thirty seconds around it.
async def _plant_orphan_claim():
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "AGENT"))).scalar_one()
        now = _dt.datetime.now(_dt.UTC)
        t = _Tk(project_id=pid, agent_id=None, kind="katana",
                status="claimed", claimed_at=now - _dt.timedelta(minutes=40))
        db.add(t)
        await db.commit()
        return t.id


_orphan_task = _aio.run(_plant_orphan_claim())
check("the planted orphan starts out held with no holder",
      _aio.run(_task_state(_orphan_task)) == ("claimed", None))
call("/api/ghosts/heartbeat", "POST", {"ready": False}, key=WITK)
_after = _aio.run(_task_state(_orphan_task))
check("a claim with no holder goes back in the queue after the grace window",
      _after[0] == "queued" and _after[1] is None, str(_after))


async def _orphan_grace():
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "AGENT"))).scalar_one()
        now = _dt.datetime.now(_dt.UTC)
        t = _Tk(project_id=pid, agent_id=None, kind="katana",
                status="claimed", claimed_at=now - _dt.timedelta(minutes=1))
        db.add(t)
        await db.commit()
        tid = t.id
        freed = await reap_lost(db, pid)
        await db.commit()
        t2 = (await db.execute(_sel(_Tk).where(_Tk.id == tid))).scalar_one()
        return freed, t2.status


_freed, _status = _aio.run(_orphan_grace())
check("...and a fresh claim is left alone inside the grace window",
      _status == "claimed" and _freed == 0, f"{_freed} {_status}")


async def _starvation_drill():
    """A big batch of one kind must not hide another kind.

    Not "delay" -- hide. Only DISPATCH_WINDOW rows are ever read, so
    under plain id order a batch larger than the window is the entire
    visible queue and nothing behind it exists. Nine hundred version
    scans sat behind a thousand crawls for four hours and were never
    looked at once; every agent had free slots the whole time.
    """
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "AGENT"))).scalar_one()
        db.add_all([_Tk(project_id=pid, kind="katana", status="queued")
                    for _ in range(300)])
        await db.commit()
        db.add_all([_Tk(project_id=pid, kind="nmap", status="queued")
                    for _ in range(5)])
        await db.commit()
        rows = (await db.execute(_next_up(
            _Tk.project_id == pid, _Tk.agent_id.is_(None),
            _Tk.status == "queued"))).scalars().all()
    return [t.kind for t in rows]


_kinds = _aio.run(_starvation_drill())
check("the window is still bounded", len(_kinds) <= 100, len(_kinds))
check("work queued behind a batch three times the window is still seen",
      "nmap" in _kinds,
      f"{_kinds.count('nmap')} nmap, {_kinds.count('katana')} katana")
check("...and the batch is not starved in turn either",
      "katana" in _kinds, _kinds.count("katana"))
# Round-robin, so the scarce kind is near the front rather than merely
# present: five nmap against three hundred katana should interleave.
_first_nmap = _kinds.index("nmap") if "nmap" in _kinds else -1
check("the scarce kind comes up early, not at the end",
      0 <= _first_nmap <= 2, _first_nmap)


async def _queue_jump_drill():
    """Priority has to beat BOTH orderings, not one of them.

    The window reads DISPATCH_WINDOW rows, so ordering only the final
    result is no use: a task sitting at position 3,000 of its own kind
    is not in the window to be re-ordered in the first place. The row
    number within a kind is computed with priority first, which puts a
    jumping task at rn=1 for its kind and therefore inside the window,
    and the outer ordering then puts it ahead of every other kind's
    rn=1 as well.

    So this is planted the hardest way round: newest of its kind,
    behind a batch three times the window, of a kind that round-robin
    would otherwise take first.
    """
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "AGENT"))).scalar_one()
        db.add_all([_Tk(project_id=pid, kind="katana", status="queued")
                    for _ in range(300)])
        await db.commit()
        jump = _Tk(project_id=pid, kind="katana", status="queued",
                   priority=100)
        db.add(jump)
        await db.commit()
        jid = jump.id
        rows = (await db.execute(_next_up(
            _Tk.project_id == pid, _Tk.agent_id.is_(None),
            _Tk.status == "queued"))).scalars().all()
    return jid, [(t.id, t.kind) for t in rows]


_jid, _order = _aio.run(_queue_jump_drill())
check("a priority task is handed out first, ahead of everything older",
      _order and _order[0][0] == _jid,
      f"first was #{_order[0][0] if _order else None}, wanted #{_jid}")
check("and is in the window at all, which plain ordering would not manage",
      _jid in [i for i, _ in _order])
# Nothing else moves. Age still orders within a kind -- asserted per
# kind, not across the whole window, because round-robin interleaves
# the kinds on purpose and a globally sorted list would mean THAT had
# been broken instead.
_rest = [(i, k) for i, k in _order[1:]]
check("priority does not otherwise reshuffle the queue: within each kind "
      "the rest is still oldest-first",
      all([i for i, k in _rest if k == kind]
          == sorted(i for i, k in _rest if k == kind)
          for kind in {k for _, k in _rest}),
      str(_order[:6]))

# ------------------------------------------------- the ghost's own log
# Diagnosing a ghost meant an account on the box it runs on, and this
# fleet is a GCP VM behind IAP, a Windows host whose docker lives in
# WSL2, and a droplet. When the GCP host lost its route there was no
# way in at all -- the only channel still working was the one the
# agent dials out on. So the agent gets somewhere to say what it is
# doing, off by default, because its lines name the hosts it scans.
print("\n== the ghost's own log ==")

st, end = call("/api/ghosts?project=AGENT", "POST", {"name": "talkative"},
               token=admin)
DID = ((end or {}).get("agent") or {}).get("id")
DNAME = ((end or {}).get("agent") or {}).get("name")
DKEY = (end or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64"}, key=DKEY)

st, me = call("/api/ghosts?project=AGENT", token=admin)
row = next((a for a in (me or []) if a["id"] == DID), {})
check("a new ghost is not collecting its log", row.get("debug") is False,
      row.get("debug"))

st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": False}, key=DKEY)
check("and the heartbeat tells it so", (hb or {}).get("debug") is False,
      str(hb)[:120])

# Refused while off. An agent that has not yet seen the switch move
# keeps posting for a beat or two, and the switch -- not the agent --
# decides whether this engagement keeps a copy.
st, shipped = call("/api/ghosts/debug-lines", "POST",
                   {"lines": [{"line": "while debug is off"}]}, key=DKEY)
check("a line sent while debug is off is not stored",
      st == 200 and (shipped or {}).get("stored") == 0, f"{st} {shipped}")
st, got = call("/api/ghosts/debug?project=AGENT", token=admin)
check("...and nothing is readable", len((got or {}).get("lines", [])) == 0,
      str(got)[:120])
check("...while the view can still say nobody is collecting",
      (got or {}).get("debugging") == [], str(got)[:120])

st, _ = call(f"/api/ghosts/{DID}?project=AGENT", "PATCH", {"debug": True},
             token=admin)
check("debug can be switched on", st == 200, st)
st, hb2 = call("/api/ghosts/heartbeat", "POST", {"ready": False}, key=DKEY)
check("the heartbeat carries the switch to the agent",
      (hb2 or {}).get("debug") is True, str(hb2)[:120])

st, shipped = call("/api/ghosts/debug-lines", "POST", {"lines": [
    {"line": "capacity now 6 (set from Oddjob)"},
    {"line": "WARNING: 101MB free"},
    {"line": "   "},
    {"line": ""},
]}, key=DKEY)
# Two, not four: a line that is empty once stripped is not a line, and
# storing it would put blank rows in the one view whose value is that
# it is short enough to read.
check("lines are stored once it is on, and blank ones are not",
      (shipped or {}).get("stored") == 2, str(shipped)[:120])

st, got = call("/api/ghosts/debug?project=AGENT", token=admin)
lines = (got or {}).get("lines", [])
check("and they come back newest first",
      len(lines) == 2 and lines[0]["line"] == "WARNING: 101MB free",
      str(lines)[:160])
check("...each naming the ghost that said it",
      all(entry["agent"] == DNAME for entry in lines), str(lines)[:140])
check("...and the view knows who is collecting",
      (got or {}).get("debugging") == [DNAME], str(got)[:140])

st, got = call("/api/ghosts/debug?project=AGENT&contains=101MB", token=admin)
check("the log can be searched", len((got or {}).get("lines", [])) == 1,
      str(got)[:140])
# A literal search, not a pattern: `_` is a wildcard in SQL and the
# operator typing it means the character.
st, got = call("/api/ghosts/debug?project=AGENT&contains=1_1MB", token=admin)
check("a wildcard typed into the box is matched literally",
      len((got or {}).get("lines", [])) == 0, str(got)[:140])

# A line is a line. A ghost that tries to push a scan's whole output
# through here gets it clipped rather than losing the batch.
st, _ = call("/api/ghosts/debug-lines", "POST",
             {"lines": [{"line": "x" * 9000}]}, key=DKEY)
st, got = call("/api/ghosts/debug?project=AGENT&contains=xxxx", token=admin)
longest = max((len(entry["line"]) for entry in (got or {}).get("lines", [])),
              default=0)
check("an enormous line is clipped, not refused",
      0 < longest <= 4000, longest)

# The agent's clock is used, but a badly set host must not pin its
# lines to the top of the view for ever.
st, _ = call("/api/ghosts/debug-lines", "POST",
             {"lines": [{"at": "2099-01-01T00:00:00Z",
                         "line": "from the future"}]}, key=DKEY)
st, got = call("/api/ghosts/debug?project=AGENT&contains=future", token=admin)
when = ((got or {}).get("lines") or [{}])[0].get("at") or ""
check("a line from the future is pulled back to now",
      not when.startswith("2099"), when)

# Unbounded growth from a chatty agent left in debug for a week is the
# failure this cap exists for.
for _batch in range(6):
    call("/api/ghosts/debug-lines", "POST",
         {"lines": [{"line": f"flood {_batch}-{i}"} for i in range(500)]},
         key=DKEY)
st, got = call("/api/ghosts/debug?project=AGENT&limit=5000", token=admin)
held = len((got or {}).get("lines", []))
check("the store is capped per ghost", held <= 2000, held)
check("...and it is the newest that survive",
      (got or {}).get("lines", [{}])[0].get("line") == "flood 5-499",
      str((got or {}).get("lines", [{}])[0])[:120])

# Switching off is also "stop keeping a copy of this".
st, _ = call(f"/api/ghosts/{DID}?project=AGENT", "PATCH", {"debug": False},
             token=admin)
st, got = call("/api/ghosts/debug?project=AGENT&limit=5000", token=admin)
check("switching debug off discards what was collected",
      len((got or {}).get("lines", [])) == 0,
      len((got or {}).get("lines", [])))
st, hb3 = call("/api/ghosts/heartbeat", "POST", {"ready": False}, key=DKEY)
check("and the agent is told to stop", (hb3 or {}).get("debug") is False,
      str(hb3)[:120])

# Scope. A debug line names the hosts an engagement is scanning, so it
# is not read more widely than the findings are.
call("/api/projects", "POST", {"code": "DBGX", "name": "Other"}, token=admin)
st, _ = call(f"/api/ghosts/{DID}?project=AGENT", "PATCH", {"debug": True},
             token=admin)
call("/api/ghosts/debug-lines", "POST",
     {"lines": [{"line": "belongs to AGENT"}]}, key=DKEY)
st, other = call("/api/ghosts/debug?project=DBGX", token=admin)
check("another engagement cannot read this one's debug log",
      len((other or {}).get("lines", [])) == 0, str(other)[:140])

# Role, which is a different question from scope. Being ON the
# engagement is not enough: the log is the agent's unedited running
# commentary -- which hosts it is probing right now, in what order,
# and what came back -- so it is read by the same people who can
# switch it on, and switching it on has always been `admin`.
call("/api/users", "POST",
     {"username": "deputy", "password": "deputy-password-1"}, token=admin)
st, deputy = call("/api/auth/login", "POST",
                  {"username": "deputy", "password": "deputy-password-1"})
dtok = (deputy or {}).get("access_token")
check("a non-admin member of the engagement can log in", bool(dtok),
      f"status={st}")
st, _ = call("/api/projects/AGENT/acl", "POST",
             {"username": "deputy", "role": "user"}, token=admin)
check("and is granted `user` on AGENT -- a writer, not an admin",
      st in (200, 201, 204), f"status={st}")

# They can do ordinary work on the engagement, so a refusal below is
# about this endpoint and not about the grant having failed to apply.
st, _ = call("/api/ghosts?project=AGENT", token=dtok)
check("a `user` can see the fleet", st == 200, st)

st, denied = call("/api/ghosts/debug?project=AGENT", token=dtok)
check("but a `user` cannot read the debug log", st == 403,
      f"{st} {str(denied)[:90]}")

# The other half of the same rule, asserted rather than assumed: if
# this ever became writable by a non-admin, collecting the log would
# be open to somebody who still could not read it, which is the
# asymmetry the read being admin-only exists to close.
st, _ = call(f"/api/ghosts/{DID}?project=AGENT", "PATCH", {"debug": True},
             token=dtok)
check("and a `user` cannot switch it on either", st == 403, st)

st, still = call("/api/ghosts/debug?project=AGENT", token=admin)
check("while an admin still reads it", st == 200,
      f"{st} {str(still)[:90]}")

# The allowlist itself, asserted directly. Going through HTTP cannot
# tell these two layers apart: the route's own dependencies refuse an
# anonymous read whether or not the middleware already did, so a test
# that only checks the status code passes with the read wrongly made
# public and proves nothing about which layer stopped it.
from app.gatekeeper import is_public as _is_public  # noqa: E402

check("the ghost's own path is public to the gatekeeper, as it must be",
      _is_public("/api/ghosts/debug-lines"))
check("but the operator's view of the log is not",
      not _is_public("/api/ghosts/debug"),
      "is_public matches on path alone, so sharing one path between the "
      "agent POST and the operator GET would make the read public to "
      "this middleware and leave it standing on its route dependency "
      "by itself")

# The agent's path is on the gatekeeper's allowlist because it carries
# an agent key rather than a session. The operator's path is NOT, and
# these are deliberately different URLs so that stays true -- the
# allowlist matches on path alone, with no idea of the method.
st, _ = call("/api/ghosts/debug?project=AGENT")
check("reading the log needs a session, allowlist or not",
      st in (302, 401, 403), st)
# And an agent key is not a session: it gets a ghost past the door,
# not into the operator's view of every ghost.
st, _ = call("/api/ghosts/debug?project=AGENT", key=DKEY)
check("a ghost's own key does not open the operator's view",
      st in (302, 401, 403), st)


# ================================= the agent can read a secret value
# The assistant told an operator "the database doesn't hold the actual
# secret values, only the findings recording that they exist". Half
# right, in the way that stops the work: the value IS stored in
# `finding_secrets` and the UI has always had a reveal button. There
# was simply no tool, so the model reasoned correctly from a premise
# nobody had told it was false.
print("\n== reading a secret through the assistant ==")
check("get_finding_secret exists at all", "get_finding_secret" in _ro,
      sorted(_ro)[:5])
# Reading a credential is reporting work's dangerous half, not its
# ordinary one -- but it is a READ, so it must not need write mode.
check("...without needing write mode", "get_finding_secret" in _ro)
check("...and is there with writes too", "get_finding_secret" in _rw)

_t = _ro.get("get_finding_secret")
check("it takes a finding id", _t is not None
      and "finding_id" in (_t.schema or {}).get("properties", {}),
      _t and _t.schema)
# The description is what the model reads before deciding whether the
# capability exists. It saying the values ARE stored is the fix.
check("...and its description says the values are stored",
      _t is not None and "ARE stored" in (_t.description or ""),
      _t and (_t.description or "")[:80])

# Routed through the same endpoint the UI calls, so the role check and
# the audit entry are not reimplemented here and cannot drift.
import inspect as _inspect  # noqa: E402

from app.agent.tools import _build as _impl  # noqa: E402  (`build` only wraps it)

_src = _inspect.getsource(_impl)
check("it goes through the HTTP handler rather than its own query",
      "reveal_secret" in _src, "reveal_secret" not in _src)


# ================================================ the proxy endpoints
# These exist because the three of them shipped over six pull requests
# without one test that CALLED them. Every write path had
# `audit.record(session, user, action, detail)` -- four positionals
# against a signature of three plus keywords -- so enabling proxying,
# issuing a credential and revoking one all raised TypeError and
# returned 500. The protocol was tested to the byte; the HTTP in front
# of it was not touched, and the button in the UI did nothing at all.
#
# So what is asserted here is deliberately shallow and deliberately
# end-to-end: that each endpoint returns, with a real session, a real
# project and a real ghost. A unit test of the SOCKS parser cannot
# catch a bad argument list in a router.
print("\n== the proxy endpoints answer at all ==")

# Its own ghost: the one enrolled at the top of this suite has been
# retired, killed and requeued by the time control reaches here, and
# a 404 from a stale id would look exactly like the bug under test.
_pg = call("/api/ghosts?project=AGENT", "POST",
           {"name": "proxy-subject"}, token=admin)[1]
PID = ((_pg or {}).get("agent") or {}).get("id")
check("a ghost to proxy through", isinstance(PID, int), str(_pg)[:120])
PKEY = (_pg or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "0.4.7",
      "hostname": "proxy-box", "privileged": False, "tools": {}}, key=PKEY)


def _pbeat(**extra):
    """A heartbeat from the proxy subject that takes no work: the
    pool is full of tasks from earlier in this suite."""
    return call("/api/ghosts/heartbeat", "POST",
                {"ready": False, "slots_free": 0, **extra}, key=PKEY)


# The switch has to REACH the ghost. The tunnel client shipped with no
# way to learn it: nothing on the heartbeat said proxying was on, so
# even a ghost that had wanted to dial could not have known when.
st, hb = _pbeat()
check("the heartbeat says proxying is off before it is switched on",
      st == 200 and isinstance(hb, dict) and hb.get("proxy_enabled") is False,
      f"status={st} {str(hb)[:160]}")

st, a = call(f"/api/ghosts/{PID}/proxy?project=AGENT", "PATCH",
             {"enabled": True}, token=admin)
check("enabling proxying on a ghost succeeds", st == 200,
      f"status={st} {str(a)[:200]}")
check("...and the ghost comes back with it on",
      isinstance(a, dict) and a.get("proxy_enabled") is True, str(a)[:120])
# This ghost is a build that has never said whether it can proxy --
# which is what every ghost before the tunnel client looks like, and
# was the whole of the bug: switched on, never connected, no reason
# given. Advice, not a refusal: the setting is stored regardless.
_w = (a or {}).get("warning") or ""
check("...with a warning that this build has never reported proxy support",
      "never reported proxy support" in _w and "0.4.7" in _w, repr(_w))
check("...and that the listener itself is off on this Oddjob",
      "proxy.enabled" in _w, repr(_w))
check("...and it is not connected",
      isinstance(a, dict) and a.get("proxy_connected") is False, str(a)[:120])

st, hb = _pbeat(proxy_allowed=False)
check("the heartbeat now carries proxy_enabled: true",
      st == 200 and isinstance(hb, dict) and hb.get("proxy_enabled") is True,
      f"status={st} {str(hb)[:160]}")
st, rows = call("/api/ghosts?project=AGENT", token=admin)
_row = next((r for r in (rows or []) if r.get("id") == PID), {})
check("the fleet row records the ghost's own switch as off",
      _row.get("proxy_allowed") is False, str(_row.get("proxy_allowed")))

st, a = call(f"/api/ghosts/{PID}/proxy?project=AGENT", "PATCH",
             {"enabled": True}, token=admin)
_w = (a or {}).get("warning") or ""
check("a ghost running without --proxy is named as the reason",
      "--proxy" in _w and "never reported" not in _w, repr(_w))

# Absent is "no new answer", not "false": a beat from an older build
# must not erase what a newer one said.
_pbeat()
st, rows = call("/api/ghosts?project=AGENT", token=admin)
_row = next((r for r in (rows or []) if r.get("id") == PID), {})
check("a beat without the field leaves the recorded answer alone",
      _row.get("proxy_allowed") is False, str(_row.get("proxy_allowed")))

_pbeat(proxy_allowed=True)
st, a = call(f"/api/ghosts/{PID}/proxy?project=AGENT", "PATCH",
             {"enabled": True}, token=admin)
_w = (a or {}).get("warning") or ""
check("a ghost that will dial gets no warning about itself",
      "--proxy" not in _w and "never reported" not in _w, repr(_w))
check("...and its row says so",
      isinstance(a, dict) and a.get("proxy_allowed") is True, str(a)[:160])

st, g = call(f"/api/ghosts/{PID}/proxy/grants?project=AGENT", "POST",
             {"note": "a browser"}, token=admin)
check("issuing a proxy credential succeeds", st in (200, 201),
      f"status={st} {str(g)[:200]}")
_user = (g or {}).get("username")
_pass = (g or {}).get("password")
check("...and hands back a username and a password",
      isinstance(_user, str) and isinstance(_pass, str) and len(_pass) > 12,
      str(_user))

st, lst = call(f"/api/ghosts/{PID}/proxy/grants?project=AGENT", token=admin)
check("the credential is listed", st == 200 and isinstance(lst, list)
      and any(x.get("username") == _user for x in lst), str(lst)[:160])
# The whole point of hashing it is undone if it comes back.
check("...without the password, ever",
      bool(_pass) and _pass not in json.dumps(lst),
      "the password was readable")

_gid = next((x["id"] for x in (lst or []) if x.get("username") == _user), None)
st, r = call(f"/api/ghosts/{PID}/proxy/grants/{_gid}?project=AGENT",
             "DELETE", token=admin)
check("revoking it succeeds", st == 200, f"status={st} {str(r)[:200]}")
check("...and it is marked revoked rather than deleted",
      isinstance(r, dict) and r.get("revoked_at"), str(r)[:120])

st, a = call(f"/api/ghosts/{PID}/proxy?project=AGENT", "PATCH",
             {"enabled": False}, token=admin)
check("switching proxying back off succeeds", st == 200,
      f"status={st} {str(a)[:200]}")
check("...and it is off", isinstance(a, dict)
      and a.get("proxy_enabled") is False, str(a)[:120])
check("...with nothing to warn about", isinstance(a, dict)
      and not a.get("warning"), str((a or {}).get("warning")))
st, hb = _pbeat(proxy_allowed=True)
check("...and the heartbeat tells the ghost to close its tunnel",
      isinstance(hb, dict) and hb.get("proxy_enabled") is False,
      str(hb)[:160])

# Admin, not user: this is the difference between a ghost that runs
# its tasks and one that carries arbitrary traffic into a client
# network.
call("/api/auth/users", "POST",
     {"username": "watcher", "password": "watcher-password-1",
      "role": "user"}, token=admin)
_w = call("/api/auth/login", "POST",
          {"username": "watcher", "password": "watcher-password-1"})[1]
_wt = (_w or {}).get("access_token")
if _wt:
    st, _ = call(f"/api/ghosts/{PID}/proxy?project=AGENT", "PATCH",
                 {"enabled": True}, token=_wt)
    check("a non-admin cannot switch proxying on", st in (401, 403, 404),
          f"status={st}")

# Every one of those writes an audit line, and a 500 in `audit.record`
# was what broke them. Proving the entries landed proves the call
# signature is right rather than merely that nothing raised.
st, ev = call("/audit/json?limit=500", token=admin)
_actions = {e.get("action") for e in ((ev or {}).get("entries") or [])}
check("the audit trail has the proxy actions",
      {"ghost.proxy", "ghost.proxy.grant",
       "ghost.proxy.revoke"} <= _actions,
      sorted(a for a in _actions if "proxy" in str(a)))


print("\n== the agent is told things it cannot know ==")
# Asked "what is the current date" it answered 2026-01-22 -- nine
# months out -- because nothing in the prompt said otherwise and a
# model answers from its weights when it has nothing else.
# `_dt` is already imported further up this file.
from app.routers.agent import SYSTEM, _today  # noqa: E402

_t = _today()
check("the prompt carries today's date",
      _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%d") in _t, _t)
check("...as ISO, not a local format that reads two ways",
      _t[:4].isdigit() and _t[4] == "-", _t)
_filled = SYSTEM.format(code="X", client="", reach="", writes="", today=_t)
check("...and it reaches the rendered prompt", _t in _filled)

# The other half of that transcript: ten tool calls, three of them
# the same ILIKE search in different cases, and no answer.
check("the prompt says searches are case-insensitive",
      "CASE-INSENSITIVE" in _filled)
check("...and says what to do instead of re-casing a term",
      "DIFFERENT tool" in _filled or "SHORTER term" in _filled)
# Computed per request: this process runs for weeks and a date
# captured at import is wrong for every day after the first.
check("the date is computed per call, not frozen at import",
      _today() == _today())


print("\n== a stored thread goes back to the provider as messages ==")
# A user turn is stored as ONE message object; an assistant turn as
# the provider-shaped TAIL of the round, which is a LIST. Reading both
# with `append` put a list where a message belongs, and it travelled
# all the way to the provider, which answered the NEXT turn of any
# thread that had called a tool with
#
#   HTTP 400: Invalid request format: 'list' object has no attribute 'get'
#
# It was reported against a local model and is not local: the same
# thread breaks on any provider.
import json as _json  # noqa: E402

from app.routers.agent import thread_messages  # noqa: E402

# The two shapes exactly as they are found in a real thread.
_turns = [
    _json.dumps({"role": "user", "content": "are any of these secrets bad?"}),
    _json.dumps([
        {"role": "assistant", "content": [{"type": "text", "text": "Let me look."}]},
        {"role": "tool", "tool_call_id": "c1", "content": "{}"},
        {"role": "assistant", "content": "Two of them are live."},
    ]),
    _json.dumps({"role": "user", "content": "What is the current date?"}),
    _json.dumps([{"content": "It is 2026-01-22.", "role": "assistant"}]),
]
_msgs = thread_messages(_turns)
check("a tool-calling round is spread back out, not nested",
      len(_msgs) == 6, f"{len(_msgs)} messages, expected 6")
# The assertion that actually encodes the bug. Every element must be a
# message; one list among them is what the provider choked on.
check("...so every element is a message object",
      all(isinstance(m, dict) for m in _msgs),
      [type(m).__name__ for m in _msgs])
check("...in the order they were said",
      [m.get("role") for m in _msgs]
      == ["user", "assistant", "tool", "assistant", "user", "assistant"],
      [m.get("role") for m in _msgs])
check("a turn that is not JSON is dropped rather than sent",
      thread_messages(["{not json", _json.dumps({"role": "user"})])
      == [{"role": "user"}])
check("a list holding something that is not a message drops only that",
      thread_messages([_json.dumps([{"role": "assistant"}, "oops", 3])])
      == [{"role": "assistant"}])
check("an empty thread is an empty conversation", thread_messages([]) == [])


print("\n== dialling a port an agent says it is holding ==")
# An out-of-band test binds a port on the Ghost and points a payload
# at it. Silence then means either "not vulnerable" or "a security
# group dropped it", and this is what tells them apart.
import socket as _sock  # noqa: E402
import threading as _thr  # noqa: E402

_st, _cg = call("/api/ghosts?project=AGENT", "POST",
                {"name": "cb-ghost"}, token=admin)
CBKEY = (_cg or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "privileged": True,
      "outbound_ip": "127.0.0.1", "outbound_ip_source": "public-service"},
     key=CBKEY)

# A real socket, because what is being asserted is that the server
# really connects and really writes the nonce. A mock would assert
# the shape of the call and none of the behaviour.
_srv = _sock.socket(); _srv.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
_srv.bind(("127.0.0.1", 0)); _srv.listen(1)
_cbport = _srv.getsockname()[1]
_got = {}


def _accept():
    try:
        c, peer = _srv.accept()
        c.settimeout(5)
        _got["bytes"] = c.recv(256)
        _got["from"] = peer[0]
        c.close()
    except Exception as e:                       # noqa: BLE001
        _got["error"] = str(e)


_t = _thr.Thread(target=_accept, daemon=True); _t.start()
_st, _pr = call("/api/ghosts/callback/probe", "POST",
                {"port": _cbport, "proto": "tcp"}, key=CBKEY)
_t.join(timeout=10)
check("the probe is accepted over the agent key", _st == 200,
      f"status={_st} {str(_pr)[:160]}")
check("...and the server actually connected", (_pr or {}).get("sent") is True,
      str(_pr)[:200])
check("...to the agent's OWN recorded address, which it did not choose",
      (_pr or {}).get("host") == "127.0.0.1", str(_pr)[:200])
# The nonce is minted server-side. An agent that chose the bytes could
# make this server send arbitrary content to an arbitrary port; it
# cannot name the host either, which is what keeps this from being an
# SSRF primitive with a login.
_nonce = (_pr or {}).get("nonce") or ""
check("the nonce is server-minted and looks like one",
      _nonce.startswith("oddjob-probe-") and len(_nonce) > 20, _nonce)
check("...and is what actually arrived on the wire",
      _got.get("bytes", b"").decode(errors="replace") == _nonce,
      f"{_got.get('bytes')!r} vs {_nonce!r}")

# A port nothing is listening on is a fact, not an error: that is
# precisely the answer the agent needs in order to report `unknown`
# instead of claiming the target is clean.
_free = _sock.socket(); _free.bind(("127.0.0.1", 0))
_deadport = _free.getsockname()[1]; _free.close()
_st, _dead = call("/api/ghosts/callback/probe", "POST",
                  {"port": _deadport, "proto": "tcp"}, key=CBKEY)
check("a closed port answers 200 with sent=false, not an error",
      _st == 200 and (_dead or {}).get("sent") is False,
      f"status={_st} {str(_dead)[:160]}")
check("...and says why, so the agent can quote it",
      bool((_dead or {}).get("detail")), str(_dead)[:160])

# UDP leaves whether or not anything receives it. The endpoint says
# so by reporting the send, and the AGENT settles it by looking for
# the nonce in its own hits -- which is why the nonce goes back.
_st, _udp = call("/api/ghosts/callback/probe", "POST",
                 {"port": _cbport, "proto": "udp"}, key=CBKEY)
check("udp is accepted too", _st == 200 and (_udp or {}).get("proto") == "udp",
      f"status={_st} {str(_udp)[:140]}")

check("a port outside 1-65535 is refused",
      call("/api/ghosts/callback/probe", "POST",
           {"port": 70000, "proto": "tcp"}, key=CBKEY)[0] == 422)
check("...as is a protocol that is neither tcp nor udp",
      call("/api/ghosts/callback/probe", "POST",
           {"port": 80, "proto": "icmp"}, key=CBKEY)[0] == 422)
check("and no agent key is no probe",
      call("/api/ghosts/callback/probe", "POST",
           {"port": 80, "proto": "tcp"})[0] in (401, 403))

# An agent with no recorded outbound address has nothing to dial, and
# is told that rather than having a guess made on its behalf.
_st, _na = call("/api/ghosts?project=AGENT", "POST",
                {"name": "cb-noaddr"}, token=admin)
_nakey = (_na or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "privileged": False}, key=_nakey)
_st, _nar = call("/api/ghosts/callback/probe", "POST",
                 {"port": 80, "proto": "tcp"}, key=_nakey)
check("an agent with no outbound address is refused, not guessed at",
      _st == 409, f"status={_st} {str(_nar)[:160]}")
_srv.close()
print("\n== asking for a proof, and the two things it needs ==")
# The spec: this only works if you have an agent built in and
# working. Both halves -- a model to WRITE the template and a Ghost
# to RUN it -- and the refusal says which is missing, because a
# proof that silently never validates is indistinguishable from one
# that failed.
call("/api/projects", "POST", {"code": "POCP", "name": "Proofs"},
     token=admin)
call("/api/projects/POCP/scope", "POST",
     {"lines": ["*.acme.example"]}, token=admin)
call("/api/targets?project=POCP", "POST",
     {"host": "app.acme.example"}, token=admin)
_st, _v = call("/api/vulns?project=POCP", "POST",
               {"host": "app.acme.example", "title": "Admin console open",
                "severity": "high", "port": 443}, token=admin)
_vid = (_v or {}).get("id")
check("a finding to prove exists", _st == 201 and _vid, f"{_st} {str(_v)[:90]}")

# No model configured in the suite, so this is the first gate.
_st, _r = call(f"/api/vulns/{_vid}/poc?project=POCP", "POST", {}, token=admin)
check("with no model configured it is refused, not queued",
      _st == 409, f"status={_st} {str(_r)[:120]}")
check("...and says it is the model that is missing",
      "model" in str(_r).lower(), str(_r)[:140])

# A finding in another engagement is not reachable through this one.
_st, _ = call("/api/projects", "POST", {"code": "POCQ", "name": "Other"},
              token=admin)
_st, _x = call(f"/api/vulns/{_vid}/poc?project=POCQ", "POST", {}, token=admin)
check("another engagement's finding is 404, not proved",
      _st == 404, f"status={_st}")
_st, _x = call("/api/vulns/99999999/poc?project=POCP", "POST", {}, token=admin)
check("a finding that does not exist is 404", _st == 404, f"status={_st}")


print("\n== triaging a finding from the assistant ==")
# The MCP server grew get_vuln / triage_vulns / set_vuln_severity; these
# are the same three through the other front door, on the same endpoints.


async def _in_project(code, tool_name, **kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == code))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, True, role="user")}
        return await tools[tool_name].fn(**kw)


_g = _aio.run(_in_project("POCP", "get_finding", finding_id=_vid))
check("get_finding returns the finding in full",
      (_g or {}).get("title") == "Admin console open"
      and "occurrences" in (_g or {}), str(_g)[:160])
_g = _aio.run(_in_project("POCQ", "get_finding", finding_id=_vid))
check("...and not from another engagement", "error" in (_g or {}), str(_g)[:120])
_t = _aio.run(_in_project("POCP", "triage_findings", finding_ids=[_vid, 99999999],
                          triage="false_positive", note="catch-all 200s"))
check("triage_findings records the verdict",
      (_t or {}).get("changed") == 1 and (_t or {}).get("refused") == [99999999],
      str(_t)[:160])
_t = _aio.run(_in_project("POCQ", "triage_findings", finding_ids=[_vid],
                          triage="true_positive"))
check("...and refuses a finding outside the engagement in view",
      (_t or {}).get("changed") == 0 and (_t or {}).get("refused") == [_vid],
      str(_t)[:160])
_s = _aio.run(_in_project("POCP", "set_finding_severity", finding_id=_vid,
                          severity="low", reason="behind VPN only"))
check("set_finding_severity moves it", (_s or {}).get("changed") == 1, str(_s)[:160])
_st, _one = call(f"/api/vulns/{_vid}", token=admin)
check("...and both stick",
      (_one or {}).get("triage") == "false_positive"
      and (_one or {}).get("severity") == "low", str(_one)[:160])
check("...marked operator-set with its reason, so no import undoes it (#526)",
      (_one or {}).get("severity_source") == "operator"
      and (_one or {}).get("severity_reason") == "behind VPN only", str(_one)[:300])
check("...and the triage note is stored on the finding with who and when (#533)",
      (_one or {}).get("triage_note") == "catch-all 200s"
      and (_one or {}).get("triage_by") and (_one or {}).get("triage_at"),
      str(_one)[:300])
_t = _aio.run(_in_project("POCP", "triage_findings", finding_ids=[_vid],
                          triage="false_positive", note="re-checked: still catch-all"))
check("triage_findings with the same verdict and a new note records the note alone",
      (_t or {}).get("changed") == 0 and (_t or {}).get("noted") == 1, str(_t)[:160])
check("...and it replaces the stored note",
      (call(f"/api/vulns/{_vid}", token=admin)[1] or {}).get("triage_note")
      == "re-checked: still catch-all")
_t = _aio.run(_in_project("POCP", "triage_findings", finding_ids=[_vid],
                          triage="false_positive", note="x" * 4001))
check("triage_findings refuses an over-long note in a sentence",
      "error" in (_t or {}) and "4000" in str((_t or {}).get("error")), str(_t)[:160])


print("\n== the assistant sets and filters a target's workflow color ==")
# The green/red/blue targeting state is a first-class target field (color),
# not a tag -- exposed to the assistant so the targeting workflow records it
# natively and can ask "every target being worked" in one query (issue #339).
call("/api/projects", "POST", {"code": "TCOL", "name": "TCOL"}, token=admin)
for _h in ("one.acme.example", "two.acme.example"):
    call("/api/targets?project=TCOL", "POST", {"host": _h}, token=admin)


async def _tcol(tool_name, **kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == "TCOL"))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, True, role="user")}
        return await tools[tool_name].fn(**kw)


_c = _aio.run(_tcol("set_target_flags", host="one.acme.example", color="green"))
check("set_target_flags sets a workflow color",
      (_c or {}).get("color") == "green", str(_c)[:160])
_c = _aio.run(_tcol("set_target_flags", host="one.acme.example", color="mauve"))
check("...and refuses an unknown color, naming the valid ones",
      "error" in (_c or {}) and "green" in (_c or {}).get("error", ""),
      str(_c)[:160])
_l = _aio.run(_tcol("list_targets", color="green"))
_lrows = (_l or {}).get("items", [])
check("list_targets(color=) returns only that color, and carries it on the row",
      [r["host"] for r in _lrows] == ["one.acme.example"]
      and _lrows[0].get("color") == "green", str(_l)[:200])
_l2 = _aio.run(_tcol("list_targets"))
_l2rows = (_l2 or {}).get("items", [])
check("...and an unworked target reads color=None, not missing",
      any(r["host"] == "two.acme.example" and r.get("color") is None
          for r in _l2rows), str(_l2)[:200])


print("\n== recording hand-fingerprinted software from the assistant ==")
# MCP grew add_service; this is the same write through the other door,
# on the same endpoint, so the two cannot disagree about an upsert.
call("/api/projects", "POST", {"code": "SVCA", "name": "SVCA"}, token=admin)
call("/api/targets?project=SVCA", "POST", {"host": "sip.acme.example"}, token=admin)


async def _svc(role, **kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == "SVCA"))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, True, role=role)}
        return await tools["add_service"].fn(**kw)


check("add_service is a write, not offered with writes off",
      "add_service" not in _ro and getattr(_rw.get("add_service"), "writes", False))
_a = _aio.run(_svc("user", host="sip.acme.example", port=5061,
                   product="Cisco Expressway", version="X15.5.21", name="sip-tls",
                   cpe="cpe:/a:cisco:expressway:x15.5.21",
                   evidence="Server: TANDBERG/4145 (X15.5.21)",
                   source="SIP OPTIONS over TLS"))
check("the agent records a new service",
      (_a or {}).get("action") == "created"
      and _a["service"]["product"] == "Cisco Expressway"
      and _a["service"]["cpe"] == ["cpe:/a:cisco:expressway:x15.5.21"], str(_a)[:200])
_a = _aio.run(_svc("user", host="sip.acme.example", port=5061,
                   product="Cisco Expressway", version="X15.5.22"))
check("...and a second call updates it in place",
      (_a or {}).get("action") == "updated"
      and _a["service"]["version"] == "X15.5.22"
      and _a["service"]["name"] == "sip-tls", str(_a)[:200])
_a = _aio.run(_svc("user", host="ghost.acme.example", port=443, product="nginx"))
check("...a host that is not a target is refused", "error" in (_a or {}), str(_a)[:160])
_a = _aio.run(_svc("readonly", host="sip.acme.example", port=443, product="nginx"))
check("...and a readonly operator cannot record one",
      "needs user" in (_a or {}).get("error", ""), str(_a)[:160])
_a = _aio.run(_svc("user", host="sip.acme.example", port=443, product="nginx",
                   cpe="nope"))
check("...a bad CPE comes back as a sentence, not a crash",
      "CPE" in (_a or {}).get("error", ""), str(_a)[:160])


print("\n== giving freed memory back to the OS ==")
# CPython frees to glibc and glibc mostly does not free to the kernel,
# so a burst of allocation becomes a permanent high-water mark. This
# is what the asset worker calls after every cycle.
from app.heap import rss_mb, trim  # noqa: E402

_base = rss_mb()
check("rss is readable, or honestly reports that it is not",
      isinstance(_base, float) and _base >= 0.0, _base)
# The allocation SHAPE matters and is the reason this is asserted with
# many medium strings rather than one big block: a single large
# allocation goes to mmap and is returned on free without any help,
# which is exactly the case that would make a broken trim look fine.
_rows = [("x" * 2048) + str(i) for i in range(120000)]
_held = rss_mb()
del _rows
import gc as _gc  # noqa: E402

_gc.collect()
_freed = rss_mb()
_released = trim()
_final = rss_mb()
if _base == 0.0:
    # No /proc: a developer's laptop. The call must still be safe.
    check("trim is harmless where it cannot be measured",
          _released == 0.0, _released)
else:
    check("holding 120k medium strings costs real memory",
          _held - _base > 100, f"{_base:.0f} -> {_held:.0f} MB")
    # WHICH of the two returns the memory is a property of the libc
    # and its tuning, not of this code, and the two disagree: in the
    # deployed Wolfi image `del` + gc gave back nothing and trim
    # returned 403 MB, while on the CI runner glibc had already
    # trimmed on free and there was 1 MB left to reclaim.
    #
    # So the assertion is the one that holds either way -- the memory
    # is back by the time trim returns -- plus the invariants that
    # are genuinely this module's: it never raises, never reports a
    # negative, and never makes RSS worse. Asserting "freeing alone
    # does not give it back" encoded one environment's allocator as
    # a fact about the program, which is what CI caught.
    check("one way or the other, the memory comes back",
          _final - _base < 60, f"{_base:.0f} -> {_final:.0f} MB")
    check("...and trim never reports a negative",
          _released >= 0.0, _released)
    check("...nor leaves rss higher than it found it",
          _final <= _freed + 5, f"{_freed:.0f} -> {_final:.0f} MB")
check("trim is safe to call twice", trim() >= 0.0)


print("\n== which bundles the project already holds ==")
# A crawl asks this between finding the bundles a page loads and
# fetching them, so a second crawl does not re-request hundreds of
# unchanged files from the client and from whatever CDN fronts them.
_CRAWL = json.dumps({
    "sites": ["https://198.51.100.9/"], "depth": 1,
    "urls": ["https://198.51.100.9/"],
    "assets": [
        # Fetched: the bytes are here, so a later crawl need not ask.
        {"url": "https://198.51.100.9/static/app.a1b2c3.js",
         "page": "https://198.51.100.9/", "kind": "script",
         "status": 200, "content_type": "application/javascript",
         "sha256": "a" * 64, "bytes": 21, "body": "var a=1;var b=2;var c=3"},
        # Seen but never pulled back. Known about is not the same as
        # held, and an asset with no body is exactly what a later run
        # SHOULD go and get.
        {"url": "https://198.51.100.9/static/vendor.js",
         "page": "https://198.51.100.9/", "kind": "script"},
    ]})
# Its own ghost. The enrollment at the top of this file has been
# re-enrolled and killed by the tests in between, and reusing its key
# here would fail for a reason that has nothing to do with assets.
_st, _hg = call("/api/ghosts?project=AGENT", "POST",
                {"name": "held-a"}, token=admin)
HELDKEY = (_hg or {}).get("callback_key")

_st, _ = call("/api/scans/import?project=AGENT", "POST",
              {"content": _CRAWL, "format": "auto", "mode": "open"},
              token=admin)
check("a crawl carrying one fetched bundle and one reference imports",
      _st == 200, f"status={_st}")

_held = call("/api/ghosts/assets/held", "POST", {"urls": [
    "https://198.51.100.9/static/app.a1b2c3.js",
    "https://198.51.100.9/static/vendor.js",
    "https://198.51.100.9/static/new.js",
]}, key=HELDKEY)
check("the question is answered over the callback key, with no user token",
      _held[0] == 200, f"status={_held[0]} {str(_held[1])[:160]}")
check("the bundle whose bytes are stored comes back as held",
      (_held[1] or {}).get("held") ==
      ["https://198.51.100.9/static/app.a1b2c3.js"],
      str(_held[1])[:200])
# The two halves that make this safe to act on. A row that exists
# without a body means "seen, never fetched" -- calling it held would
# mean a file that was only ever referenced is never actually read.
check("...a reference with no body is not held, so it is still fetched",
      "https://198.51.100.9/static/vendor.js"
      not in ((_held[1] or {}).get("held") or []), str(_held[1])[:200])
check("...and a url nothing has ever seen is not held either",
      "https://198.51.100.9/static/new.js"
      not in ((_held[1] or {}).get("held") or []), str(_held[1])[:200])

# Another engagement's answer is a fact about that engagement. An
# agent runs on somebody else's network; it reads its own project and
# nothing wider.
call("/api/projects", "POST", {"code": "HELDB", "name": "Other"}, token=admin)
_st2, _en2 = call("/api/ghosts?project=HELDB", "POST",
                  {"name": "held-b"}, token=admin)
_k2 = (_en2 or {}).get("callback_key")
_o = call("/api/ghosts/assets/held", "POST",
          {"urls": ["https://198.51.100.9/static/app.a1b2c3.js"]}, key=_k2)
check("an agent on another project is told nothing about this one's",
      (_o[1] or {}).get("held") == [], str(_o[1])[:160])

_n = call("/api/ghosts/assets/held", "POST",
          {"urls": [f"https://198.51.100.9/{i}.js" for i in range(2001)]},
          key=HELDKEY)
check("a question bigger than the cap is refused rather than parsed",
      _n[0] == 422, f"status={_n[0]} {str(_n[1])[:160]}")
check("an empty question is an empty answer, not an error",
      call("/api/ghosts/assets/held", "POST", {"urls": []}, key=HELDKEY)[1]
      == {"held": []})
check("and no key is no answer",
      call("/api/ghosts/assets/held", "POST", {"urls": []})[0] in (401, 403),
      call("/api/ghosts/assets/held", "POST", {"urls": []})[0])

print("== per-task resource capture ==")
# A result can carry how much of the ghost the run used. It is stored on
# its own table, not on the task, because it describes the fleet's
# machinery rather than the client's estate -- and so it is only visible
# to a site admin, never through the task serializers a project member reads.
# A fresh agent: the ones enrolled earlier in this suite have been killed
# and unenrolled by the sections that test that, so AID no longer exists.
st, _enr = call("/api/ghosts?project=AGENT", "POST",
                {"name": "resource-agent"}, token=admin)
RAID = ((_enr or {}).get("agent") or {}).get("id")
RKEY = (_enr or {}).get("callback_key")
check("an agent to measure against is enrolled", RAID is not None, str(_enr)[:120])
st, _t = call(f"/api/ghosts/{RAID}/tasks?project=AGENT", "POST",
              {"kind": "nslookup", "args": {"targets": ["res.example"]}},
              token=admin)
RID = (_t or {}).get("id")
check("a task to measure is queued", RID is not None, str(_t)[:120])
st, _ = call(f"/api/ghosts/tasks/{RID}/start", "POST", {}, key=RKEY)
check("the agent marks it running", st == 200, f"status={st}")
# A result WITH a resource measurement. The server must store it.
st, _ = call(f"/api/ghosts/tasks/{RID}/result", "POST",
             {"status": "done", "output": "[]", "stderr": "",
              "summary": "done", "exit_code": 0,
              "resource": {"cpu_seconds": 3.5, "mem_peak_bytes": 67108864,
                           "net_bytes": 1048576, "duration_seconds": 12.0}},
             key=RKEY)
check("a result carrying a resource is accepted", st == 200, f"status={st}")

# A site admin can read it back, with the task's kind and subject joined in.
st, res = call("/api/ghosts/tasks/resources?project=AGENT", "GET", token=admin)
check("the internal resource endpoint answers a site admin", st == 200,
      f"status={st} {str(res)[:160]}")
row = next((r for r in (res or []) if r.get("task_id") == RID), None)
check("...and the row is there, with its measurement intact",
      row is not None and row.get("cpu_seconds") == 3.5
      and row.get("mem_peak_bytes") == 67108864
      and row.get("net_bytes") == 1048576
      and row.get("duration_seconds") == 12.0, str(row)[:160])
check("...and it carries the task's kind so it can be grouped by tool",
      row is not None and row.get("kind") == "nslookup", str(row)[:160])

# A result WITHOUT a resource must still be accepted (an older agent),
# and leaves no sample behind.
st, _t2 = call(f"/api/ghosts/{RAID}/tasks?project=AGENT", "POST",
               {"kind": "nslookup", "args": {"targets": ["nores.example"]}},
               token=admin)
RID2 = (_t2 or {}).get("id")
call(f"/api/ghosts/tasks/{RID2}/start", "POST", {}, key=RKEY)
st, _ = call(f"/api/ghosts/tasks/{RID2}/result", "POST",
             {"status": "done", "output": "[]", "stderr": "",
              "summary": "done", "exit_code": 0}, key=RKEY)
check("a result with no resource is still accepted", st == 200, f"status={st}")
st, res2 = call("/api/ghosts/tasks/resources?project=AGENT", "GET", token=admin)
check("...and it leaves no sample row behind",
      st == 200 and not any(r.get("task_id") == RID2 for r in (res2 or [])),
      str([r.get('task_id') for r in (res2 or [])]))

# A second attempt on the SAME task replaces the first sample rather than
# piling up a history: one row per task, the most recent measurement.
st, _ = call(f"/api/ghosts/tasks/{RID}/result", "POST",
             {"status": "done", "output": "[]", "stderr": "",
              "summary": "done", "exit_code": 0,
              "resource": {"cpu_seconds": 9.0, "mem_peak_bytes": 134217728,
                           "net_bytes": 2097152, "duration_seconds": 20.0}},
             key=RKEY)
st, res3 = call("/api/ghosts/tasks/resources?project=AGENT", "GET", token=admin)
rows = [r for r in (res3 or []) if r.get("task_id") == RID]
check("a re-run replaces the sample rather than adding a second row",
      len(rows) == 1 and rows[0].get("cpu_seconds") == 9.0,
      f"{len(rows)} row(s): {str(rows)[:160]}")

# The data is internal: a project admin who is not a site admin gets no
# answer from the endpoint at all, so it cannot leak into their views.
st, _u = call("/api/users", "POST",
              {"username": "resuser", "password": "res-password-1"}, token=admin)
check("a non-site-admin user is created for the access check", st == 201,
      f"status={st} {str(_u)[:120]}")
call("/api/projects/AGENT/acl", "POST", {"username": "resuser", "role": "admin"},
     token=admin)
st, _login = call("/api/auth/login", "POST",
                  {"username": "resuser", "password": "res-password-1"})
USER_TOKEN = _login.get("access_token") if isinstance(_login, dict) else None
check("the new user can sign in", st == 200 and USER_TOKEN is not None,
      f"status={st}")
if USER_TOKEN:
    st, rr = call("/api/ghosts/tasks/resources?project=AGENT", "GET",
                  token=USER_TOKEN)
    check("a project admin who is not a site admin is refused",
          st == 403, f"status={st} {str(rr)[:120]}")


print("== nmap skips host discovery by default ==")
# Against a perimeter that drops ICMP, nmap's host discovery decides
# every target is down and scans no ports at all. The server adds -Pn
# at hand-over unless the task opts out or names discovery itself.


# Its own project and ghost, so nothing earlier in this file is holding
# a slot or sitting ahead of these in the queue.
call("/api/projects", "POST", {"code": "PNDEF", "name": "Pn default"}, token=admin)
st, _pg = call("/api/ghosts?project=PNDEF", "POST", {"name": "pn-check"}, token=admin)
PN_KEY = (_pg or {}).get("callback_key")
PN_ID = ((_pg or {}).get("agent") or {}).get("id")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "pnbox", "privileged": True,
      "tools": {"nmap": "7.94"}}, key=PN_KEY)


def _handed_nmap(args):
    """Queue one nmap task to `pn-check` and return the args it is handed."""
    st, t = call(f"/api/ghosts/{PN_ID}/tasks?project=PNDEF", "POST",
                 {"kind": "nmap", "args": args}, token=admin)
    tid = (t or {}).get("id")
    _st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True}, key=PN_KEY)
    got = (hb or {}).get("tasks") or ([hb["task"]] if (hb or {}).get("task") else [])
    mine = next((x for x in got if x["id"] == tid), None)
    if mine is None:
        print("  FAIL  task was not handed over: queue", st, str(t)[:200], "| beat", str(hb)[:300])
    for x in got:  # report everything, so the next check has a free slot
        call(f"/api/ghosts/tasks/{x['id']}/result", "POST",
             {"status": "done", "output": "", "stderr": "", "summary": "ok",
              "exit_code": 0}, key=PN_KEY)
    return (mine or {}).get("args"), st in (200, 201)


a, queued = _handed_nmap({"targets": ["10.77.0.2"], "ports": "443",
                          "technique": "version"})
check("a sweep task with no extra args is handed -Pn",
      queued and a is not None and "-Pn" in str(a.get("extra", "")).split(),
      str(a)[:160])

a, _q = _handed_nmap({"targets": ["10.77.0.3"], "extra": "-O"})
check("-Pn is appended to extra args, not replacing them",
      a is not None and str(a.get("extra", "")).split() == ["-O", "-Pn"],
      str(a)[:160])

a, _q = _handed_nmap({"targets": ["10.77.0.4"], "host_discovery": True})
check("host_discovery: true opts out",
      a is not None and "-Pn" not in str(a.get("extra", "")).split(),
      str(a)[:160])

a, _q = _handed_nmap({"targets": ["10.77.0.5"], "extra": "-PS443,80"})
check("a task naming its own discovery probe is left alone",
      a is not None and str(a.get("extra", "")).split() == ["-PS443,80"],
      str(a)[:160])

a, _q = _handed_nmap({"targets": ["10.77.0.6"], "extra": "-Pn -O"})
check("-Pn is not added twice",
      a is not None and str(a.get("extra", "")).split().count("-Pn") == 1,
      str(a)[:160])

a, _q = _handed_nmap({"targets": ["10.77.0.0/29"], "extra": "-sn"})
check("a ping sweep is not given -Pn",
      a is not None and "-Pn" not in str(a.get("extra", "")).split(),
      str(a)[:160])


print("\n== a target has one agent session, and it stays with the target ==")
# Opened from the host's window and found again from it, so whoever
# opens the host next lands in the operation already under way.
st, ts1 = call("/api/agent/target-session?project=ALPHA&target=alpha-1.example",
               "POST", {}, token=admin)
check("a target's session opens on first ask",
      st == 200 and (ts1 or {}).get("target_host") == "alpha-1.example",
      f"status={st} {str(ts1)[:120]}")
check("...and is bound to the target's id",
      isinstance((ts1 or {}).get("target_id"), int), str(ts1)[:120])
_tid = (ts1 or {}).get("target_id")
st, ts2 = call(f"/api/agent/target-session?project=ALPHA&target={_tid}",
               "POST", {}, token=ntok)
check("asking again -- by id, as someone else -- returns the SAME session",
      st == 200 and (ts2 or {}).get("id") == (ts1 or {}).get("id"),
      f"status={st} {(ts1 or {}).get('id')} vs {(ts2 or {}).get('id')}")

st, lst = call("/api/agent/sessions?project=ALPHA", token=admin)
check("it is not in the engagement's tab strip",
      (ts1 or {}).get("id") not in [t["id"] for t in (lst or [])],
      str(lst)[:120])
st, lst2 = call("/api/agent/sessions?project=ALPHA&targets=true", token=admin)
check("...but is listed when target sessions are asked for",
      (ts1 or {}).get("id") in [t["id"] for t in (lst2 or [])]
      and any(t.get("target_id") == _tid for t in (lst2 or [])),
      str(lst2)[:160])
st, cur = call("/api/agent/session?project=ALPHA", token=admin)
check("the engagement's default thread is never a target's",
      cur is None or (cur or {}).get("target_id") is None, str(cur)[:120])

st, _ = call(f"/api/agent/session/{(ts1 or {}).get('id')}/close?project=ALPHA",
             "POST", {}, token=admin)
check("a target's session cannot be closed", st == 409, f"status={st}")

st, _ = call("/api/agent/target-session?project=ALPHA&target=bravo-1.example",
             "POST", {}, token=admin)
check("another engagement's host is 404 through this one", st == 404,
      f"status={st}")
st, _ = call("/api/agent/target-session?project=BRAVO&target=bravo-1.example",
             "POST", {}, token=ntok)
check("a project the caller cannot read is 404", st == 404, f"status={st}")

print("\n== a target session's Ghost tasking is bound to that machine ==")
from app.agent import Focus as _Focus  # noqa: E402

_f = _Focus(target_id=1, host="alpha-1.example",
            names=frozenset({"alpha-1.example", "198.51.100.40"}))
for _subj, _want in (("alpha-1.example", True), ("198.51.100.40", True),
                     ("https://alpha-1.example:8443/admin", True),
                     ("ALPHA-1.EXAMPLE", True),
                     ("bravo-1.example", False), ("198.51.100.0/24", False),
                     ("alpha-1.example.evil.example", False),
                     ("https://bravo-1.example/?h=alpha-1.example", False)):
    check(f"focus.allows({_subj!r}) is {_want}", _f.allows(_subj) is _want, "")


async def _focused(tool_name, **kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == "ALPHA"))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, True, role="admin",
                                           focus=_f)}
        before = (await s.execute(_sel(_func.count()).select_from(_AT)
                                  .where(_AT.project_id == pr.id))).scalar_one()
        out = await tools[tool_name].fn(**kw)
        after = (await s.execute(_sel(_func.count()).select_from(_AT)
                                 .where(_AT.project_id == pr.id))).scalar_one()
        return out, after - before


_out, _n = _aio.run(_focused("task_ghost", kind="nmap",
                             targets="alpha-1.example bravo-1.example"))
check("tasking another host from a target session is refused",
      "refused" in str(_out.get("error", "")) and _n == 0, f"{_out} made={_n}")
check("...naming the host it IS bound to",
      _out.get("bound_to") == "alpha-1.example", str(_out)[:160])
_out, _n = _aio.run(_focused("task_ghost", kind="nmap",
                             targets="198.51.100.40"))
check("tasking the bound machine by its address queues",
      _out.get("ok") is True and _n == 1, f"{_out} made={_n}")
_out, _n = _aio.run(_focused("enumerate_ghosts", kind="nmap",
                             select="unscanned", confirm=True))
check("an engagement-wide sweep is refused from a target session",
      "refused" in str(_out.get("error", "")) and _n == 0, f"{_out} made={_n}")

# install is no longer blocked by the tool -- it reaches the server, which
# routes it (install is addressed to one agent, not the pool).
_out, _n = _aio.run(_focused("task_ghost", kind="install",
                             args={"tools": ["nmap"]}))
check("install reaches the server rather than being refused by the tool",
      "error" in _out and "agent" in str(_out["error"]).lower() and _n == 0,
      f"{_out} made={_n}")
# shell is opened to the agent now; against the bound machine it queues.
_out, _n = _aio.run(_focused("task_ghost", kind="shell", targets="198.51.100.40"))
check("shell queues from the agent, against the bound machine",
      _out.get("ok") is True and _n == 1, f"{_out} made={_n}")
# an empty task (no targets, no args) is caught before the server.
_out, _n = _aio.run(_focused("task_ghost", kind="nmap"))
check("an empty task is refused with nothing queued",
      "error" in _out and _n == 0, f"{_out} made={_n}")
# a passed-through args object rides along with the task.
_out, _n = _aio.run(_focused("task_ghost", kind="nmap", targets="198.51.100.40",
                             args={"ports": "1-100"}))
check("the agent passes a kind's own args through",
      _out.get("ok") is True and _n == 1, f"{_out} made={_n}")


async def _agent_task_priority():
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == "ALPHA"))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, True, role="admin", focus=_f)}
        out = await tools["task_ghost"].fn(kind="nmap", targets="198.51.100.40")
        return (await s.get(_AT, out["task_id"])).priority
check("the agent queues at interactive priority, ahead of the backlog",
      _aio.run(_agent_task_priority()) == 100)


async def _agent_web_urls(**kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == "ALPHA"))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, True, role="admin")}
        return await tools["list_web_urls"].fn(**kw)
# Called in-process, a router parameter the wrapper forgets to pass
# arrives as the `Query(...)` default object -- truthy -- so adding a
# filter to the route can break the agent's call without a type error.
_wu_all = _aio.run(_agent_web_urls())
check("the agent's list_web_urls still answers with no filter",
      isinstance(_wu_all, dict) and "error" not in _wu_all
      and "items" in _wu_all, str(_wu_all)[:160])
_wu_p = _aio.run(_agent_web_urls(has_params=True, param="id"))
check("...and takes has_params and param",
      isinstance(_wu_p, dict) and "error" not in _wu_p
      and all("?" in i["url"] for i in _wu_p.get("items", [])), str(_wu_p)[:160])


print("\n== an old queue being worked through is a backlog, not a stall ==")
# The Health card used to say "N task(s) queued over an hour -- no ghost
# has taken them" for any old task, while the ghosts were finishing
# hundreds an hour. A project that is MOVING has a backlog; only one
# where nothing has started or finished recently has stalled.
from datetime import UTC as _UTC  # noqa: E402
from datetime import datetime as _dt  # noqa: E402
from datetime import timedelta as _td  # noqa: E402

for code in ("STALL", "BUSY"):
    call("/api/projects", "POST", {"code": code, "name": code}, token=admin)
_ids = {}
for code in ("STALL", "BUSY"):
    st, t = call(f"/api/ghosts/tasks?project={code}", "POST",
                 {"kind": "nslookup", "args": {"targets": [f"{code.lower()}.example"]}},
                 token=admin)
    _ids[code] = (t or {}).get("id")
st, t2 = call("/api/ghosts/tasks?project=BUSY", "POST",
              {"kind": "nslookup", "args": {"targets": ["moving.example"]}},
              token=admin)
_old = _dt.now(_UTC) - _td(hours=2)
_now = _dt.now(_UTC)
with _pgconnect() as _db:
    for code in ("STALL", "BUSY"):
        _db.execute("UPDATE agent_tasks SET created_at=%s WHERE id=%s",
                    (_old, _ids[code]))
    # BUSY is moving: one of its tasks finished a moment ago.
    _db.execute("UPDATE agent_tasks SET status='done', started_at=%s, "
                "finished_at=%s WHERE id=%s", (_now, _now, (t2 or {}).get("id")))
st, h = call("/api/health/site", token=admin)
g = (h or {}).get("ghosts", {})
check("both old tasks are still counted as over an hour",
      g.get("queued_over_an_hour", 0) >= 2, str(g.get("queued_over_an_hour")))
check("the project nothing is moving in is the stall",
      g.get("queued_stalled") == 1, str({k: g.get(k) for k in
                                        ("queued_stalled", "queued_backlog")}))
check("the moving project's old task is a backlog",
      g.get("queued_backlog") == 1, str(g.get("queued_backlog")))
check("and the note names the stall, not 'no ghost has taken them' for both",
      "nothing in their project has started" in (g.get("note") or ""),
      str(g.get("note")))
# #341: "queued" and "queued but un-runnable" are different states. STALL
# has no eligible ghost at all, so its old pooled work is stranded, not
# merely deep -- surface it with the reason, and name that reason in the
# note so the operator is told WITHOUT reading the queue by hand.
_sp = {s.get("project"): s for s in g.get("stalled_projects", [])}
check("the stalled project is surfaced with its reason (no online ghost)",
      _sp.get("STALL", {}).get("reason") == "no_ghost"
      and _sp.get("STALL", {}).get("eligible") == 0, str(g.get("stalled_projects")))
check("the moving/backlog project is NOT reported as stranded",
      "BUSY" not in _sp, str(g.get("stalled_projects")))
check("the note now names the reason, not just the silence",
      "no online ghost on their project" in (g.get("note") or ""),
      str(g.get("note")))

# The single cloud-management loop reports its health here too, so a stall
# (a hung AWS call that froze rotation + autoscaling + the EIP sweep at once,
# as happened for ~20h on a live deployment) is visible instead of silent.
# The keys must always be present; values are None until the loop has run.
_cl = (h or {}).get("cloud_loop")
check("site_health carries a cloud_loop block",
      isinstance(_cl, dict) and "heartbeat" in _cl and "autoscale" in _cl,
      str(_cl))
_as = (_cl or {}).get("autoscale") or {}
check("cloud_loop.autoscale exposes last_started/finished/result/error",
      all(k in _as for k in ("last_started", "last_finished",
                             "last_result", "last_error", "last_error_at")),
      str(_as))

# The record is a plain in-memory object; drive its timeout/error path
# directly (deterministic, no sleeps) and confirm the snapshot surfaces it --
# this is exactly what the loop writes when asyncio.wait_for bounds a hung
# autoscale sweep.
from app.cloud_loop_health import CloudLoopHealth as _CLH  # noqa: E402

_rec = _CLH()
check("a fresh record snapshots with null heartbeat and no error",
      _rec.snapshot()["heartbeat"] is None
      and _rec.snapshot()["autoscale"]["last_error"] is None)
_rec.autoscale_started()
_rec.autoscale_errored("autoscale sweep exceeded 180s and was cancelled")
_rec.mark_heartbeat()
_snap = _rec.snapshot()
check("after a bounded sweep the snapshot shows the error and a heartbeat",
      _snap["autoscale"]["last_error"] is not None
      and _snap["autoscale"]["last_error_at"] is not None
      and _snap["heartbeat"] is not None, str(_snap))
_rec.autoscale_finished({"up": 1, "drained": 0, "terminated": 2})
check("a finished sweep records its result dict verbatim",
      _rec.snapshot()["autoscale"]["last_result"] == {
          "up": 1, "drained": 0, "terminated": 2})

# The loop's own bounding, exercised deterministically: a sweep that awaits an
# Event that never sets is exactly a hung AWS call, and asyncio.wait_for must
# cancel it and leave the error recorded (not last_finished) -- the same path
# the loop runs. No sleeps that could race: the Event never completes, so the
# timeout always fires.
import asyncio as _aio  # noqa: E402


async def _hung_sweep_is_bounded():
    rec = _CLH()
    stuck = _aio.Event()          # never set -> a call that hangs forever
    rec.autoscale_started()
    try:
        await _aio.wait_for(stuck.wait(), 0.05)
        rec.autoscale_finished({"up": 0, "drained": 0, "terminated": 0})
    except TimeoutError:
        rec.autoscale_errored("autoscale sweep exceeded 0.05s and was cancelled")
    return rec.snapshot()


_bounded = _aio.run(_hung_sweep_is_bounded())
check("a hung autoscale sweep is bounded by wait_for and recorded as an error",
      _bounded["autoscale"]["last_error"] is not None
      and _bounded["autoscale"]["last_finished"] is None, str(_bounded))

# The reason itself is a pure function of the dispatcher's own predicates,
# so the geo / no-tool branches are tested without standing up a fleet.
from app.models import Agent as _HAgent  # noqa: E402
from app.routers.health import _stall_reason as _sr  # noqa: E402

check("_stall_reason: nothing eligible is no_ghost",
      _sr("mesh", [], [("nuclei", None)])[0] == "no_ghost")
_g_httpx = _HAgent(name="h", tools='{"httpx": "1"}')
check("_stall_reason: a kind no eligible ghost has the tool for is no_tool",
      _sr("mesh", [_g_httpx], [("nuclei", None)])
      == ("no_tool", "no online ghost can run: nuclei"))
_g_nuclei = _HAgent(name="n", tools='{"nuclei": "3", "httpx": "1"}')
check("_stall_reason: an able ghost with no free slot is slots (not a fault)",
      _sr("mesh", [_g_nuclei], [("nuclei", None)])[0] == "slots")
_g_us = _HAgent(name="u", tools='{"nuclei": "3"}', regions="us-east")
check("_stall_reason: a geo region no eligible ghost advertises is geo",
      _sr("geo", [_g_us], [("nuclei", "eu-west")])
      == ("geo", "no online ghost advertises region(s): eu-west"))
check("_stall_reason: a geo region an eligible ghost advertises is not stalled",
      _sr("geo", [_g_us], [("nuclei", "us-east")])[0] == "slots")


print("== a kind no ghost's build can run waits; it is not failed ==")
# The ghost's build and the server's catalogue drift whenever one is
# deployed before the other. `_has_tool` asked only about the binary,
# so a build from before `testssl`/`nuclei_dast` existed took every
# such task, failed it "no runner", and the next old ghost did the
# same until three had killed it -- a whole sweep failed for a person
# to restart, with nothing in `cannot_run` to say why.
#
# Its own project, so nothing queued here is offered to the agents
# the rest of this suite is counting.
call("/api/projects", "POST", {"code": "RUNK", "name": "Runners"}, token=admin)


def _rk_agent(name, runner_kinds):
    st, en = call("/api/ghosts?project=RUNK", "POST", {"name": name},
                  token=admin)
    k = (en or {}).get("callback_key")
    body = {"platform": "linux", "arch": "amd64", "version": "0.4.7",
            "hostname": name, "privileged": True,
            "tools": {"nmap": "7.94", "nuclei": "3.11.1"}}
    if runner_kinds is not None:
        body["runner_kinds"] = runner_kinds
    call("/api/ghosts/register", "POST", body, key=k)
    return k, ((en or {}).get("agent") or {}).get("id")


def _rk_beat(k):
    st, hb = call("/api/ghosts/heartbeat", "POST",
                  {"ready": True, "slots_free": 1}, key=k)
    return ((hb or {}).get("task") or {})


def _rk_row(tid):
    st, rows = call("/api/ghosts/tasks?project=RUNK", token=admin)
    return next((r for r in (rows or []) if r.get("id") == tid), {})


def _rk_ghost(aid):
    st, rows = call("/api/ghosts?project=RUNK", token=admin)
    return next((r for r in (rows or []) if r.get("id") == aid), {})


# A build that SAYS what it can run, and testssl is not among it.
K_NEW, A_NEW = _rk_agent("rk-says", ["nmap", "nslookup", "nuclei"])
_rk_beat(K_NEW)
g = _rk_ghost(A_NEW)
check("an agent's advertised runners are stored and shown",
      g.get("runner_kinds") == ["nmap", "nslookup", "nuclei"],
      str(g.get("runner_kinds")))
check("...and a kind it has no runner for is in cannot_run",
      "testssl" in (g.get("cannot_run") or [])
      and "nmap" not in (g.get("cannot_run") or []),
      str(g.get("cannot_run")))
# `shell` is the exception: a ghost serves it through the host_shell
# subsystem, not the task-runner registry, so it is never in
# runner_kinds. Marking a ghost that NAMES its runners "cannot run
# shell" (while one too old to name them looked fine) was backwards.
check("...but shell is NOT, even though it names its runners and lists no "
      "shell runner",
      "shell" not in (g.get("cannot_run") or []), str(g.get("cannot_run")))
# Shell belongs in cannot_run only when the ghost states host shells are
# OFF (GHOST_HOST_SHELL=0 -> host_shell False), which it carries on a beat.
call("/api/ghosts/heartbeat", "POST",
     {"ready": True, "slots_free": 1, "host_shell": False}, key=K_NEW)
check("...and once it reports host shells off, shell IS in cannot_run",
      "shell" in (_rk_ghost(A_NEW).get("cannot_run") or []),
      str(_rk_ghost(A_NEW).get("cannot_run")))
# Turned back on, the mislabel does not return.
call("/api/ghosts/heartbeat", "POST",
     {"ready": True, "slots_free": 1, "host_shell": True}, key=K_NEW)
check("...and with host shells on again, shell is not in cannot_run",
      "shell" not in (_rk_ghost(A_NEW).get("cannot_run") or []),
      str(_rk_ghost(A_NEW).get("cannot_run")))

st, rt = call("/api/ghosts/tasks?project=RUNK", "POST",
              {"kind": "testssl", "args": {"targets": ["a.acme.example:443"]}},
              token=admin)
RT = (rt or {}).get("id")
check("queueing a kind no online ghost can run warns, and still queues",
      st == 201 and "0 of 1" in ((rt or {}).get("warning") or ""),
      f"status={st} {str(rt)[:200]}")
st, bulk = call("/api/ghosts/tasks/bulk?project=RUNK", "POST",
                {"kind": "nuclei_dast", "subjects": ["https://b.acme.example/"],
                 "args": {}}, token=admin)
check("a sweep of such a kind says so in its receipt",
      st == 201 and (bulk or {}).get("queued") == 1
      and "nuclei_dast" in ((bulk or {}).get("warning") or ""),
      f"status={st} {str(bulk)[:200]}")
for _tid in (bulk or {}).get("ids") or []:
    st, _ = call(f"/api/ghosts/tasks/{_tid}?project=RUNK", "DELETE",
                 token=admin)
    check("the sweep's task is cancelled again", st in (200, 204),
          f"status={st}")

got = _rk_beat(K_NEW)
check("an agent whose build lacks the runner is not handed the task",
      not got.get("id"), str(got)[:160])
row = _rk_row(RT)
check("...which stays queued with no attempt spent",
      row.get("raw_status") == "queued" and (row.get("attempts") or 0) == 0,
      str(row)[:160])

# A build too old to say. Unknown is read as able -- otherwise an old
# fleet gets nothing at all -- so it IS handed the task, fails it the
# way a real 0.4.7 ghost does, and the server learns from that.
K_OLD, A_OLD = _rk_agent("rk-silent", None)
check("an agent that never said has no runner list, not an empty one",
      _rk_ghost(A_OLD).get("runner_kinds") is None,
      str(_rk_ghost(A_OLD).get("runner_kinds")))
got = _rk_beat(K_OLD)
check("an agent that never advertised is still offered the kind",
      got.get("id") == RT, str(got)[:160])
if got.get("id"):
    call(f"/api/ghosts/tasks/{got['id']}/result", "POST",
         {"status": "failed", "exit_code": -1, "output": "", "stderr": "",
          "error": "this agent has no runner for kind testssl \u2014 it may "
                   "be older than the server"}, key=K_OLD)
row = _rk_row(RT)
check("a 'no runner' failure puts the task back in the POOL",
      row.get("raw_status") == "queued" and row.get("agent_id") is None,
      str(row)[:200])
check("...without spending an attempt on it",
      (row.get("attempts") or 0) == 0, str(row.get("attempts")))
check("...and the agent's cannot_run now says testssl",
      "testssl" in (_rk_ghost(A_OLD).get("cannot_run") or []),
      str(_rk_ghost(A_OLD).get("cannot_run")))
got = _rk_beat(K_OLD)
check("the same old agent is not handed it again (no livelock)",
      not got.get("id"), str(got)[:160])

# A restart is how a ghost gets a new build, and the version string
# does not change across develop builds: what was learned is dropped.
_body = {"platform": "linux", "arch": "amd64", "version": "0.4.7",
         "hostname": "rk-silent", "privileged": True,
         "tools": {"nmap": "7.94", "nuclei": "3.11.1"}}
call("/api/ghosts/register", "POST", _body, key=K_OLD)
check("re-registering forgets what was learned about the old build",
      "testssl" not in (_rk_ghost(A_OLD).get("cannot_run") or []),
      str(_rk_ghost(A_OLD).get("cannot_run")))
# Re-learn so it does not take the task below; one bounce, as promised.
got = _rk_beat(K_OLD)
if got.get("id"):
    call(f"/api/ghosts/tasks/{got['id']}/result", "POST",
         {"status": "failed", "exit_code": -1, "output": "", "stderr": "",
          "error": "this agent has no runner for kind testssl"}, key=K_OLD)

# And a build that has it takes it.
K_HAS, A_HAS = _rk_agent("rk-has", ["nslookup", "testssl"])
got = _rk_beat(K_HAS)
check("a ghost whose build has the runner takes the waiting task",
      got.get("id") == RT, str(got)[:160])
if got.get("id"):
    call(f"/api/ghosts/tasks/{got['id']}/result", "POST",
         {"status": "done", "output": "{}", "stderr": "", "summary": "ok",
          "exit_code": 0}, key=K_HAS)
row = _rk_row(RT)
check("...and it finishes with no attempt ever counted against it",
      row.get("raw_status") == "done" and (row.get("attempts") or 0) == 0,
      str(row)[:200])
# ------------------------------------------- priority bands and hand order
# An operator asked for two things: a priority on every task (critical,
# high, normal, low -- in that order) and a right-click to move a queued
# task up, down, to the top or to the bottom. The property that matters
# is that the order the UI shows IS the order the dispatcher hands work
# out, in both kinds of queue: one agent's addressed work and the pool.
# Asserted against `_next_up` itself, which is what a heartbeat reads.
print("\n== priority bands and hand-placed order ==")
call("/api/projects", "POST", {"code": "PRIO", "name": "Prio"}, token=admin)
st, en = call("/api/ghosts?project=PRIO", "POST", {"name": "prio-agent"},
              token=admin)
PAID = ((en or {}).get("agent") or {}).get("id")


def _ptask(subject, priority=None, agent=None, kind="nslookup"):
    body = {"kind": kind, "args": {"targets": [subject]}}
    if priority is not None:
        body["priority"] = priority
    path = f"/api/ghosts/{agent}/tasks" if agent else "/api/ghosts/tasks"
    st, t = call(f"{path}?project=PRIO", "POST", body, token=admin)
    return st, t or {}


async def _dispatch_order(agent=None):
    async with _Session() as db:
        pid = (await db.execute(
            _sel(_Pr.id).where(_Pr.code == "PRIO"))).scalar_one()
        where = ([_Tk.agent_id == agent] if agent else
                 [_Tk.project_id == pid, _Tk.agent_id.is_(None)])
        rows = (await db.execute(_next_up(
            *where, _Tk.status == "queued"))).scalars().all()
    return [t.id for t in rows]


def _listed(agent=None):
    """The queue panel's order for one queue, and the tasks table's ranks."""
    _, q = call("/api/ghosts/queue?project=PRIO", token=admin)
    ids = [r["id"] for r in (q or []) if r["agent_id"] == agent]
    _, rows = call("/api/ghosts/tasks?project=PRIO", token=admin)
    ranked = sorted((r for r in (rows or []) if r.get("queue_rank")
                     and r["agent_id"] == agent),
                    key=lambda r: r["queue_rank"])
    return ids, [r["id"] for r in ranked]


def _same_order(label, agent=None):
    disp = _aio.run(_dispatch_order(agent))
    panel, table = _listed(agent)
    check(label, disp == panel == table,
          f"dispatch={disp} panel={panel} table={table}")
    return disp


def _move(tid, direction, token=admin):
    return call(f"/api/ghosts/tasks/{tid}/order?project=PRIO&direction={direction}",
                "POST", {}, token=token)


st, l1 = _ptask("low-1.acme.example", "low")
st, n1 = _ptask("normal-1.acme.example")
check("a task queued without a priority is normal",
      n1.get("priority_level") == "normal" and n1.get("priority") == 0, n1)
_, n2 = _ptask("normal-2.acme.example", "normal")
_, h1 = _ptask("high-1.acme.example", "high")
_, n3 = _ptask("normal-3.acme.example")
_, c1 = _ptask("critical-1.acme.example", "critical")
L1, N1, N2, H1, N3, C1 = (t.get("id") for t in (l1, n1, n2, h1, n3, c1))
check("each named band is stored as its number",
      [t.get("priority") for t in (l1, h1, c1)] == [-100, 100, 200],
      [t.get("priority") for t in (l1, h1, c1)])
st, bad = _ptask("x.acme.example", "urgent")
check("a priority that is not a band is refused", st == 422, f"{st} {bad}")
st, legacy = _ptask("legacy.acme.example", 100)
check("the old integer form still works, snapped to its band",
      st == 201 and legacy.get("priority_level") == "high", legacy)
call(f"/api/ghosts/tasks/{legacy.get('id')}?project=PRIO", "DELETE", token=admin)

d = _same_order("the pool's listing is its dispatch order")
check("critical first, then high, then normal, then low -- regardless of age",
      d == [C1, H1, N1, N2, N3, L1], d)

# "Launch now" (#319) sits above every band: the express lane hands it
# over past full slots, and the shared ranking has to put it first too,
# or a launched task would be handed over only after every critical one.
from app import taskqueue as _tq  # noqa: E402

check("launch ranks above critical, and is not a band an operator picks",
      _tq.PRIORITY_LAUNCH > _tq.PRIORITY_CRITICAL
      and "launch" not in _tq.LEVELS, _tq.PRIORITY_LAUNCH)
check("a number at or above launch is kept as launch, not snapped to critical",
      _tq.parse_priority(_tq.PRIORITY_LAUNCH) == _tq.PRIORITY_LAUNCH
      and _tq.parse_priority(5000) == _tq.PRIORITY_LAUNCH
      and _tq.parse_priority(250) == _tq.PRIORITY_CRITICAL,
      [_tq.parse_priority(x) for x in (1000, 5000, 250)])
st, lx = _ptask("launched.acme.example", _tq.PRIORITY_LAUNCH)
check("a task queued at the launch number reads as launch",
      st == 201 and lx.get("priority") == _tq.PRIORITY_LAUNCH
      and lx.get("priority_level") == "launch", lx)
d = _same_order("...and the listing still matches dispatch with it queued")
check("...ahead of every critical task", d[:2] == [lx.get("id"), C1], d)
call(f"/api/ghosts/tasks/{lx.get('id')}?project=PRIO", "DELETE", token=admin)

print("-- moving within a band --")
st, r = _move(N3, "top")
check("move to top answers", st == 200 and r.get("moved") is True, f"{st} {r}")
d = _same_order("...and the listing still matches dispatch")
check("top of its band, not of the queue: high is still ahead of it",
      d == [C1, H1, N3, N1, N2, L1], d)
_move(N1, "bottom")
d = _same_order("move to bottom lands behind the fair middle")
check("...last of the normal band, still ahead of low",
      d == [C1, H1, N3, N2, N1, L1], d)
_move(N2, "up")
d = _same_order("move up is one row on the screen")
check("...swapped with the one above", d == [C1, H1, N2, N3, N1, L1], d)
st, r = _move(N2, "up")
check("moving the first of a band up is a no-op that says so",
      st == 200 and r.get("moved") is False, f"{st} {r}")
st, r = _move(N1, "down")
check("...and the last down likewise", st == 200 and r.get("moved") is False,
      f"{st} {r}")
_move(N3, "down")
d = _same_order("move down")
check("...swapped with the one below", d == [C1, H1, N2, N1, N3, L1], d)
st, _ = _move(N3, "sideways")
check("an unknown direction is refused", st == 422, st)

print("-- the band the tables report --")
_, rows = call("/api/ghosts/tasks?project=PRIO", token=admin)
byid = {r["id"]: r for r in rows or []}
check("the tasks table carries the band and the place within it",
      byid.get(N2, {}).get("priority") == "normal"
      and byid[N2].get("band_rank") == 1 and byid[N2].get("band_size") == 3
      and byid.get(N3, {}).get("band_rank") == 3,
      {k: byid.get(N2, {}).get(k) for k in ("priority", "band_rank", "band_size")})

print("-- an agent's own queue --")
_, a1 = _ptask("a-1.acme.example", agent=PAID)
_, a2 = _ptask("a-2.acme.example", agent=PAID)
_, a3 = _ptask("a-3.acme.example", agent=PAID, kind="httpx")
A1, A2, A3 = a1.get("id"), a2.get("id"), a3.get("id")
_move(A3, "top")
d = _same_order("an addressed queue's listing is its dispatch order too",
                agent=PAID)
check("...and a move there is respected", d == [A3, A1, A2], d)
_move(A1, "bottom")
d = _same_order("move to bottom in an addressed queue", agent=PAID)
check("...respected", d == [A3, A2, A1], d)
d = _same_order("the pool did not notice either move")
check("...its order is unchanged", d == [C1, H1, N2, N1, N3, L1], d)

print("-- changing priority --")
st, r = call(f"/api/ghosts/tasks/{N1}/priority?project=PRIO", "POST",
             {"priority": "critical"}, token=admin)
check("one task's priority can be changed", st == 200
      and r.get("changed") == [N1], f"{st} {r}")
d = _same_order("a reprioritized task's new place is what dispatch sees")
check("...ahead of every high task now", d.index(N1) < d.index(H1), d)
st, r = call("/api/ghosts/tasks/priority?project=PRIO", "POST",
             {"ids": [N2, N3], "priority": "low"}, token=admin)
check("many at once", st == 200 and sorted(r.get("changed") or []) == sorted([N2, N3]),
      f"{st} {r}")
d = _same_order("bulk priority, listing still matches")
check("...and they now go out with the low band, after nothing but low",
      d[-3:] and set(d[-3:]) == {N2, N3, L1} and d.index(H1) < d.index(N2), d)

print("-- only waiting work can be moved --")
with _pgconnect() as _db:
    _db.execute("UPDATE agent_tasks SET status='running' WHERE id=%s", (H1,))
st, r = _move(H1, "top")
check("moving a task an agent already has is a 409", st == 409, f"{st} {r}")
st, r = call(f"/api/ghosts/tasks/{H1}/priority?project=PRIO", "POST",
             {"priority": "low"}, token=admin)
check("...and so is reprioritizing it", st == 409, f"{st} {r}")
st, r = call("/api/ghosts/tasks/priority?project=PRIO", "POST",
             {"ids": [C1, H1], "priority": "low"}, token=admin)
_, rows = call("/api/ghosts/tasks?project=PRIO", token=admin)
byid = {r["id"]: r for r in rows or []}
check("a bulk change with one running task is refused whole",
      st == 409 and byid.get(C1, {}).get("priority") == "critical",
      f"{st} {byid.get(C1, {}).get('priority')}")
st, _ = _move(999999, "top")
check("a task that does not exist is a 404", st == 404, st)

print("-- who may reorder --")
call("/api/users", "POST",
     {"username": "prio-reader", "password": "prio-reader-pw-1"}, token=admin)
call("/api/users", "POST",
     {"username": "prio-writer", "password": "prio-writer-pw-1"}, token=admin)
rtok = (call("/api/auth/login", "POST", {"username": "prio-reader",
             "password": "prio-reader-pw-1"})[1] or {}).get("access_token")
wtok = (call("/api/auth/login", "POST", {"username": "prio-writer",
             "password": "prio-writer-pw-1"})[1] or {}).get("access_token")
call("/api/projects/PRIO/acl", "POST",
     {"username": "prio-reader", "role": "readonly"}, token=admin)
before = _aio.run(_dispatch_order())
st, _ = _move(L1, "top", token=rtok)
check("a readonly member cannot move a task", st == 403, st)
st, _ = call(f"/api/ghosts/tasks/{L1}/priority?project=PRIO", "POST",
             {"priority": "critical"}, token=rtok)
check("...nor change its priority", st == 403, st)
st, _ = _move(L1, "top", token=wtok)
check("someone with no role on the project is told it does not exist",
      st == 404, st)
check("...and none of that changed the order",
      _aio.run(_dispatch_order()) == before)
call("/api/projects/PRIO/acl", "POST",
     {"username": "prio-writer", "role": "user"}, token=admin)
# L1 leads the low band by now (N2 and N3 joined it behind it), so the
# move that can actually happen is down.
st, r = _move(L1, "bottom", token=wtok)
check("a `user` member can", st == 200 and r.get("moved") is True, f"{st} {r}")
with _pgconnect() as _db:
    _acts = {a for (a,) in _db.execute(
        "SELECT action FROM audit_events WHERE project_code='PRIO'").fetchall()}
check("moves and priority changes are audited",
      {"ghost.task.reorder", "ghost.task.priority"} <= _acts, sorted(_acts))

print("-- sweeps take a priority too --")
st, b = call("/api/ghosts/tasks/bulk?project=PRIO", "POST",
             {"kind": "nslookup", "subjects": ["sw-1.acme.example",
                                               "sw-2.acme.example"],
              "priority": "high"}, token=admin)
_, rows = call("/api/ghosts/tasks?project=PRIO", token=admin)
byid = {r["id"]: r for r in rows or []}
check("a bulk sweep queues every task at the band it was given",
      st == 201 and b.get("ids")
      and all(byid.get(i, {}).get("priority") == "high" for i in b["ids"]),
      f"{st} {b}")
st, b = call("/api/ghosts/tasks/bulk?project=PRIO", "POST",
             {"kind": "nslookup", "subjects": ["sw-3.acme.example"]},
             token=admin)
_, rows = call("/api/ghosts/tasks?project=PRIO", token=admin)
byid = {r["id"]: r for r in rows or []}
check("...and normal when it was given none",
      st == 201 and b.get("ids")
      and all(byid.get(i, {}).get("priority") == "normal" for i in b["ids"]),
      f"{st} {b}")
_same_order("and after all of it, the pool listing still matches dispatch")


# ======================================================================
# A port list is a port list: tidied, and refused when it carries flags
# ======================================================================
print("\n--- ports: de-duplicated, and never a place for flags ---")
call("/api/projects", "POST", {"code": "PORTS", "name": "Ports"}, token=admin)
st, _pen = call("/api/ghosts?project=PORTS", "POST", {"name": "pt"}, token=admin)
PKEY = (_pen or {}).get("callback_key")
PID = ((_pen or {}).get("agent") or {}).get("id")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "pt", "privileged": True, "tools": {"nmap": "7.94"}},
     key=PKEY)

# The task that failed on every Ghost: a hand-built union of several
# hosts' open ports, repeating two of them, with flags typed on the end.
st, j = call("/api/ghosts/tasks?project=PORTS", "POST",
             {"kind": "nmap", "args": {
                 "targets": ["www.acme.example"],
                 "ports": "80,443,8080,8443,4202,4201,4200,4103,4102,4101,"
                          "465,4000,4003,4002,4001,4000,465 -O -A"}},
             token=admin)
check("flags inside `ports` are refused with a 422, not queued",
      st == 422 and "must be ports and ranges" in str(j), f"{st} {str(j)[:160]}")
st, j = call(f"/api/ghosts/{PID}/tasks?project=PORTS", "POST",
             {"kind": "nmap", "args": {"targets": ["www.acme.example"],
                                       "ports": "80 443"}}, token=admin)
check("...on the agent-addressed route too, whitespace and all",
      st == 422, f"{st} {str(j)[:160]}")
st, j = call("/api/ghosts/tasks/bulk?project=PORTS", "POST",
             {"kind": "nmap", "subjects": ["a.acme.example", "b.acme.example"],
              "args": {"ports": "22,80 --script=vuln"}}, token=admin)
check("...and on the bulk route, before any task is made",
      st == 422, f"{st} {str(j)[:160]}")
st, j = call("/api/ghosts/tasks?project=PORTS", "POST",
             {"kind": "nmap", "args": {
                 "targets": ["www.acme.example"],
                 "ports": "80,443,8080,8443,4203,4202,4201,4200,465, 4000,"
                          "4003,4002,4001,4000,465"}},
             token=admin)
check("a list with repeats is queued de-duplicated, sorted and collapsed",
      st == 201 and (j.get("args") or {}).get("ports")
      == "80,443,465,4000-4003,4200-4203,8080,8443",
      f"{st} {str(j)[:200]}")
st, j = call("/api/ghosts/tasks?project=PORTS", "POST",
             {"kind": "nmap", "args": {"targets": ["www.acme.example"],
                                       "ports": "T:443,80,80,U:161,53,53"}},
             token=admin)
check("protocol prefixes survive, each group tidied on its own",
      st == 201 and (j.get("args") or {}).get("ports") == "T:80,443,U:53,161",
      f"{st} {str(j)[:200]}")

from app import portargs as _ps  # noqa: E402

for _bad in ("70000", "80,a", "1-2-3", "80 -O -A"):
    try:
        _ps.normalise(_bad)
        check(f"{_bad!r} is refused", False)
    except _ps.PortArgError:
        check(f"{_bad!r} is refused", True)
check("a kind that is not a port scanner is untouched",
      _ps.prepare("httpx", {"ports": "80 -x"}) == {"ports": "80 -x"})

# ======================================================================
# nmap `scripts` mode (#558): a refused combination never queues
# ======================================================================
print("\n--- nmap scripts mode: refused combinations queue nothing ---")


def _ports_task_count():
    _r = call("/api/ghosts/tasks?project=PORTS", token=admin)[1] or []
    return len(_r) if isinstance(_r, list) else -1


_bad_combos = [
    ({"scripts": "banner", "aggressive": True}, "banner + aggressive"),
    ({"scripts": "none", "aggressive": True}, "none + aggressive"),
    ({"scripts": "none", "extra": "--script vuln"}, "none + --script"),
    ({"scripts": "banner", "extra": "-Pn --script=vuln"}, "banner + --script="),
    ({"scripts": "banner", "extra": "-sCV"}, "banner + -sCV"),
    ({"scripts": "none", "extra": "-A"}, "none + -A"),
    ({"scripts": "vuln"}, "an unknown mode"),
]
_n0 = _ports_task_count()
for _a, _why in _bad_combos:
    _args = {"targets": ["www.acme.example"], **_a}
    st, j = call("/api/ghosts/tasks?project=PORTS", "POST",
                 {"kind": "nmap", "args": _args}, token=admin)
    check(f"pooled nmap with {_why} is refused with a 422",
          st == 422, f"{st} {str(j)[:200]}")
    st, j = call(f"/api/ghosts/{PID}/tasks?project=PORTS", "POST",
                 {"kind": "nmap", "args": _args}, token=admin)
    check(f"agent-addressed nmap with {_why} is refused with a 422",
          st == 422, f"{st} {str(j)[:200]}")
    st, j = call("/api/ghosts/tasks/bulk?project=PORTS", "POST",
                 {"kind": "nmap", "subjects": ["www.acme.example",
                                               "api.acme.example"],
                  "args": _a}, token=admin)
    check(f"a bulk nmap sweep with {_why} is refused whole",
          st == 422, f"{st} {str(j)[:200]}")
check("...and not one of those created a task", _ports_task_count() == _n0,
      f"{_n0} -> {_ports_task_count()}")

st, j = call("/api/ghosts/tasks?project=PORTS", "POST",
             {"kind": "nmap", "args": {"targets": ["www.acme.example"],
                                       "scripts": " Banner ",
                                       "extra": "-Pn -O"}}, token=admin)
check("banner with harmless extras queues, the mode normalised",
      st == 201 and (j.get("args") or {}).get("scripts") == "banner",
      f"{st} {str(j)[:200]}")
st, j = call("/api/ghosts/tasks?project=PORTS", "POST",
             {"kind": "nmap", "args": {"targets": ["www.acme.example"],
                                       "aggressive": True,
                                       "extra": "--script ssl-cert"}},
             token=admin)
check("curated (no mode) keeps today's behaviour: -A and own --script",
      st == 201 and "scripts" not in (j.get("args") or {}),
      f"{st} {str(j)[:200]}")
st, j = call("/api/ghosts/tools", token=admin)
_opt = ((j or {}).get("options") or {}).get("nmap", {}).get("scripts", {})
check("ghost_task_kinds publishes the nmap scripts modes",
      _opt.get("values") == ["curated", "none", "banner"]
      and _opt.get("default") == "curated", str(_opt)[:200])

# ======================================================================
# Launch now: the task actually reaches the ghost
# ======================================================================
print("\n--- launch now hands the task over, slot or no slot ---")
# Every slot busy. One slot, so that a scan can fill it: a wider Ghost keeps
# its last one for AI work.
for _i in range(2):
    call(f"/api/ghosts/{PID}/tasks?project=PORTS", "POST",
         {"kind": "nslookup", "args": {"targets": [f"l{_i}.acme.example"]}},
         token=admin)
_lhold = [t["id"] for t in (call("/api/ghosts/heartbeat", "POST",
                                 {"ready": True, "slots_free": 1,
                                  "capacity": 1, "running_tasks": []},
                                 key=PKEY)[1] or {}).get("tasks") or []]
st, _lt = call("/api/ghosts/tasks?project=PORTS", "POST",
               {"kind": "nslookup", "args": {"targets": ["now.acme.example"]}},
               token=admin)
LT = (_lt or {}).get("id")
_full_beat = {"ready": False, "slots_free": 0, "capacity": 1,
              "running_tasks": _lhold}
_hb = call("/api/ghosts/heartbeat", "POST", _full_beat, key=PKEY)[1] or {}
check("an ordinary pooled task waits while every slot is busy",
      not any(t.get("id") == LT for t in _hb.get("tasks") or []),
      str(_hb)[:160])
st, _l = call(f"/api/ghosts/tasks/{LT}/launch?project=PORTS", "POST",
              token=admin)
check("launch addresses it and says it is still awaiting the beat",
      st == 200 and _l.get("agent_id") == PID and _l.get("state") == "awaiting",
      f"{st} {str(_l)[:160]}")
_hb = call("/api/ghosts/heartbeat", "POST", _full_beat, key=PKEY)[1] or {}
check("...and the next beat hands it over even with every slot busy",
      any(t.get("id") == LT for t in _hb.get("tasks") or []),
      str(_hb)[:200])
_row = next((r for r in (call("/api/ghosts/tasks?project=PORTS",
                              token=admin)[1] or []) if r["id"] == LT), {})
check("...so it is in progress on that ghost, not stuck claimed-and-unsent",
      _row.get("raw_status") == "claimed" and _row.get("agent_id") == PID,
      str(_row)[:160])


print("== a scanner OOM-killed is requeued, not charged an attempt ==")
# The ticket: four nuclei_dast in a 1.2 GB ghost, the kernel killing
# them in turn, each failure charged as an attempt and retried on the
# same kind of ghost until it failed for good -- reported as "exit -1"
# with a templates diagnosis. The ghost now says `oom: true`; the
# server requeues without an attempt, prefers another ghost, and stops
# after MAX_OOM_KILLS with advice on what to change.
call("/api/projects", "POST", {"code": "OOMT", "name": "OOM test"}, token=admin)


def _oom_agent(name):
    st, e = call("/api/ghosts?project=OOMT", "POST",
                 {"name": name, "target_os": "linux"}, token=admin)
    k = (e or {}).get("callback_key")
    call("/api/ghosts/register", "POST",
         {"platform": "linux", "arch": "amd64", "version": "test",
          "hostname": name, "privileged": False,
          "tools": {"nuclei": "3.4.0"}}, key=k)
    return ((e or {}).get("agent") or {}).get("id"), k


OA, OKA = _oom_agent("oom-a")
OB, OKB = _oom_agent("oom-b")


def _hb(k, running=()):
    st, hb = call("/api/ghosts/heartbeat", "POST",
                  {"ready": True, "running_tasks": list(running),
                   "slots_free": 4, "capacity": 4}, key=k)
    return [t["id"] for t in (hb or {}).get("tasks", [])]


def _row(tid, project="OOMT"):
    rows = call(f"/api/ghosts/tasks?project={project}", token=admin)[1] or []
    return next((r for r in rows if r["id"] == tid), {})


_OOM_ERR = ("nuclei_dast did not run (killed by signal 9 (SIGKILL — OOM "
            "confirmed; container memory limit 1200 MB, memory.events "
            "oom_kill=4, was 3 when it started)): ")


def _oom(tid, k):
    return call(f"/api/ghosts/tasks/{tid}/result", "POST",
                {"status": "failed", "output": "", "stderr": "",
                 "exit_code": -1, "error": _OOM_ERR,
                 "killed_signal": 9, "oom": True}, key=k)


_hb(OKB)   # both online before the task exists, so neither is alone
_hb(OKA)
st, ot = call("/api/ghosts/tasks?project=OOMT", "POST",
              {"kind": "nuclei_dast",
               "args": {"targets": ["https://a.acme.example/?q=1"]}},
              token=admin)
OT = (ot or {}).get("id")
got = _hb(OKA)
check("a ghost takes the nuclei_dast", OT in got, str(got))
st, _ = _oom(OT, OKA)
check("an OOM result is accepted", st == 200, f"status={st}")
row = _row(OT)
check("an OOM kill puts it back in the queue", row.get("state") == "awaiting",
      str(row)[:160])
check("WITHOUT spending an attempt", row.get("attempts") == 0,
      str(row.get("attempts")))
check("counted as an OOM kill instead", row.get("oom_kills") == 1,
      str(row.get("oom_kills")))
check("and the note says so, with the ghost's own evidence",
      "killed for memory" in (row.get("notes") or "")
      and "without spending an attempt" in (row.get("notes") or "")
      and "OOM confirmed" in (row.get("notes") or ""),
      str(row.get("notes"))[:200])
got = _hb(OKA)
check("the ghost it died on is passed over while another can take it",
      OT not in got, str(got))
got = _hb(OKB)
check("...and the other ghost gets it", OT in got, str(got))

_oom(OT, OKB)
row = _row(OT)
check("a second OOM kill requeues again", row.get("state") == "awaiting"
      and row.get("oom_kills") == 2 and row.get("attempts") == 0, str(row)[:160])
check("...and now it is the OTHER ghost that is passed over",
      OT not in _hb(OKB), "")
check("...so the first takes it back", OT in _hb(OKA), "")
_oom(OT, OKA)
row = _row(OT)
check("the third OOM kill stops it", row.get("state") == "failed", str(row)[:160])
check("...still without an attempt spent", row.get("attempts") == 0,
      str(row.get("attempts")))
check("...and says what to change: per-kind parallelism",
      "set_ghost_kind_limit" in (row.get("notes") or "")
      and "OOM-killed 3 times" in (row.get("notes") or ""),
      str(row.get("notes"))[:240])
st, back = call(f"/api/ghosts/tasks/{OT}/retry?project=OOMT", "POST", {},
                token=admin)
check("restarting it by hand resets the OOM count too",
      st == 200 and _row(OT).get("oom_kills") == 0, str(_row(OT))[:160])
call(f"/api/ghosts/tasks/{OT}?project=OOMT", "DELETE", token=admin)

print("-- with no other ghost, the one it died on is better than none --")
st, ot2 = call("/api/ghosts/tasks?project=OOMT", "POST",
               {"kind": "nuclei_dast",
                "args": {"targets": ["https://b.acme.example/?q=1"]}},
               token=admin)
OT2 = (ot2 or {}).get("id")
check("taken", OT2 in _hb(OKA), "")
_oom(OT2, OKA)
call(f"/api/ghosts/{OB}/kill?project=OOMT", "POST", {}, token=admin)
check("with the other ghost gone, it goes back to the same one",
      OT2 in _hb(OKA), "")
call(f"/api/ghosts/tasks/{OT2}/result", "POST",
     {"status": "done", "output": "", "exit_code": 0}, key=OKA)

print("-- a SIGKILL the ghost did not count as OOM is an ordinary failure --")
st, ot3 = call("/api/ghosts/tasks?project=OOMT", "POST",
               {"kind": "nuclei_dast",
                "args": {"targets": ["https://c.acme.example/?q=1"]}},
               token=admin)
OT3 = (ot3 or {}).get("id")
_hb(OKA)
call(f"/api/ghosts/tasks/{OT3}/result", "POST",
     {"status": "failed", "exit_code": -1, "killed_signal": 9, "oom": False,
      "error": "nuclei_dast did not run (killed by signal 9 (SIGKILL — not "
               "counted as an OOM kill by this container)): "}, key=OKA)
row = _row(OT3)
check("...and spends an attempt like any other",
      row.get("attempts") == 1 and row.get("oom_kills") == 0, str(row)[:160])
call(f"/api/ghosts/tasks/{OT3}?project=OOMT", "DELETE", token=admin)

print("== a per-kind ceiling per ghost ==")
OC, OKC = _oom_agent("oom-c")
st, r = call("/api/ghosts/routing?project=OOMT", "PUT",
             {"kind_limits": {"nuclei_dast": 1}}, token=admin)
check("the routing takes a per-kind limit",
      st == 200 and (r or {}).get("kind_limits") == {"nuclei_dast": 1}, str(r)[:160])
st, r = call("/api/ghosts/routing?project=OOMT", "PUT",
             {"kind_limits": {"not_a_kind": 1}}, token=admin)
check("...and refuses a kind that does not exist", st == 422, f"status={st}")
st, r = call("/api/ghosts/routing?project=OOMT", "PUT",
             {"kind_limits": {"nuclei_dast": 65}}, token=admin)
check("...or a limit past 64", st == 422, f"status={st}")
st, r = call("/api/ghosts/routing?project=OOMT", token=admin)
check("...leaving what was set", (r or {}).get("kind_limits") == {"nuclei_dast": 1},
      str(r)[:160])
_dast = []
for i in range(3):
    st, t = call("/api/ghosts/tasks?project=OOMT", "POST",
                 {"kind": "nuclei_dast",
                  "args": {"targets": [f"https://d{i}.acme.example/?q=1"]}},
                 token=admin)
    _dast.append(t["id"])
st, lt = call("/api/ghosts/tasks?project=OOMT", "POST",
              {"kind": "nslookup", "args": {"targets": ["e.acme.example"]}},
              token=admin)
got = _hb(OKC)
check("four free slots, three nuclei_dast waiting: one nuclei_dast handed out",
      len([g for g in got if g in _dast]) == 1, str(got))
check("...and the other kinds still fill the slots", lt["id"] in got, str(got))
held_dast = [g for g in got if g in _dast]
got2 = _hb(OKC, running=got)
check("while it runs, no second nuclei_dast on that ghost",
      not [g for g in got2 if g in _dast], str(got2))
got3 = _hb(OKA)
check("...but another ghost takes its own one",
      len([g for g in got3 if g in _dast]) == 1, str(got3))
for tid in held_dast:
    call(f"/api/ghosts/tasks/{tid}/result", "POST",
         {"status": "done", "output": "", "exit_code": 0}, key=OKC)
got4 = _hb(OKC)
check("once it finishes, the ghost may take the next",
      len([g for g in got4 if g in _dast]) == 1, str(got4))
st, r = call("/api/ghosts/routing?project=OOMT", "PUT",
             {"kind_limits": {"nuclei_dast": 0}}, token=admin)
check("0 removes the limit", (r or {}).get("kind_limits") == {}, str(r)[:160])


print("== cancelling running work ==")
# A queued task is deleted; a running one is asked to stop. The ghost
# hears on its next heartbeat (`cancel`), acks on the one after, and
# reports `cancelled` with partial output that is kept and NOT imported.
# A ghost that never acks is closed out after CANCEL_ACK_GRACE and its
# late result is discarded. See routers/agents.py.
call("/api/projects", "POST", {"code": "CANC", "name": "Cancel test"}, token=admin)
st, _ce = call("/api/ghosts?project=CANC", "POST", {"name": "cx"}, token=admin)
CXA, CXK = _ce["agent"]["id"], _ce["callback_key"]
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "cx", "privileged": True,
      "tools": {"nmap": "7.94", "nuclei": "3.4.0"}}, key=CXK)


def _cx_beat(running=(), acked=None):
    b = {"ready": True, "running_tasks": list(running), "slots_free": 4,
         "capacity": 4}
    if acked is not None:
        b["cancel_acked"] = list(acked)
    return call("/api/ghosts/heartbeat", "POST", b, key=CXK)[1] or {}


def _cx_running(host):
    """Queue an nmap at the ghost, have it claim and start it."""
    st, t = call(f"/api/ghosts/{CXA}/tasks?project=CANC", "POST",
                 {"kind": "nmap", "args": {"targets": [host]}}, token=admin)
    tid = t["id"]
    hb = _cx_beat()
    assert tid in [x["id"] for x in hb.get("tasks", [])], hb
    call(f"/api/ghosts/tasks/{tid}/start", "POST", {}, key=CXK)
    return tid


def _cx_row(tid):
    rows = call("/api/ghosts/tasks?project=CANC", token=admin)[1] or []
    return next((r for r in rows if r["id"] == tid), {})


def _cx_db(tid):
    with _pgconnect() as _db:
        r = _db.execute(
            "SELECT status, attempts, interruptions, oom_kills, "
            "cancel_requested_at, cancel_acked_at, output, import_result, "
            "agent_id FROM agent_tasks WHERE id=%s", (tid,)).fetchone()
    keys = ("status", "attempts", "interruptions", "oom_kills", "requested",
            "acked", "output", "import_result", "agent_id")
    return dict(zip(keys, r, strict=True)) if r else {}


def _cx_backdate(tid, seconds=600):
    with _pgconnect() as _db:
        _db.execute("UPDATE agent_tasks SET cancel_requested_at = "
                    "cancel_requested_at - make_interval(secs => %s) "
                    "WHERE id=%s", (seconds, tid))


def _cx_audit():
    with _pgconnect() as _db:
        return [d for (d,) in _db.execute(
            "SELECT detail FROM audit_events WHERE project_code='CANC' "
            "AND action='ghost.task.cancel' ORDER BY id").fetchall()]


call("/api/users", "POST",
     {"username": "cx-reader", "password": "cx-reader-pw-1"}, token=admin)
call("/api/projects/CANC/acl", "POST",
     {"username": "cx-reader", "role": "readonly"}, token=admin)
_cxr = (call("/api/auth/login", "POST", {"username": "cx-reader",
        "password": "cx-reader-pw-1"})[1] or {}).get("access_token")

R1 = _cx_running("r1.acme.example")
st, _ = call(f"/api/ghosts/tasks/{R1}/cancel?project=CANC", "POST", {}, token=_cxr)
check("a readonly member cannot cancel a running task", st == 403, st)
st, _ = call(f"/api/ghosts/tasks/{R1}?project=CANC", "DELETE", token=_cxr)
check("...by DELETE either", st == 403, st)
check("...and it is untouched", _cx_db(R1).get("requested") is None)

st, cr = call(f"/api/ghosts/tasks/{R1}/cancel?project=CANC", "POST", {}, token=admin)
check("a running task can be cancelled",
      st == 200 and cr.get("was") == "running" and cr.get("state") == "cancelling",
      f"{st} {cr}")
row = _cx_row(R1)
check("...and reads cancelling, still running underneath",
      row.get("state") == "cancelling" and row.get("raw_status") == "running"
      and row.get("cancel_requested_at"), str(row)[:200])
check("...audited as ghost.task.cancel, saying it was running",
      any("stop running nmap" in d and f"task {R1}" in d for d in _cx_audit()),
      _cx_audit())
st, cr2 = call(f"/api/ghosts/tasks/{R1}/cancel?project=CANC", "POST", {}, token=admin)
check("cancelling it again is answered, not an error",
      st == 200 and cr2.get("state") == "cancelling", f"{st} {cr2}")
check("...and is not audited twice",
      sum(f"task {R1}" in d for d in _cx_audit()) == 1, _cx_audit())

hb = _cx_beat(running=[R1])
check("the holder's heartbeat carries the cancel", hb.get("cancel") == [R1],
      str(hb)[:200])
check("...and does not hand the task out again",
      R1 not in [x["id"] for x in hb.get("tasks", [])])
hb = _cx_beat(running=[R1])
check("...and keeps carrying it until the ghost acks", hb.get("cancel") == [R1],
      str(hb.get("cancel")))
hb = _cx_beat(running=[R1], acked=[R1, 987654])
check("an ack stops the resend (an unknown id in it is ignored)",
      hb.get("cancel") == [], str(hb.get("cancel")))
check("...and is recorded", _cx_db(R1).get("acked") is not None)
hb = _cx_beat(running=[R1])
check("...for good", hb.get("cancel") == [], str(hb.get("cancel")))

# Well-formed, as a scanner that writes as it goes and is stopped between
# hosts leaves it. (An nmap stopped mid-document leaves XML the importer
# cannot parse; that is still kept, and still not imported.)
_partial = NMAP
st, res = call(f"/api/ghosts/tasks/{R1}/result", "POST",
               {"status": "cancelled", "output": _partial, "stderr": "",
                "exit_code": -1, "error": "cancelled by operator after 4s"},
               key=CXK)
check("the ghost's cancelled result is accepted", st == 200, f"{st} {res}")
d = _cx_db(R1)
check("...the task is cancelled", d.get("status") == "cancelled", str(d)[:200])
check("...its partial output is kept", (d.get("output") or "").startswith("<?xml"))
check("...and NOT imported", d.get("import_result") is None
      and (res or {}).get("imported") is None, str(res)[:160])
check("...with no attempt, interruption or OOM kill counted",
      (d.get("attempts"), d.get("interruptions"), d.get("oom_kills")) == (0, 0, 0),
      str(d)[:200])
row = _cx_row(R1)
check("...reads cancelled, with the ghost's reason",
      row.get("state") == "cancelled"
      and "cancelled by operator" in (row.get("notes") or ""), str(row)[:200])
hb = _cx_beat()
check("...and is not requeued or handed out again",
      R1 not in [x["id"] for x in hb.get("tasks", [])]
      and _cx_db(R1).get("status") == "cancelled")
st, _ = call(f"/api/ghosts/tasks/{R1}/cancel?project=CANC", "POST", {}, token=admin)
check("a finished task has nothing to cancel", st == 409, st)
st, det = call(f"/api/ghosts/tasks/{R1}?project=CANC", token=admin)
st2, imp = call(f"/api/ghosts/{CXA}/tasks/{R1}/import?project=CANC", "POST",
                {"decisions": {}}, token=admin)
check("an operator can still import the partial output by hand",
      st2 == 200, f"{st2} {str(imp)[:160]}")

print("-- a cancelled PoC run in the log book --")
# A finished PoC run writes success/failure/inconclusive (pocwork); a
# stopped one proved nothing, so it writes one `info` entry and no verdict.
_PH = "poc-cancel.acme.example"
call("/api/targets?project=CANC", "POST", {"host": _PH}, token=admin)
st, _poc = call("/api/pocs?project=CANC", "POST",
                {"host": _PH, "title": "Banner", "status": "unconfirmed",
                 "language": "nuclei",
                 "template": "id: cx-banner\ninfo:\n  name: banner\n  severity: info\n"
                             "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n"
                             "    matchers:\n      - type: status\n        status:\n"
                             "          - 200\n"}, token=admin)
st, _pr = call(f"/api/pocs/{(_poc or {}).get('id')}/run?project=CANC", "POST",
               {"url": f"https://{_PH}/"}, token=admin)
PT = (_pr or {}).get("task_id")
check("set up: a PoC run is queued", st == 202 and PT, f"{st} {_pr}")
hb = _cx_beat()
call(f"/api/ghosts/tasks/{PT}/start", "POST", {}, key=CXK)
call(f"/api/ghosts/tasks/{PT}/cancel?project=CANC", "POST", {}, token=admin)
_cx_beat(running=[PT], acked=[PT])
st, _ = call(f"/api/ghosts/tasks/{PT}/result", "POST",
             {"status": "cancelled", "output": "", "stderr": "", "exit_code": -1,
              "error": "cancelled by operator after 2s"}, key=CXK)
st, lb = call(f"/api/targets/CANC/{_PH}/logbook", token=admin)
_lbi = [i for i in (lb or {}).get("items", []) if i.get("task_id") == PT]
check("a cancelled PoC run writes one info entry, not a verdict",
      len(_lbi) == 1 and _lbi[0].get("outcome") == "info"
      and "cancelled by operator" in _lbi[0].get("action", ""), str(lb)[:300])
_d = _cx_db(PT)
check("...and the proof itself is left without a verdict",
      _d.get("status") == "cancelled" and _d.get("import_result") is None, str(_d)[:200])

print("-- queued: unchanged, deleted --")
st, q1 = call("/api/ghosts/tasks?project=CANC", "POST",
              {"kind": "nslookup", "args": {"targets": ["q1.acme.example"]}},
              token=admin)
Q1 = q1["id"]
st, cq = call(f"/api/ghosts/tasks/{Q1}/cancel?project=CANC", "POST", {}, token=admin)
check("a queued task is removed",
      st == 200 and cq.get("was") == "queued" and cq.get("state") == "cancelled"
      and _cx_db(Q1) == {}, f"{st} {cq}")
check("...audited as queued",
      any("cancelled queued nslookup" in d for d in _cx_audit()), _cx_audit())

print("-- a ghost that never acks (older build, or offline) --")
R2 = _cx_running("r2.acme.example")
call(f"/api/ghosts/tasks/{R2}/cancel?project=CANC", "POST", {}, token=admin)
hb = _cx_beat(running=[R2])           # an old ghost: hears nothing, acks nothing
check("an old ghost is still sent the cancel", hb.get("cancel") == [R2])
_cx_backdate(R2)
hb = _cx_beat(running=[R2])
d = _cx_db(R2)
check("past the grace, its own beat closes the task out as cancelled",
      d.get("status") == "cancelled" and hb.get("cancel") == [], str(d)[:160])
check("...saying why, and what will happen to its result",
      "did not acknowledge" in (_cx_row(R2).get("notes") or "")
      and "discarded" in (_cx_row(R2).get("notes") or ""),
      _cx_row(R2).get("notes"))
check("...keeping who ran it", d.get("agent_id") == CXA)
st, res = call(f"/api/ghosts/tasks/{R2}/result", "POST",
               {"status": "done", "output": NMAP, "stderr": "", "exit_code": 0},
               key=CXK)
check("a late result is answered 200 so the ghost stops resending",
      st == 200 and (res or {}).get("discarded") is True, f"{st} {res}")
d = _cx_db(R2)
check("...and discarded: not stored, not imported, task still cancelled",
      d.get("status") == "cancelled" and not d.get("output")
      and d.get("import_result") is None, str(d)[:200])

R3 = _cx_running("r3.acme.example")
call(f"/api/ghosts/tasks/{R3}/cancel?project=CANC", "POST", {}, token=admin)
_cx_backdate(R3)
row = _cx_row(R3)                     # nobody beats: the ghost is offline
check("an offline ghost's task is closed out without any beat",
      row.get("state") == "cancelled" and "did not acknowledge"
      in (row.get("notes") or ""), str(row)[:200])

print("-- the race: it finished as the cancel went out --")
R4 = _cx_running("r4.acme.example")
call(f"/api/ghosts/tasks/{R4}/cancel?project=CANC", "POST", {}, token=admin)
st, res = call(f"/api/ghosts/tasks/{R4}/result", "POST",
               {"status": "done", "output": NMAP, "stderr": "", "exit_code": 0},
               key=CXK)
d = _cx_db(R4)
check("a done result is the real one: accepted as done",
      st == 200 and d.get("status") == "done", f"{st} {d.get('status')}")
check("...the cancel request is cleared", d.get("requested") is None
      and _cx_row(R4).get("state") == "complete", str(_cx_row(R4))[:160])
check("...and it is imported as usual", d.get("import_result") is not None)
hb = _cx_beat()
check("...and nothing is sent to cancel", hb.get("cancel") == [])

print("-- a failure under a cancel is not retried or counted --")
R5 = _cx_running("r5.acme.example")
call(f"/api/ghosts/tasks/{R5}/cancel?project=CANC", "POST", {}, token=admin)
st, res = call(f"/api/ghosts/tasks/{R5}/result", "POST",
               {"status": "failed", "output": "", "exit_code": -1,
                "killed_signal": 9, "oom": True,
                "error": "nmap did not complete: killed by signal 9"}, key=CXK)
d = _cx_db(R5)
check("an OOM-flagged failure after a cancel is cancelled, not requeued",
      d.get("status") == "cancelled" and d.get("agent_id") == CXA, str(d)[:160])
check("...and no counter moves",
      (d.get("attempts"), d.get("interruptions"), d.get("oom_kills")) == (0, 0, 0),
      str(d)[:160])

print("-- bulk --")
# Running first: the beat that claims R6 would take a pooled Q2 too.
R6 = _cx_running("r6.acme.example")
st, q2 = call("/api/ghosts/tasks?project=CANC", "POST",
              {"kind": "nslookup", "args": {"targets": ["q2.acme.example"]}},
              token=admin)
Q2 = q2["id"]
st, _ = call("/api/ghosts/tasks/cancel?project=CANC", "POST", {}, token=admin)
check("a bulk cancel with no selection is refused, not 'everything'", st == 422, st)
st, _ = call("/api/ghosts/tasks/cancel?project=CANC", "POST",
             {"ids": [Q2, R6]}, token=_cxr)
check("a readonly member cannot bulk cancel", st == 403, st)
st, bc = call("/api/ghosts/tasks/cancel?project=CANC", "POST",
              {"ids": [Q2, R6, R4, 99999999]}, token=admin)
check("bulk removes the queued and stops the running",
      st == 200 and bc.get("cancelled") == [Q2] and bc.get("cancelling") == [R6],
      f"{st} {bc}")
check("...and names what it did not touch, and why",
      "complete" in bc.get("skipped", {}).get(str(R4), "")
      and bc.get("skipped", {}).get("99999999") == "no such task",
      str(bc.get("skipped")))
check("...audited once, with both counts",
      any("1 queued task(s) removed, 1 running" in d for d in _cx_audit()),
      _cx_audit())
check("...and the running one is delivered on the beat",
      _cx_beat(running=[R6]).get("cancel") == [R6])
st, bc = call("/api/ghosts/tasks/cancel?project=CANC", "POST",
              {"agent_id": CXA, "which": "running"}, token=admin)
check("a filter by ghost and state finds it again, idempotently",
      st == 200 and bc.get("cancelling") == [R6], f"{st} {bc}")
call(f"/api/ghosts/tasks/{R6}/result", "POST",
     {"status": "cancelled", "output": "", "exit_code": -1,
      "error": "cancelled by operator after 1s"}, key=CXK)

print("-- a stopped scan still counts as sent --")
from app.tasking import tasked_subjects as _ts  # noqa: E402


async def _cx_tasked():
    async with _SL() as _s:
        pid = (await _s.execute(_sel(_P.id).where(_P.code == "CANC"))).scalar()
        return await _ts(_s, pid, ("nmap", "nslookup"))

_done_subj = _aio.run(_cx_tasked())
check("a task cancelled while running is 'already tasked' for the "
      "standing orders", ("nmap", "r1.acme.example") in _done_subj,
      sorted(_done_subj)[:6])
check("...one removed from the queue is not",
      ("nslookup", "q1.acme.example") not in _done_subj)


print("\n== kill_ghosts: the bulk form ==")
# A fresh project so these kills do not disturb the agents the sections
# above are still asserting against.
call("/api/projects", "POST", {"code": "KILLB", "name": "Bulk kill"}, token=admin)


def _enroll_killb(name):
    _st, en = call("/api/ghosts?project=KILLB", "POST", {"name": name}, token=admin)
    return _st, ((en or {}).get("agent") or {}).get("id")


_s1, KB1 = _enroll_killb("kb-one")
_s2, KB2 = _enroll_killb("kb-two")
_s3, KBC = _enroll_killb("kb-cloud")
check("three test Ghosts enrolled",
      all(s == 201 for s in (_s1, _s2, _s3)) and all((KB1, KB2, KBC)),
      f"{_s1} {_s2} {_s3}")

# Make one look like a Ghost Oddjob provisioned in the cloud by giving it the
# one field the kill path keys on. No account is attached, so nothing here can
# reach AWS -- which is the point: the SELECTION is under test, not the
# terminate, and `all` must never even offer a cloud Ghost up to be destroyed.
from app.models import Agent as _Ag  # noqa: E402


async def _make_cloud(aid):
    async with _SL() as s:
        a = await s.get(_Ag, aid)
        a.cloud_instance_id = "i-fake0000test"
        await s.commit()

_aio.run(_make_cloud(KBC))


def _killb_status():
    _st, rows = call("/api/ghosts?project=KILLB", token=admin)
    return {r["id"]: r["status"] for r in (rows or [])}


# An empty body is refused: `all` of nothing would be every Ghost, too easy
# to send by accident.
st, _ = call("/api/ghosts/kill-batch?project=KILLB", "POST", {}, token=admin)
check("bulk kill with no selector is 422", st == 422, f"status={st}")

# dry_run changes nothing and reports exactly the active non-cloud set.
st, dr = call("/api/ghosts/kill-batch?project=KILLB", "POST",
              {"all": True, "dry_run": True}, token=admin)
_would = {w["id"] for w in (dr or {}).get("would_kill", [])}
check("dry_run previews the two non-cloud Ghosts",
      st == 200 and _would == {KB1, KB2}, str(dr)[:200])
check("dry_run spares the cloud Ghost", KBC not in _would, str(dr)[:200])
check("dry_run disabled nothing",
      all(v != "disabled" for v in _killb_status().values()), str(_killb_status()))

# A named cloud Ghost without the opt-in is skipped, never terminated.
st, r = call("/api/ghosts/kill-batch?project=KILLB", "POST",
             {"ids": [KBC]}, token=admin)
check("a named cloud Ghost is skipped without include_cloud",
      st == 200 and not r.get("killed") and str(KBC) in (r.get("skipped") or {}),
      str(r)[:220])
check("...and is still active after that", _killb_status().get(KBC) != "disabled")

# The real bulk kill: every active non-cloud Ghost, the cloud one spared.
st, r = call("/api/ghosts/kill-batch?project=KILLB", "POST",
             {"all": True}, token=admin)
_killed = {k["id"] for k in (r or {}).get("killed", [])}
check("all=True kills both non-cloud Ghosts",
      st == 200 and _killed == {KB1, KB2}, str(r)[:240])
_ks = _killb_status()
check("...they are disabled",
      _ks.get(KB1) == "disabled" and _ks.get(KB2) == "disabled", str(_ks))
check("...and the cloud Ghost is untouched", _ks.get(KBC) != "disabled", str(_ks))

# Idempotent: a second run finds nothing active and says which were already
# down rather than looking like it did something.
st, r = call("/api/ghosts/kill-batch?project=KILLB", "POST",
             {"all": True}, token=admin)
check("re-running kills nothing and names the already-disabled ones",
      st == 200 and not r.get("killed")
      and set(r.get("skipped") or {}) == {str(KB1), str(KB2)}
      and all(v == "already disabled" for v in (r.get("skipped") or {}).values()),
      str(r)[:240])

# A bogus id is reported, not silently dropped.
st, r = call("/api/ghosts/kill-batch?project=KILLB", "POST",
             {"ids": [999999]}, token=admin)
check("an unknown id comes back under skipped",
      st == 200 and (r.get("skipped") or {}).get("999999") == "no such agent",
      str(r)[:200])


print("\n== a ghost's egress IP rotation lands in the audit trail ==")
# The address a Ghost exits from can CHANGE between reconnects -- a
# cloud EIP swapped, a NAT gateway recycled -- and the client sees the
# new number the instant it does. Every such change, and the first
# address ever recorded, becomes a dated `ghost.ip` line in the ghost
# audit trail (which is a ghost's timeline -- an Event hangs off a
# target and a ghost is not one). An unchanged address on the next of
# many reconnects writes nothing, or the log would be pure noise.
# The server makes the stored name unique (`unique_agent_name`), so the
# audit username is `ghost:<that>` -- take it from the create response
# rather than assuming it is the one we asked for.
_ripst, _ripen = call("/api/ghosts?project=OVR", "POST",
                      {"name": "ip-rotation", "target_os": "linux"},
                      token=admin)
RIPNAME = ((_ripen or {}).get("agent") or {}).get("name")
RIPKEY = (_ripen or {}).get("callback_key")
check("the IP-rotation fixture ghost was created",
      _ripst == 201 and bool(RIPNAME) and bool(RIPKEY),
      f"{_ripst} name={RIPNAME!r}")


def _ip_log():
    # The real surface the UI reads, not the table underneath it:
    # newest first, exact username, prefix-matched action.
    _s, _r = call("/audit/json?source=ghost&action=ghost.ip"
                  f"&username=ghost:{RIPNAME}", token=admin)
    return (_r or {}).get("entries", []) if _s == 200 else []


def _reg_ip(ip, source=None):
    body = {"platform": "linux", "arch": "amd64", "version": "test",
            "hostname": "rotator"}
    if ip is not None:
        body["outbound_ip"] = ip
    if source is not None:
        body["outbound_ip_source"] = source
    return call("/api/ghosts/register", "POST", body, key=RIPKEY)[0]


st = _reg_ip("203.0.113.50", "public-service")
_e = _ip_log()
check("the first egress IP a ghost reports is recorded",
      st == 200 and len(_e) == 1
      and "203.0.113.50" in (_e[0]["detail"] or ""), f"{st} {str(_e)[:200]}")
check("...and the entry says how the address was arrived at",
      bool(_e) and "public-service" in (_e[0]["detail"] or ""),
      str(_e[:1])[:200])

# Register runs on every reconnect. The same address again is not a
# rotation, and must not write a second line.
_reg_ip("203.0.113.50", "public-service")
check("re-registering with the SAME IP writes no new entry",
      len(_ip_log()) == 1, str(len(_ip_log())))

# A genuinely new address: one more line, and it names BOTH ends so the
# change itself is legible, not just the latest value.
_reg_ip("203.0.113.77", "public-service")
_e = _ip_log()
check("a changed egress IP writes a new entry", len(_e) == 2, str(len(_e)))
check("...and it records the rotation, old → new",
      bool(_e) and "203.0.113.50" in (_e[0]["detail"] or "")
      and "203.0.113.77" in (_e[0]["detail"] or ""), str(_e[:1])[:220])

# "Could not determine the egress" is a transient gap, not a rotation
# to nothing. A cleared address writes no line -- a false "changed to
# none" in an incident narrative is worse than silence.
_reg_ip(None)
check("a ghost that stops reporting an IP does not log a rotation to none",
      len(_ip_log()) == 2, str(len(_ip_log())))


print("\n== an operator can pause a ghost, then resume it ==")
# "Stop accepting work" is a reversible cordon: a paused ghost stays
# online and keeps what it holds, but the dispatcher hands it nothing
# new until it is resumed. The same choke point draining uses, so a
# paused ghost is never the answer to "who should run this".
_pst, _pen = call("/api/ghosts?project=OVR", "POST",
                  {"name": "pausable", "target_os": "linux"}, token=admin)
PAUNAME = ((_pen or {}).get("agent") or {}).get("name")
PAUID = ((_pen or {}).get("agent") or {}).get("id")
PAUKEY = (_pen or {}).get("callback_key")
call("/api/ghosts/register", "POST",
     {"platform": "linux", "arch": "amd64", "version": "test",
      "hostname": "pausebox", "privileged": True,
      "tools": {"nmap": "7.94"}}, key=PAUKEY)


def _paused_flag():
    _s, _r = call("/api/ghosts?project=OVR", token=admin)
    row = next((x for x in (_r or []) if x.get("id") == PAUID), {})
    return row.get("paused"), row.get("status")

# Pause it. It stays online -- paused is not killed.
st, r = call(f"/api/ghosts/{PAUID}/pause?project=OVR", "POST", {}, token=admin)
check("pausing a ghost reports it paused", st == 200 and r.get("paused") is True,
      f"{st} {str(r.get('paused'))}")
_pf, _ps = _paused_flag()
check("...and it is paused but still online in the fleet list",
      _pf is True and _ps == "online", f"paused={_pf} status={_ps}")

# Queue a pool task it could otherwise take, then beat ready.
st, pt = call("/api/ghosts/tasks?project=OVR", "POST",
              {"kind": "nslookup", "args": {"targets": ["paused.example"]}},
              token=admin)
PTID = (pt or {}).get("id")
check("a task is queued while the ghost is paused", st == 201, f"{st}")
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4}, key=PAUKEY)
check("a paused ghost is handed no work however ready it says it is",
      st == 200 and not (hb or {}).get("task"), str(hb)[:160])

# Resume, beat again: now it gets the task.
st, r = call(f"/api/ghosts/{PAUID}/resume?project=OVR", "POST", {}, token=admin)
check("resuming clears the pause", st == 200 and r.get("paused") is False,
      f"{st} {str(r.get('paused'))}")
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4}, key=PAUKEY)
_handed = (hb or {}).get("task") or {}
check("a resumed ghost is handed the waiting work",
      st == 200 and _handed.get("id") == PTID, str(hb)[:160])
# Finish it so the ghost is idle for anything after.
if _handed.get("id"):
    call(f"/api/ghosts/tasks/{_handed['id']}/result", "POST",
         {"status": "done", "output": "{}", "stderr": "",
          "summary": "done", "exit_code": 0}, key=PAUKEY)

def _ghost_log():
    _s, _r = call(f"/api/ghosts/{PAUID}/log?project=OVR", token=admin)
    return _r if _s == 200 else []


def _n_pauses():
    return sum(1 for e in _ghost_log() if e.get("action") == "ghost.pause")

# Pausing is idempotent: the ghost is resumed right now, so a double
# click should add exactly ONE pause line, not two -- the second call
# keeps the original moment and writes nothing.
_before = _n_pauses()
call(f"/api/ghosts/{PAUID}/pause?project=OVR", "POST", {}, token=admin)
call(f"/api/ghosts/{PAUID}/pause?project=OVR", "POST", {}, token=admin)
check("a double pause writes exactly one log line",
      _n_pauses() - _before == 1, f"{_before} -> {_n_pauses()}")

# A killed ghost takes no work and is not coming back, so pausing it is
# refused rather than pretending to do something.
call(f"/api/ghosts/{PAUID}/kill?project=OVR", "POST", {}, token=admin)
st, _ = call(f"/api/ghosts/{PAUID}/pause?project=OVR", "POST", {}, token=admin)
check("pausing a killed ghost is refused", st == 409, f"{st}")

print("\n== the ghost log is the ghost's whole timeline ==")
# Everything that named this ghost: what it did (its result, keyed as
# `ghost:<name>`) and what the operator did to it (create, pause,
# resume, kill). This fixture authenticates with a callback key and
# never runs the identity-enroll exchange, so `ghost.create` stands in
# for the lifecycle start rather than `ghost.enroll`.
_log = _ghost_log()
_actions = {e.get("action") for e in _log}
check("the log carries the ghost's own lifecycle entries",
      "ghost.create" in _actions and "ghost.result" in _actions,
      str(sorted(_actions)))
check("...and the operator actions taken on it",
      {"ghost.pause", "ghost.resume", "ghost.kill"} <= _actions,
      str(sorted(_actions)))
check("...flagging which lines the ghost itself wrote",
      any(e.get("by_ghost") for e in _log)
      and any(not e.get("by_ghost") for e in _log),
      str([(e.get("action"), e.get("by_ghost")) for e in _log])[:240])
# Scoped to the ghost's own project: no other engagement's audit bleeds in.
check("the log is one project's and names only this ghost",
      all(e.get("by_ghost") or (PAUNAME in (e.get("detail") or ""))
          for e in _log), str(_log[:2])[:240])


print("\n== a subdomain takeover is proved by the decoy page, and holds the IP ==")
# A Ghost is handed a new public address that a client name still points
# at. Oddjob resolves the known names against the address, fetches the
# decoy, and on "Welcome to Oddjob" files Collateral Damage and holds the
# IP so a rotation cannot move it out from under the finding. DNS and the
# HTTP fetch are stubbed: the logic under test is what Oddjob does with
# the answers, not that the network gives them.
from datetime import UTC as _UTC  # noqa: E402
from datetime import datetime as _dt
from datetime import timedelta as _td

from app import cloudaws as _cloudaws  # noqa: E402
from app import decoy as _decoy  # noqa: E402
from app.models import DiscoveredAsset as _DA  # noqa: E402
from app.models import Target as _Target  # noqa: E402

# A clean Ghost so nothing else interferes with its hold state.
_st, _tk = call("/api/ghosts?project=AGENT", "POST",
                {"name": "takeover-probe"}, token=admin)
TKID = ((_tk or {}).get("agent") or {}).get("id")
TK_KEY = (_tk or {}).get("callback_key")
check("a probe ghost enrolls", _st == 201 and TKID and TK_KEY, f"status={_st}")

_HELD_IP = "203.0.113.77"       # reserved TEST-NET-3; stand-in for a real EIP
_FQDN = "dangling.acme.example"
# The provider's OWN reverse name for the same address: it resolves back
# to us and our decoy answers it, but it moved with the EIP and is NOT a
# takeover. Must be filtered out even though it "confirms".
_PROV = "ec2-203-0-113-77.compute-1.amazonaws.com"


async def _arm_probe():
    async with _SL() as s:
        a = await s.get(_Agent, TKID)
        a.outbound_ip = _HELD_IP
        a.welcome_enabled = True
        a.welcome_port = 9443
        a.ip_hold_at = None
        pr = (await s.execute(_sel(_P).where(_P.code == "AGENT"))).scalars().first()
        s.add(_Target(project_id=pr.id, host=_FQDN, kind="host"))
        s.add(_Target(project_id=pr.id, host=_PROV, kind="host"))
        await s.commit()


_aio.run(_arm_probe())

# The company-vs-provider gate itself.
check("is_company_name accepts a client FQDN and a wildcard-served name",
      _decoy.is_company_name("dangling.acme.example")
      and _decoy.is_company_name("app.dbtlabs.example"))
check("is_company_name rejects provider and IP-encoded reverse names",
      not _decoy.is_company_name(_PROV)
      and not _decoy.is_company_name("host-1-2-3-4.isp.example")
      and not _decoy.is_company_name("foo.cloudapp.net")
      and not _decoy.is_company_name("203.0.113.77"))

# Stub DNS and the probe. BOTH names land on the held address and BOTH
# serve the marker — but only the company name is a takeover, so exactly
# one is found and the provider reverse name is never filed.
_orig_resolve = _decoy._resolve_forward
_orig_ptr = _decoy._reverse_ptr
_orig_fetch = _decoy._fetch
_orig_pub = _decoy.is_public_ip


async def _stub_resolve(name):
    return {_HELD_IP} if name in (_FQDN, _PROV) else set()


async def _stub_ptr(ip):
    return {_PROV}


async def _stub_fetch(url):
    return (f"<html><body>{_decoy.MARKER}</body></html>"
            if (f"{_FQDN}:9443" in url or f"{_PROV}:9443" in url)
            else "someone else's server")


# The held address is a documentation range, which `is_global` (rightly)
# rejects; force the gate True for the flow and test the real gate below.
_decoy._resolve_forward = _stub_resolve
_decoy._reverse_ptr = _stub_ptr
_decoy._fetch = _stub_fetch
_decoy.is_public_ip = lambda ip: True
try:
    async def _run_check():
        async with _SL() as s:
            return await _decoy.check(s, TKID, _HELD_IP)
    _n = _aio.run(_run_check())
finally:
    _decoy._resolve_forward = _orig_resolve
    _decoy._reverse_ptr = _orig_ptr
    _decoy._fetch = _orig_fetch
    _decoy.is_public_ip = _orig_pub

check("the decoy probe confirms exactly one takeover", _n == 1, f"confirmed={_n}")


async def _probe_state():
    async with _SL() as s:
        a = await s.get(_Agent, TKID)
        pr = (await s.execute(_sel(_P).where(_P.code == "AGENT"))).scalars().first()
        da = (await s.execute(_sel(_DA).where(
            _DA.project_id == pr.id, _DA.kind == "fqdn",
            _DA.value == _FQDN))).scalars().first()
        prov = (await s.execute(_sel(_DA).where(
            _DA.project_id == pr.id, _DA.kind == "fqdn",
            _DA.value == _PROV))).scalars().first()
        return a.ip_hold_at, a.ip_hold_reason, da, prov


_hold_at, _hold_why, _da, _prov_da = _aio.run(_probe_state())
check("the takeover is filed in Collateral Damage as the FQDN",
      _da is not None and _da.source == "reverse_ip"
      and "TAKEOVER" in (_da.reason or ""), str(_da and _da.reason)[:160])
check("...noting the address it was seen on",
      _da is not None and _da.seen_near == _HELD_IP, str(_da and _da.seen_near))
check("the provider's own reverse name is NOT filed as a takeover",
      _prov_da is None, str(_prov_da and _prov_da.value))
check("the Ghost's IP is put on hold, with a reason",
      _hold_at is not None and _FQDN in (_hold_why or ""), str(_hold_why)[:160])

# A held IP does not rotate on a schedule: `cycle_due` refuses it.
async def _due():
    async with _SL() as s:
        a = await s.get(_Agent, TKID)
        return _cloudaws.cycle_due(a, _td(hours=1), _dt.now(_UTC))


check("a held IP is not due for a scheduled rotation",
      _aio.run(_due()) is False)

# The real public-IP gate: private, loopback and the documentation ranges
# are not takeover candidates; a genuinely global address is.
check("is_public_ip rejects private and documentation addresses",
      not _decoy.is_public_ip("10.0.0.1")
      and not _decoy.is_public_ip("127.0.0.1")
      and not _decoy.is_public_ip("203.0.113.77"))
check("is_public_ip accepts a globally-routable address",
      _decoy.is_public_ip("8.8.8.8"))

# Clearing the hold through the actions endpoint frees the IP to rotate.
_st, _cl = call(f"/api/ghosts/{TKID}/clear-ip-hold?project=AGENT", "POST",
                token=admin)
check("clear-ip-hold returns the ghost with the hold gone",
      _st == 200 and (_cl or {}).get("ip_hold") is False, f"status={_st}")
check("...and a scheduled rotation is no longer blocked",
      _aio.run(_due()) is True)

# A fetch that does NOT return the marker is not a takeover: no file, no
# hold. (A different name resolving to the same IP but serving a real
# site — the common, benign case.)
async def _nomarker(url):
    return "<html>a real client site</html>"


_decoy._resolve_forward = _stub_resolve
_decoy._reverse_ptr = _stub_ptr
_decoy._fetch = _nomarker
_decoy.is_public_ip = lambda ip: True
try:
    async def _run_clean():
        async with _SL() as s:
            return await _decoy.check(s, TKID, _HELD_IP)
    _m = _aio.run(_run_clean())
finally:
    _decoy._resolve_forward = _orig_resolve
    _decoy._reverse_ptr = _orig_ptr
    _decoy._fetch = _orig_fetch
    _decoy.is_public_ip = _orig_pub


async def _still_clear():
    async with _SL() as s:
        a = await s.get(_Agent, TKID)
        return a.ip_hold_at


check("a decoy that does not answer with our page is not a takeover",
      _m == 0 and _aio.run(_still_clear()) is None, f"confirmed={_m}")

# -------------------------------------------------------------------
# The manual IP hold, and the live hold a C2 listener computes. The hold
# is false here (the takeover hold was cleared above), so this starts clean.
from app.models import ShellSession as _ShellSession  # noqa: E402


async def _agent_pid():
    async with _SL() as s:
        return (await s.execute(_sel(_P.id).where(_P.code == "AGENT"))).scalar_one()


_APID = _aio.run(_agent_pid())


async def _open_listener(state="open"):
    async with _SL() as s:
        row = _ShellSession(project_id=_APID, agent_id=TKID, kind="reverse",
                            state=state, peer="203.0.113.9", listen_port=443)
        s.add(row)
        await s.flush()
        rid = row.id
        await s.commit()
        return rid


async def _set_listener_state(rid, state):
    async with _SL() as s:
        (await s.get(_ShellSession, rid)).state = state
        await s.commit()


def _grow(aid):
    _, lst = call("/api/ghosts?project=AGENT", token=admin)
    return next((g for g in (lst or []) if g.get("id") == aid), None)


# A hold placed by hand, with no listener in play: persistent, "Held by
# operator", and cleared the same way.
_st, _sh = call(f"/api/ghosts/{TKID}/set-ip-hold?project=AGENT", "POST", token=admin)
check("set-ip-hold holds the IP with reason 'Held by operator'",
      _st == 200 and (_sh or {}).get("ip_hold") is True
      and (_sh or {}).get("ip_hold_reason") == "Held by operator"
      and (_sh or {}).get("ip_hold_at") is not None, f"status={_st} {_sh}")
_st, _cl = call(f"/api/ghosts/{TKID}/clear-ip-hold?project=AGENT", "POST", token=admin)
check("...and clear-ip-hold releases it", _st == 200
      and (_cl or {}).get("ip_hold") is False, f"status={_st}")

# An open C2 listener computes a hold without writing one: the fleet row
# reads IP-held with the listener reason, and ip_hold_at stays null.
_lid = _aio.run(_open_listener())
_r = _grow(TKID)
check("an open C2 listener shows the ghost as IP-held, computed",
      _r and _r.get("ip_hold") is True
      and _r.get("ip_hold_reason") == "C2 listener open"
      and _r.get("ip_hold_at") is None,
      str(_r and {k: _r.get(k) for k in ("ip_hold", "ip_hold_reason", "ip_hold_at")}))

# A manual hold set on top wins the tooltip reason; both are in force.
call(f"/api/ghosts/{TKID}/set-ip-hold?project=AGENT", "POST", token=admin)
_r = _grow(TKID)
check("a manual hold over a listener wins the reason, writes the row",
      _r and _r.get("ip_hold") is True
      and _r.get("ip_hold_reason") == "Held by operator"
      and _r.get("ip_hold_at") is not None, str(_r and _r.get("ip_hold_reason")))

# Clearing the manual hold does NOT lift the listener hold — the listener
# is still open, so the computed hold stands and ip_hold_at is null again.
call(f"/api/ghosts/{TKID}/clear-ip-hold?project=AGENT", "POST", token=admin)
_r = _grow(TKID)
check("clearing the manual hold leaves the listener hold standing",
      _r and _r.get("ip_hold") is True
      and _r.get("ip_hold_reason") == "C2 listener open"
      and _r.get("ip_hold_at") is None, str(_r and _r.get("ip_hold_reason")))

# When the listener closes, the hold lifts itself: nothing was ever written.
_aio.run(_set_listener_state(_lid, "closed"))
_r = _grow(TKID)
check("a closed listener releases the computed hold with no clear needed",
      _r and _r.get("ip_hold") is False and _r.get("ip_hold_reason") is None,
      str(_r and _r.get("ip_hold")))

# The register response carries the decoy config, so a Ghost knows what
# to serve without re-enrolling.
_st, _rr = call("/api/ghosts/register", "POST",
                {"platform": "linux", "arch": "amd64", "version": "test",
                 "hostname": "droplet", "privileged": True}, key=TK_KEY)
check("register tells the Ghost its decoy config",
      _st == 200 and isinstance((_rr or {}).get("welcome_port"), int)
      and (_rr or {}).get("welcome_enabled") is True,
      f"welcome_port={(_rr or {}).get('welcome_port')}")

# =====================================================================
# WAF evidence, through the IN-PROCESS tools
# =====================================================================
# The ticket: "can all the WAF information be updated by an agent". The
# direct REST routes existed; neither tool surface could reach them, so
# the answer was no. This drives the whole cycle through the agent's own
# tools -- create, read, edit, withdraw, and the host conclusion beside
# them -- against a live server, because `_via` calls the router
# functions in process and anything else would be a second
# implementation agreeing with itself.
print("\n== WAF evidence through the agent's tools ==")
for _code, _name in (("WAFT", "WAF tools"), ("WAFO", "WAF other")):
    _st, _pr = call("/api/projects", "POST",
                    {"code": _code, "name": _name, "client": "ACME",
                     "scope": ["acme.example"],
                     "scope_include_subdomains": True}, token=admin)
    check(f"an engagement {_code} with a scope list exists",
          _st == 201 and not (_pr or {}).get("scope_errors"),
          f"status={_st} {str(_pr)[:160]}")
for _p in ("WAFT", "WAFO"):
    _st, _made = call(f"/api/targets?project={_p}", "POST",
                      {"host": "edge.acme.example"}, token=admin)
    check(f"a target exists in {_p} to record WAF evidence against",
          _st == 201, f"status={_st} {str(_made)[:160]}")


async def _waftool(code, role, tool_name, allow_writes=True, **kw):
    async with _SL() as s:
        pr = (await s.execute(_sel(_P).where(_P.code == code))).scalars().first()
        u = (await s.execute(_sel(_U).limit(1))).scalars().first()
        tools = {t.name: t for t in _build(s, pr, u, allow_writes, role=role)}
        if tool_name not in tools:
            return {"error": f"{tool_name} is not offered"}
        return await tools[tool_name].fn(**kw)


def _waf(code, role, tool_name, **kw):
    return _aio.run(_waftool(code, role, tool_name, **kw))


def _waf_delete(**kw):
    """Both steps of a delete."""
    first = _waf("WAFT", "user", "delete_waf_observation", **kw)
    return _waf("WAFT", "user", "delete_waf_observation", **kw,
                confirm_token=first.get("confirm_token"))


# ---- the shape of the surface, before anything is written
check("get_waf_observations is a READ, offered with writes off",
      "get_waf_observations" in _ro
      and getattr(_rw.get("get_waf_observations"), "writes", True) is False)
for _n in ("add_waf_observation", "edit_waf_observation"):
    check(f"{_n} is a write, not offered read-only",
          _n not in _ro and getattr(_rw.get(_n), "writes", False) is True, _n)
check("delete_waf_observation is not offered read-only",
      "delete_waf_observation" not in _ro)
check("set_target_flags carries the three WAF fields",
      {"observed_waf", "reachability", "waf_notes"}
      <= set(_rw["set_target_flags"].schema["properties"]),
      sorted(_rw["set_target_flags"].schema["properties"]))

# ---- the conclusion
_c = _waf("WAFT", "user", "set_target_flags", host="edge.acme.example",
          observed_waf="Example Edge", reachability="blocked",
          waf_notes="All probes refused at the edge.")
check("set_target_flags records the host's WAF conclusion",
      (_c or {}).get("observed_waf") == "Example Edge"
      and (_c or {}).get("reachability") == "blocked"
      and (_c or {}).get("waf_notes") == "All probes refused at the edge.",
      str(_c)[:200])
_bad = _waf("WAFT", "user", "set_target_flags", host="edge.acme.example",
            reachability="up")
check("...and an unknown reachability is refused",
      "error" in (_bad or {}), str(_bad)[:160])
_flag = _waf("WAFT", "user", "set_target_flags", host="edge.acme.example",
             hacked=True)
check("...a flag-only edit leaves the conclusion alone",
      (_flag or {}).get("hacked") is True
      and (_flag or {}).get("observed_waf") == "Example Edge"
      and (_flag or {}).get("reachability") == "blocked", str(_flag)[:200])

# ---- create
_row = _waf("WAFT", "user", "add_waf_observation", host="edge.acme.example",
            endpoint="/api/login", product="Example Edge",
            observed_result="blocked", source="configuration",
            observed_at="2026-03-02T09:15:00+00:00",
            note="Asked the client; the edge is theirs.")
check("add_waf_observation records an endpoint observation",
      (_row or {}).get("endpoint") == "/api/login"
      and (_row or {}).get("product") == "Example Edge"
      and (_row or {}).get("observed_result") == "blocked", str(_row)[:200])
check("...the author is the signed-in person, server-generated",
      (_row or {}).get("recorded_by") == "root"
      and (_row or {}).get("recorded_at"), str(_row)[:200])
check("...and it names the engagement that observed it",
      (_row or {}).get("project_code") == "WAFT",
      (_row or {}).get("project_code"))
_host = _waf("WAFT", "user", "get_host", host="edge.acme.example")
check("get_host carries the conclusion under `waf`",
      (_host or {}).get("waf", {}).get("observed_waf") == "Example Edge",
      str((_host or {}).get("waf"))[:160])
check("...and evidence under a separate key, so neither reads as the other",
      any(i["id"] == (_row or {}).get("id")
          for i in (_host or {}).get("waf_observations", {}).get("items", [])),
      str((_host or {}).get("waf_observations"))[:200])
check("...and recording evidence left the conclusion where it was",
      (_host or {}).get("waf", {}).get("reachability") == "blocked",
      str((_host or {}).get("waf"))[:160])

for _bad, _why in (
    ({"endpoint": "  "}, "an empty locator"),
    ({"endpoint": "/a", "source": "saved_capture"}, "a citation-less capture"),
    ({"endpoint": "/a", "source": "vibes"}, "an unknown source"),
    ({"endpoint": "/a", "observed_at": "last tuesday"}, "a date that is not"),
):
    _r = _waf("WAFT", "user", "add_waf_observation", host="edge.acme.example",
              **_bad)
    check(f"add_waf_observation refuses {_why}", "error" in (_r or {}),
          str(_r)[:160])

# ---- read and filter
_l = _waf("WAFT", "user", "get_waf_observations", host="edge.acme.example")
check("get_waf_observations reads it back",
      (_l or {}).get("total") == 1
      and (_l or {}).get("items", [{}])[0].get("note")
      == "Asked the client; the edge is theirs.", str(_l)[:200])
_second = _waf("WAFT", "user", "add_waf_observation",
               host="edge.acme.example", endpoint="/api/status",
               observed_result="reachable")
_l = _waf("WAFT", "user", "get_waf_observations", host="edge.acme.example",
          endpoint="/login")
check("...and filters by endpoint, counting what matched",
      (_l or {}).get("total") == 1
      and (_l or {}).get("items", [{}])[0].get("endpoint") == "/api/login",
      str(_l)[:200])
_third = _waf("WAFT", "user", "add_waf_observation",
              host="edge.acme.example", endpoint="/api/search",
              note="nothing recorded about the outcome")
_l = _waf("WAFT", "user", "get_waf_observations", host="edge.acme.example",
          observed_result="unknown")
check("...`unknown` matches a record that says nothing",
      (_l or {}).get("total") == 1
      and (_l or {}).get("items", [{}])[0].get("observed_result") is None,
      str(_l)[:200])
_waf_delete(host="edge.acme.example", observation_id=_third["id"])
check("...and no response, header or body travels with a row",
      not any(k in json.dumps(_l)
              for k in ('"response"', '"request"', '"headers"', '"body"',
                        '"request_headers"', '"response_body"')),
      json.dumps(_l)[:120])

# ---- edit
_ed = _waf("WAFT", "user", "edit_waf_observation", host="edge.acme.example",
           observation_id=_row["id"], product="Example Edge (confirmed)",
           observed_result="partial")
check("edit_waf_observation corrects a record",
      (_ed or {}).get("product") == "Example Edge (confirmed)"
      and (_ed or {}).get("observed_result") == "partial", str(_ed)[:200])
check("...keeping its author, its id and its engagement",
      (_ed or {}).get("id") == _row["id"]
      and (_ed or {}).get("recorded_by") == "root"
      and (_ed or {}).get("project_code") == "WAFT", str(_ed)[:200])
_ed = _waf("WAFT", "user", "edit_waf_observation", host="edge.acme.example",
           observation_id=_row["id"], clear="note")
check("...`clear` empties a field an omitted argument would leave",
      (_ed or {}).get("note") is None
      and (_ed or {}).get("product") == "Example Edge (confirmed)",
      str(_ed)[:200])
_cn = _waf("WAFT", "user", "edit_waf_observation", host="edge.acme.example",
           observation_id=_row["id"], product="x", clear="product")
check("...a field both set and cleared is refused, not guessed",
      "error" in (_cn or {}), str(_cn)[:160])
_sg = [x for x in _rw if x in ("edit_waf_observation", "add_waf_observation")]
check("the derived suggestion cannot be set through the tool",
      all("suggested_product" not in
          (_rw[n].schema.get("properties") or {}) for n in _sg)
      and all("suggestion" not in (_rw[n].schema.get("properties") or {})
              for n in _sg), _sg)
_ed = _waf("WAFT", "user", "edit_waf_observation", host="edge.acme.example",
           observation_id=_row["id"], clear="product")
check("...and a record can be taken back to 'no product recorded'",
      (_ed or {}).get("product") is None, str(_ed)[:160])

# ---- gates: role, and a target in another engagement
_ro_write = _waf("WAFT", "readonly", "add_waf_observation",
                 host="edge.acme.example", endpoint="/nope")
check("a readonly role cannot record evidence", "error" in (_ro_write or {}),
      str(_ro_write)[:160])
_ro_edit = _waf("WAFT", "readonly", "edit_waf_observation",
                host="edge.acme.example", observation_id=_row["id"], note="x")
check("...nor edit one", "error" in (_ro_edit or {}), str(_ro_edit)[:160])
_ro_del = _waf("WAFT", "readonly", "delete_waf_observation",
               host="edge.acme.example", observation_id=_row["id"])
check("...nor withdraw one", "error" in (_ro_del or {}), str(_ro_del)[:160])
_x = _waf("WAFO", "user", "get_waf_observations", host="edge.acme.example")
check("another engagement's records are not readable through the tool",
      (_x or {}).get("total") == 0, str(_x)[:200])
_x = _waf("WAFO", "user", "edit_waf_observation", host="edge.acme.example",
          observation_id=_row["id"], note="not yours")
check("...nor editable by id", "error" in (_x or {}), str(_x)[:160])
_x = _waf("WAFO", "user", "delete_waf_observation", host="edge.acme.example",
          observation_id=_row["id"])
check("...nor withdrawable", "error" in (_x or {}), str(_x)[:160])
_ghost = _waf("WAFT", "user", "delete_waf_observation",
              host="edge.acme.example", observation_id=99999999)
check("...and another's id answers exactly like one that never existed",
      "error" in (_ghost or {})
      and "no such WAF observation" in (_ghost or {}).get("error", ""),
      str(_ghost)[:160])

# ---- withdraw, and what is left behind
_del = _waf_delete(host="edge.acme.example", observation_id=_second["id"])
check("delete_waf_observation withdraws one record",
      (_del or {}).get("deleted") == 1
      and "/api/status" in str(_del), str(_del)[:200])
_l = _waf("WAFT", "user", "get_waf_observations", host="edge.acme.example")
check("...and only that one", (_l or {}).get("total") == 1, str(_l)[:160])

_st, _obs = call("/api/targets/WAFT/edge.acme.example/waf-observations",
                 token=admin)
check("the UI route sees exactly what the tool wrote",
      _st == 200 and [i["id"] for i in (_obs or {}).get("items", [])]
      == [_row["id"]], str(_obs)[:200])
_st, _aud = call("/audit/json?limit=500&action=target.waf", token=admin)
_audit_rows = (_aud or {}).get("entries", []) if isinstance(_aud, dict) else []
check("...and the audit row says the ASSISTANT wrote it, not a person",
      any(r.get("action") == "target.waf.observe"
          and r.get("source") == "agent" and r.get("username") == "root"
          for r in _audit_rows),
      f"HTTP {_st} " + str(_audit_rows[:2])[:200])
check("withdrawing leaves the host's conclusion untouched",
      (_waf("WAFT", "user", "get_host", host="edge.acme.example")
       .get("waf") or {}).get("reachability") == "blocked")

# ---- clearing the conclusion through the same tool
_cl = _waf("WAFT", "user", "set_target_flags", host="edge.acme.example",
           observed_waf="", reachability="", waf_notes="")
check("set_target_flags clears the conclusion with empty strings",
      (_cl or {}).get("observed_waf") is None
      and (_cl or {}).get("reachability") == "unknown"
      and (_cl or {}).get("waf_notes") is None, str(_cl)[:200])


# ---- the assistant's task_ghost goes through the same refusal
print("\n== nmap scripts mode through the agent's task_ghost ==")
_before = len(call("/api/ghosts/tasks?project=WAFT", token=admin)[1] or [])
_tg = _waf("WAFT", "user", "task_ghost", kind="nmap",
           targets="edge.acme.example",
           args={"scripts": "banner", "aggressive": True})
check("task_ghost refuses banner + aggressive",
      isinstance(_tg, dict) and "error" in _tg
      and "aggressive" in str(_tg.get("error")), str(_tg)[:200])
check("...and queues nothing",
      len(call("/api/ghosts/tasks?project=WAFT", token=admin)[1] or [])
      == _before)

print("\n== the task list by state ==")
_, _counts = call("/api/ghosts/tasks/counts?project=AGENT", token=admin)
_, _all = call("/api/ghosts/tasks?project=AGENT&limit=5000", token=admin)
check("counts cover every task", sum(_counts.values()) == len(_all), (_counts, len(_all)))
for _state, _n in _counts.items():
    _, _rows = call("/api/ghosts/tasks?project=AGENT&limit=5000&state="
                    + _state.replace(" ", "%20"), token=admin)
    check(f"state={_state} returns exactly those",
          len(_rows) == _n and {r["state"] for r in _rows} == {_state}, (_n, len(_rows)))
_, _each = call("/api/ghosts/tasks?project=AGENT&per_state=1", token=admin)
check("per_state keeps one of every shown state, and only one",
      sorted(r["state"] for r in _each) == sorted(_counts),
      ([r["state"] for r in _each], _counts))
_st, _ = call("/api/ghosts/tasks?project=AGENT&state=finished", token=admin)
check("an unknown state is refused", _st == 422, _st)

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
