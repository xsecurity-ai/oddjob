"""One task, one ghost: the hand-over under concurrent heartbeats.

The hand-over in `heartbeat` read the queue and then wrote `agent_id`
onto the rows it had read, with nothing to stop a second heartbeat
reading the same rows in between. Ten ghosts checking in together on a
deep queue of fast tasks was enough: on one engagement roughly a
thousand tasks in twenty minutes were given to two or three ghosts
each. Every copy RAN -- the client was scanned once per copy -- and
every copy but the last writer's was refused with "no such task for
this agent" when it reported, so its result was thrown away.

HTTP only, on purpose. This suite runs in the Postgres CI job, which is
the only place the race exists: SQLite serialises writers on the file,
so the same sequence there never interleaves and this suite passes on
SQLite whether or not the claim is atomic. It is in runtests.py anyway,
so a change that breaks the hand-over outright still fails locally.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import threading
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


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


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "RACE", "name": "Claim race"}, token=admin)

# Eight ghosts at the project's default five slots each: exactly forty
# slots, so forty tasks drain in one round if nothing is handed out
# twice, and every heartbeat in a round competes for the same rows.
GHOSTS, SLOTS = 8, 5
TASKS = GHOSTS * SLOTS

print("== enrolment ==")
keys = []
for i in range(GHOSTS):
    st, g = call("/api/ghosts?project=RACE", "POST", {"name": f"racer-{i}"},
                 token=admin)
    k = (g or {}).get("callback_key")
    call("/api/ghosts/register", "POST",
         {"platform": "linux", "arch": "amd64", "version": "test",
          "hostname": f"racer-{i}", "privileged": False}, key=k)
    keys.append(k)
check(f"{GHOSTS} ghosts enrolled", len(keys) == GHOSTS and all(keys), str(len(keys)))


def run_round(n_tasks, rounds):
    """Queue `n_tasks` pooled tasks, then have every ghost beat at once.

    -> {key: [task ids it was handed]}. Each ghost reports what it is
    holding as running, so the server never releases anything back to
    the pool mid-test and a second hand-out can only be the race.
    """
    queued = set()
    for i in range(n_tasks):
        st, t = call("/api/ghosts/tasks?project=RACE", "POST",
                     {"kind": "nslookup",
                      "args": {"targets": [f"h{i}.acme.example"]}},
                     token=admin)
        if st == 201:
            queued.add(t["id"])
    handed = {k: [] for k in keys}
    for _ in range(rounds):
        # A barrier, so the heartbeats leave together rather than in
        # thread start order -- that is the whole condition under test.
        gate = threading.Barrier(len(keys))

        def beat(k, gate=gate):
            body = {"ready": True, "slots_free": SLOTS, "capacity": SLOTS,
                    "running_tasks": list(handed[k])}
            gate.wait()
            _st, hb = call("/api/ghosts/heartbeat", "POST", body, key=k)
            handed[k].extend(t["id"] for t in ((hb or {}).get("tasks") or []))

        threads = [threading.Thread(target=beat, args=(k,)) for k in keys]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
    return queued, handed


def finish_all(handed):
    """Report everything, so the next scenario starts with free slots."""
    for k, ids in handed.items():
        for tid in ids:
            call(f"/api/ghosts/tasks/{tid}/result", "POST",
                 {"status": "done", "output": "[]", "stderr": "",
                  "summary": "done", "exit_code": 0}, key=k)


for attempt in range(3):
    print(f"== concurrent heartbeats, pass {attempt + 1} ==")
    queued, handed = run_round(TASKS, rounds=3)
    check("all tasks queued", len(queued) == TASKS, str(len(queued)))
    every = [i for ids in handed.values() for i in ids]
    dupes = sorted({i for i in every if every.count(i) > 1})
    check("no task is handed to two ghosts", not dupes,
          f"{len(dupes)} handed out more than once: {dupes[:10]}")
    check("every task handed out was one that was queued",
          set(every) <= queued, str(sorted(set(every) - queued)[:10]))
    check("and the queue drained rather than being refused",
          set(every) == queued, f"{len(set(every))} of {len(queued)} handed out")

    # The server's record agrees with what each ghost was told. A ghost
    # handed a task it does not own is exactly the one whose result is
    # refused later.
    refused = 0
    for k, ids in handed.items():
        for tid in ids:
            st, _r = call(f"/api/ghosts/tasks/{tid}/start", "POST", {}, key=k)
            if st != 200:
                refused += 1
    check("each ghost may start every task it was handed", refused == 0,
          f"{refused} refused")
    finish_all(handed)

# A result whose measured cost passes 2^31 bytes. A full-port nmap with
# scripts peaks past 2 GiB; with int32 columns the insert overflowed on
# Postgres (SQLite never notices), the endpoint returned 500, and the
# agent retried a finished scan forever. This suite runs on Postgres.
print("== resource counters past int32 ==")
_q, handed = run_round(GHOSTS, rounds=1)
big = [(k, tid) for k, ids in handed.items() for tid in ids][:1]
check("a task was handed out to report on", bool(big))
for k, tid in big:
    st, r = call(f"/api/ghosts/tasks/{tid}/result", "POST",
                 {"status": "done", "output": "[]", "stderr": "",
                  "summary": "done", "exit_code": 0,
                  "resource": {"cpu_seconds": 7.1,
                               "mem_peak_bytes": 2_520_358_912,
                               "net_bytes": 5_000_000_000,
                               "duration_seconds": 37.5}}, key=k)
    check("a result costing more than 2 GiB is accepted", st == 200,
          f"{st} {str(r)[:200]}")
finish_all({k: [t for t in ids if (k, t) not in big]
            for k, ids in handed.items()})

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
