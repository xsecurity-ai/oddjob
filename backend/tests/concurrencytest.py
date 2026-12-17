"""The fan-out concurrency budget (app/concurrency.py) — pure, no DB.

The cap must hold at the edges: never more than MAX_WORKERS however many hosts,
never more than one worker per host, and the shared connection budget divided
(so more workers means a smaller slice each), never multiplied.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import concurrency  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


print("== workers_for: the cap holds at the edges ==")
check("nothing to do -> zero workers", concurrency.workers_for(0) == 0)
check("negative is treated as nothing", concurrency.workers_for(-3) == 0)
check("one target -> one worker", concurrency.workers_for(1) == 1)
check("fewer targets than the cap -> one per target",
      concurrency.workers_for(3) == 3)
check("many targets -> capped at MAX_WORKERS",
      concurrency.workers_for(100) == concurrency.MAX_WORKERS)
check("exactly MAX_WORKERS targets -> MAX_WORKERS",
      concurrency.workers_for(concurrency.MAX_WORKERS) == concurrency.MAX_WORKERS)

print("\n== workers_for: a request can only ask for FEWER ==")
check("a request below the cap is honoured", concurrency.workers_for(100, 2) == 2)
check("a request above the cap is clamped to the cap",
      concurrency.workers_for(100, 99) == concurrency.MAX_WORKERS)
check("a request is still bounded by the target count",
      concurrency.workers_for(2, 5) == 2)
check("a zero/negative request floors at one worker",
      concurrency.workers_for(100, 0) == 1 and concurrency.workers_for(100, -1) == 1)

print("\n== connections_per_worker: the shared budget is DIVIDED ==")
check("no workers -> no budget", concurrency.connections_per_worker(0) == 0)
check("one worker gets the whole budget",
      concurrency.connections_per_worker(1) == concurrency.CONNECTION_BUDGET)
check("the budget is divided, not multiplied",
      concurrency.connections_per_worker(4) == concurrency.CONNECTION_BUDGET // 4)
check("more workers -> a smaller slice each",
      concurrency.connections_per_worker(5) <= concurrency.connections_per_worker(2))
check("the slice never drops below one",
      concurrency.connections_per_worker(10_000) == 1)
check("the total in flight never exceeds the ceiling",
      all(concurrency.connections_per_worker(n) * n <= concurrency.CONNECTION_BUDGET
          for n in range(1, concurrency.MAX_WORKERS + 1)))

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
