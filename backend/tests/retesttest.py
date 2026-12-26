"""What a Ghost's verdict on a retest does to the row that records it.

No server: `retestwork` is a function over a `Poc` and a JSON payload,
and the thing worth asserting is which verdict survives contact with
which payload, and that the original evidence is preserved.
"""
import asyncio
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.models import Poc  # noqa: E402
from app.retestwork import (  # noqa: E402
    RETEST_VERDICTS,
    apply_result,
)

passed = failed = 0


def check(label_, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label_}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label_}" + (f" {got}" if got is not None else ""))


class FakeSession:
    """Enough of a session for `apply_result`: one row, fetched by id."""

    def __init__(self, poc):
        self.poc = poc
        self.added = []

    async def get(self, _model, pid, **_kw):
        return self.poc if pid == self.poc.id else None

    def add(self, obj):
        self.added.append(obj)

    async def flush(self):
        pass

    async def commit(self):
        pass


def payload(code, hits=None, why="", target="https://acme.example/"):
    return json.dumps({"poc": {
        "target": target, "exit_code": code,
        "verdict": {0: "reproduced", 1: "not reproduced",
                    2: "could not test"}[code],
        "hits": hits or [], "why": why}})


def run(code=None, raw=None, **kw):
    original = Poc(id=1, target_id=1, title="Original proof",
                   template="template", target_url="https://acme.example/")
    session = FakeSession(original)
    out = asyncio.run(apply_result(
        session, 1,
        raw if raw is not None else payload(code, **kw)))
    return out, session


print("== the three retest verdicts ==")
r, s = run(0, hits=[{"matched-at": "https://acme.example/x",
                     "template-id": "poc-1"}])
check("a reproduction is exit 0", r.exit_code == 0, r.exit_code)
check("...and is confirmed", r.status == "confirmed", r.status)
check("...and the verdict carries the evidence",
      "still_reproducible" in r.verdict and "acme.example/x" in r.verdict,
      r.verdict)

r, s = run(1, why="the template ran and matched nothing")
check("no reproduction is exit 1", r.exit_code == 1, r.exit_code)
check("...and says 'fixed'",
      "fixed" in r.verdict, r.verdict)

r, s = run(2, why="the host did not answer")
check("could-not-test is exit 2", r.exit_code == 2, r.exit_code)
check("...and keeps the reason, which is the whole point",
      "did not answer" in r.verdict, r.verdict)

print("\n== the original evidence is preserved ==")
original = Poc(id=1, target_id=1, title="Original proof",
               template="template", target_url="https://acme.example/",
               exit_code=0, validated_at=None, verdict="original verdict")
session = FakeSession(original)
retest = asyncio.run(apply_result(session, 1, payload(1)))
check("the original is not overwritten",
      original.exit_code == 0 and original.verdict == "original verdict",
      f"exit={original.exit_code} verdict={original.verdict}")
check("the retest is a NEW row",
      retest is not original,
      f"retest is original: {retest is original}")
check("...and points back at the original",
      retest.retest_of_id == original.id, retest.retest_of_id)

print("\n== the retest's own lifecycle ==")
r, s = run(0)
check("a retest that reproduces is confirmed",
      r.status == "confirmed", r.status)
r, s = run(1)
check("a retest that does not reproduce is not_reproduced",
      r.status == "not_reproduced", r.status)
r, s = run(2)
check("a retest that could not test is unconfirmed",
      r.status == "unconfirmed", r.status)

print("\n== the verdict vocabulary ==")
check("still_reproducible is a valid verdict",
      "still_reproducible" in RETEST_VERDICTS.values(),
      RETEST_VERDICTS)
check("fixed is a valid verdict",
      "fixed" in RETEST_VERDICTS.values(), RETEST_VERDICTS)
check("cannot_confirm is a valid verdict",
      "cannot_confirm" in RETEST_VERDICTS.values(), RETEST_VERDICTS)

print(f"\n{passed} passed, {failed} failed")
sys.exit(0 if failed == 0 else 1)
