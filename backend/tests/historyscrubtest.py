"""A credential the agent read must not be left in a stored thread.

Threads are readable by `readonly`; the credential is not. Covers both
provider shapes and a model that quotes the value.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

import json

from app.agent import untrusted
from app.agent.providers import Reply, Step
from app.routers import agent as ag

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {str(extra)[:600]}")


# Invented, assembled so no scanner reads it as real. The quote and the
# backslash make its JSON-escaped form differ from itself.
VALUE = "released-" + 'va"lue\\' + "77aa"
ESCAPED = json.dumps(VALUE)[1:-1]
RESULT = untrusted.frame(json.dumps({"secret": VALUE, "detector": "d"}))


def clean(obj) -> bool:
    blob = obj if isinstance(obj, str) else json.dumps(obj)
    return "lue" not in blob.replace("value", "") and "77aa" not in blob


def anthropic():
    return [
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "get_finding_secret",
             "input": {"finding_id": 1}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": RESULT}]},
        {"role": "assistant", "content": [
            {"type": "text", "text": f"The key is {VALUE}."},
            {"type": "tool_use", "id": "t2", "name": "add_note",
             "input": {"note": f"key {VALUE}"}}]},
    ]


def openai():
    return [
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_0", "type": "function", "function": {
                "name": "get_finding_secret", "arguments": '{"finding_id":1}'}}]},
        {"role": "tool", "tool_call_id": "call_0", "content": RESULT},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_0", "type": "function", "function": {
                "name": "list_findings",
                "arguments": json.dumps({"search": VALUE})}}]},
        {"role": "tool", "tool_call_id": "call_0", "content": "three findings"},
        {"role": "assistant", "content": f"It is {VALUE}."},
    ]


for name, shape in (("anthropic", anthropic), ("openai", openai)):
    asked = [{"role": "user", "content": "read it"}]
    reply = Reply(text=f"It is {VALUE}.", history=[*asked, *shape()],
                  steps=[Step(kind="tool", tool="get_finding_secret",
                              args={"finding_id": 1}, result=RESULT),
                         Step(kind="tool", tool="add_note",
                              args={"note": VALUE}, result="ok"),
                         Step(kind="text", text=f"It is {VALUE}.")])
    shared, hist, live, stored = ag.shareable(reply, asked, threaded=True)
    check(f"{name}: the stored history holds no credential", clean(hist), hist)
    check(f"{name}: nor do the stored answer and trace",
          clean(shared) and clean(stored), (shared, stored))
    check(f"{name}: the history keeps its length, so the new tail can be cut",
          len(hist) == len(reply.history), (len(hist), len(reply.history)))
    check(f"{name}: and says where the value is", "records who asked" in json.dumps(hist))
    check(f"{name}: the requester's own answer is untouched", VALUE in reply.text)

_, hist, _, _ = ag.shareable(
    Reply(text="x", history=openai(), steps=[]), [], threaded=True)
check("a reused call id does not withhold another tool's result",
      hist[3]["content"] == "three findings", hist[3])

print(f"\n{'=' * 56}\n  {ok} passed, {fail} failed\n{'=' * 56}")
_sys.exit(1 if fail else 0)
