"""The Anthropic agent loop's request shape, against a MockTransport.

No server and no network: httpx is pointed at a MockTransport, exactly as
websearchtest/cttest do, so the suite is deterministic and hermetic. A
real key is never needed -- the mock captures the body the module sends
and answers from a fixture.

The one thing under test is prompt caching: the static prefix (the ~124
tools and the system prompt) must be sent cache-anchored, so a multi-step
tool loop and every later turn of the shared thread re-send it at the
cache rate rather than in full. Anthropic caches in the order
tools -> system -> messages, so a single `cache_control` breakpoint on
the system block is what covers the tool schema too.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio

import httpx

from app.agent import providers

ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


seen: list[httpx.Request] = []


def handler(req: httpx.Request) -> httpx.Response:
    seen.append(req)
    # End the turn immediately: one text block, no tool_use. The usage
    # carries the cache fields a real response would, so we can assert
    # they survive into Reply.usage.
    return httpx.Response(200, json={
        "content": [{"type": "text", "text": "done"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 2,
                  "cache_creation_input_tokens": 1000,
                  "cache_read_input_tokens": 0},
    })


_Real = httpx.AsyncClient


class _Mock(_Real):
    def __init__(self, *a, **kw):
        kw.pop("proxy", None)
        kw["transport"] = httpx.MockTransport(handler)
        super().__init__(*a, **kw)


providers.httpx.AsyncClient = _Mock
run = asyncio.run


class _Tool:
    """The minimal shape anthropic_chat reads off a tool."""
    def __init__(self, name):
        self.name = name
        self.description = "d"
        self.schema = {"type": "object", "properties": {}}


async def _noop(tool, args):
    return "{}"


def _body():
    import json
    return json.loads(seen[-1].content)


print("== system + tools are sent cache-anchored ==")
seen.clear()
r = run(providers.anthropic_chat(
    "sk-ant-api-x", "claude-x", "SYSTEM PROMPT",
    [{"role": "user", "content": "hi"}], [_Tool("overview")], _noop, 4))
b = _body()
check("the turn completed", r.text == "done", r.text)
check("system is a block list, not a bare string", isinstance(b.get("system"), list),
      type(b.get("system")).__name__)
sysblk = (b.get("system") or [{}])[0]
check("the system block carries an ephemeral cache breakpoint",
      sysblk.get("cache_control") == {"type": "ephemeral"}, sysblk)
check("the system text is preserved verbatim", sysblk.get("text") == "SYSTEM PROMPT",
      sysblk.get("text"))
check("the tool schema still rides along (cached by the same breakpoint)",
      isinstance(b.get("tools"), list) and b["tools"][0]["name"] == "overview", b.get("tools"))

print("\n== the cache usage is surfaced to the caller ==")
check("cache_creation_input_tokens reaches Reply.usage",
      r.usage.get("cache_creation_input_tokens") == 1000, r.usage)
check("cache_read_input_tokens reaches Reply.usage",
      "cache_read_input_tokens" in r.usage, r.usage)

print("\n== an empty system stays a bare string (nothing to cache) ==")
seen.clear()
r = run(providers.anthropic_chat(
    "sk-ant-api-x", "claude-x", "",
    [{"role": "user", "content": "hi"}], [_Tool("overview")], _noop, 4))
b = _body()
check("empty system is not wrapped in a block", b.get("system") == "", b.get("system"))

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
