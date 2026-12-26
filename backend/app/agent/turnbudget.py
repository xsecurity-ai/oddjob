"""What one unattended turn may spend, and how its context is kept small.

A turn is up to `agent.max_steps` model calls, and every call sends the whole
context again: the tool schemas, the system prompt, the thread, and every
result so far. Measured on a synthetic web host, a result read once in the
second call was paid for eleven more times, and results were about three
quarters of what a turn sent. So:

* a single result is cut to RESULT_CHARS (`tools.run`), and says so;
* within a turn, results the model has already worked from are cut to
  OLD_CHARS, a batch at a time (`Pacer.view`);
* results from earlier turns are sent as OLD_CHARS, and turns further back
  as what was asked and answered (`history`).

**The prefix stays put.** Providers price, and local servers compute, only
what differs from the last request's beginning. Each rule above therefore
gives the same text for the same turn every time, and moves its boundary in
steps rather than on every call.

**What is counted** (`charged`): input the provider had to read, plus output.
Input it served from its cache counts a tenth, which is about what hosted
providers charge for it. A provider that reports no cache is charged in full,
so the budgets are sized for that case. The budget stays one number, and a
ceiling: a turn stops before the call that would take it past its share,
judged by what its last call cost, so it can pass it only by the growth of one.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from typing import Any

from .accounting import usage_breakdown
from .untrusted import clip

#: One tool result, as the model first reads it.
RESULT_CHARS = 16_000
#: The same result once it has been worked from.
OLD_CHARS = 500
#: The newest results of a turn, always whole.
KEEP_RESULTS = 3
#: Older ones are cut when together they pass this, not one by one.
BATCH_CHARS = 24_000
#: Earlier turns: the last two to four keep their (cut) results.
KEEP_TURNS, TURN_STEP = 2, 3

#: What one turn may be charged. A measured turn stays under it with no cache.
TURN_TOKENS = 150_000
#: Kept back for the last turn, which records what was learned.
WRAP_UP_TOKENS = 90_000
WRAP_UP_STEPS = 5
#: A turn stops asking after this long, and one request may take REQUEST of it:
#: the worker takes one turn at a time, so a hung model stops every session.
TURN_SECONDS = 900
REQUEST_SECONDS = 300

_OLD = "cut: already read; call the tool again if you need it"


def charged(tokens: dict[str, int]) -> int:
    """`accounting.usage_breakdown`'s columns, as one number to budget by."""
    return (tokens["prompt_tokens"] + tokens["cache_write_tokens"]
            + tokens["completion_tokens"] + tokens["cache_read_tokens"] // 10)


def reserve(max_tokens: int) -> int:
    return min(WRAP_UP_TOKENS, max_tokens // 5)


# ------------------------------------------------------------ the messages
def _results(m: dict) -> list[str]:
    """The tool results in one message, in either provider's shape."""
    if m.get("role") == "tool":
        return [str(m.get("content") or "")]
    c = m.get("content")
    if m.get("role") == "user" and isinstance(c, list):
        return [str(b.get("content") or "") for b in c
                if isinstance(b, dict) and b.get("type") == "tool_result"]
    return []


def _cut(m: dict) -> dict:
    """This message with its tool results cut to OLD_CHARS."""
    if m.get("role") == "tool":
        return {**m, "content": clip(str(m.get("content") or ""), OLD_CHARS, _OLD)}
    return {**m, "content": [
        {**b, "content": clip(str(b.get("content") or ""), OLD_CHARS, _OLD)}
        if isinstance(b, dict) and b.get("type") == "tool_result" else b
        for b in m["content"]]}


def _called(messages: list[dict]) -> Counter:
    names: Counter = Counter()
    for m in messages:
        for c in m.get("tool_calls") or []:
            names[(c.get("function") or {}).get("name") or "?"] += 1
        if isinstance(m.get("content"), list):
            names.update(b.get("name") or "?" for b in m["content"]
                         if isinstance(b, dict) and b.get("type") == "tool_use")
    return names


def _said(messages: list[dict]) -> str:
    """The last thing the model wrote in a turn."""
    for m in reversed(messages):
        if m.get("role") != "assistant":
            continue
        c = m.get("content")
        text = c if isinstance(c, str) else "".join(
            b.get("text", "") for b in c or []
            if isinstance(b, dict) and b.get("type") == "text")
        if text.strip():
            return text
    return ""


def history(turns: Iterable[tuple[str, str]]) -> list[dict]:
    """A thread's stored turns, [(role, content)], as a new turn sends them."""
    rows: list[tuple[str, list[dict]]] = []
    for role, blob in turns:
        try:
            item = json.loads(blob)
        except (ValueError, TypeError):
            continue
        rows.append((role, [m for m in (item if isinstance(item, list) else [item])
                            if isinstance(m, dict)]))
    answered = sum(role == "assistant" for role, _ in rows)
    # A step at a time, so most turns send exactly what the last one did.
    far = max(0, answered - KEEP_TURNS) // TURN_STEP * TURN_STEP
    out: list[dict] = []
    n = 0
    for role, messages in rows:
        if role != "assistant":
            out += messages
            continue
        n += 1
        if n > far:
            out += [_cut(m) if _results(m) else m for m in messages]
            continue
        used = ", ".join(f"{name} x{k}" for name, k in
                         sorted(_called(messages).items()))
        note = f"[Tools used in this turn, results no longer shown: {used}]" if used else ""
        text = "\n".join(x for x in (_said(messages), note) if x)
        out.append({"role": "assistant", "content": text or "(nothing was said)"})
    return out


# ---------------------------------------------------------------- one turn
class Pacer:
    """Follows one turn's model calls: what to send, what it cost, when to stop."""

    def __init__(self, tokens: int, seconds: float = TURN_SECONDS):
        self.tokens = tokens
        self.request_seconds = REQUEST_SECONDS
        self._ends = time.monotonic() + seconds
        self._cut: set[int] = set()
        #: Where this turn's own messages begin; `history` cut the rest.
        self._from: int | None = None
        #: As the provider reports it, over every call that was answered.
        self.usage: dict[str, Any] = {}
        self.turns = 0
        self._latest = 0

    def view(self, messages: list[dict]) -> list[dict]:
        """`messages` as they should be sent now. The list itself only grows."""
        if self._from is None:
            self._from = len(messages)
        whole = [i for i, m in enumerate(messages)
                 if i >= self._from and i not in self._cut and _results(m)]
        old = whole[:-KEEP_RESULTS]
        if sum(len(r) for i in old for r in _results(messages[i])) > BATCH_CHARS:
            self._cut.update(old)
        return [_cut(m) if i in self._cut else m for i, m in enumerate(messages)]

    def answered(self, usage: dict[str, Any]) -> None:
        self.turns += 1
        for k, v in usage.items():
            if isinstance(v, int) and not isinstance(v, bool):
                self.usage[k] = self.usage.get(k, 0) + v
        self._latest = charged(usage_breakdown(usage))

    @property
    def late(self) -> bool:
        return time.monotonic() >= self._ends

    def stop(self) -> str | None:
        """Why this turn should ask nothing more, or None."""
        if self.late:
            return "This turn ran as long as one may. Carry on in the next."
        if charged(usage_breakdown(self.usage)) + self._latest > self.tokens:
            return "This turn used its share of the tokens. Carry on in the next."
        return None


_PACER: contextvars.ContextVar[Pacer | None] = contextvars.ContextVar(
    "oddjob_turn_pacer", default=None)


@contextlib.contextmanager
def active(pacer: Pacer) -> Iterator[None]:
    token = _PACER.set(pacer)
    try:
        yield
    finally:
        _PACER.reset(token)


def current() -> Pacer | None:
    """The pacer of an unattended turn; None for a chat."""
    return _PACER.get()
