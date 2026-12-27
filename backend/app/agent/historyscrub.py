"""Keep a released credential out of anything a thread stores.

`get_finding_secret` hands the model a plaintext credential. A thread is
readable by `readonly` accounts, which may not read it on the finding, so the
value must be gone from the provider-shaped history, the tool trace and the
prose before any of them is written -- including where the model quoted it.
Used by the chat route and the mission worker.
"""
from __future__ import annotations

import json
from typing import Any

from . import untrusted

TOOL = "get_finding_secret"

#: Shorter values are only removed with their tool result: replacing them
#: everywhere would rewrite ordinary words.
MIN_QUOTED = 4


def _secret_of(result: Any) -> str | None:
    """The released value inside one tool result, or None for an error."""
    if not isinstance(result, str):
        return None
    try:
        data = json.loads(untrusted.unframe(result))
    except ValueError:
        return None
    value = data.get("secret") if isinstance(data, dict) else None
    return value if isinstance(value, str) and value else None


def released(results) -> set[str]:
    """Every credential value in these `get_finding_secret` results."""
    return {v for v in map(_secret_of, results) if v}


def mask(value: Any, secrets: set[str], note: str) -> Any:
    """`value` with every released credential replaced, at any depth."""
    if isinstance(value, str):
        for s in sorted(secrets, key=len, reverse=True):
            if len(s) < MIN_QUOTED:
                continue
            # Plain, and as it reads inside a JSON string (tool arguments).
            for form in (s, json.dumps(s)[1:-1], json.dumps(s, ensure_ascii=False)[1:-1]):
                value = value.replace(form, note)
        return value
    if isinstance(value, list):
        return [mask(v, secrets, note) for v in value]
    if isinstance(value, dict):
        return {k: mask(v, secrets, note) for k, v in value.items()}
    return value


def _calls(message: dict) -> set[str] | None:
    """The `get_finding_secret` call ids an assistant message asks for, in
    either provider's shape. None for a message that asks for nothing new."""
    if message.get("role") != "assistant":
        return None
    content = message.get("content")
    ids = {b.get("id") for b in (content if isinstance(content, list) else [])
           if isinstance(b, dict) and b.get("type") == "tool_use"
           and b.get("name") == TOOL}
    ids |= {c.get("id") for c in message.get("tool_calls") or []
            if (c.get("function") or {}).get("name") == TOOL}
    return ids


def history(messages: list, note: str) -> tuple[list, set[str]]:
    """(the history without the credential, the values that were in it).

    Same length and order as `messages`, so a caller can still slice off
    the part this round added.
    """
    ids: set[str] = set()
    found: set[str] = set()

    def _result(block: dict) -> dict:
        found.update(released([block.get("content")]))
        return {**block, "content": note}

    out = []
    for m in messages:
        if isinstance(m, dict):
            asked = _calls(m)
            if asked is not None:
                # Per round: a later round may reuse an id for another tool.
                ids = asked
            if m.get("role") == "tool" and m.get("tool_call_id") in ids:
                m = _result(m)
            elif isinstance(m.get("content"), list):
                m = {**m, "content": [
                    _result(b) if isinstance(b, dict) and b.get("type") == "tool_result"
                    and b.get("tool_use_id") in ids else b
                    for b in m["content"]]}
        out.append(m)
    return mask(out, found, note), found
