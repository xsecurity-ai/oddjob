"""Keep a released credential out of anything a thread stores.

`get_finding_secret` hands the model a plaintext credential. A thread is
readable by `readonly` accounts, which may not read it on the finding, so the
value must be gone from the provider-shaped history, the tool trace and the
prose before any of them is written -- including where the model quoted it.
Used by the chat route, the mission worker and the migration that cleaned
rows written before this existed.
"""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text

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


#: What the migration writes. The same words the live path stores.
STORED_NOTE = ("[credential withheld from the shared transcript. Read it on "
               "the finding itself, which checks your role and records who "
               "asked.]")


def _loads(raw: str | None) -> Any:
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def scrub_stored(conn) -> int:
    """Clean threads written before this module existed. -> rows changed.

    A whole thread at a time: a later turn can quote what an earlier one read.
    Running it again changes nothing.
    """
    threads = conn.execute(text(
        "SELECT DISTINCT session_id FROM agent_turns "
        "WHERE content LIKE :tool"), {"tool": f"%{TOOL}%"}).scalars().all()
    changed = 0
    for sid in threads:
        rows = conn.execute(text(
            "SELECT id, content, text, steps FROM agent_turns "
            "WHERE session_id = :s ORDER BY seq"), {"s": sid}).all()
        cleaned, secrets = {}, set()
        for row in rows:
            content = _loads(row.content)
            if content is None:
                continue
            listed = isinstance(content, list)
            out, found = history(content if listed else [content], STORED_NOTE)
            cleaned[row.id] = out if listed else out[0]
            secrets |= found
        if not secrets:
            continue
        for row in rows:
            content = row.content
            if row.id in cleaned:
                new = mask(cleaned[row.id], secrets, STORED_NOTE)
                if new != _loads(row.content):
                    content = json.dumps(new)
            steps = _loads(row.steps)
            new_steps = mask(steps, secrets, STORED_NOTE)
            values = {"id": row.id, "content": content,
                      "text": mask(row.text, secrets, STORED_NOTE),
                      "steps": row.steps if new_steps == steps else json.dumps(new_steps)}
            if (values["content"], values["text"], values["steps"]) == (
                    row.content, row.text, row.steps):
                continue
            conn.execute(text(
                "UPDATE agent_turns SET content = :content, text = :text, "
                "steps = :steps WHERE id = :id"), values)
            changed += 1
        for m in conn.execute(text(
                "SELECT id, report FROM agent_missions WHERE session_id = :s "
                "AND report IS NOT NULL"), {"s": sid}).all():
            new = mask(m.report, secrets, STORED_NOTE)
            if new != m.report:
                conn.execute(text(
                    "UPDATE agent_missions SET report = :r WHERE id = :id"),
                    {"r": new, "id": m.id})
                changed += 1
    return changed
