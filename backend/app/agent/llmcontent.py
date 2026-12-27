"""What was sent to the model and what came back, for one `llm_calls` row.

The text is kept in its own table (`llm_call_contents`), so the call log and
everything derived from its columns stays counts only.

Nothing is stored that has not been through `_Masker`:

* the result of a secret-releasing tool is withheld by the tool's name, and
  after a recording trace everything else that round said is withheld too,
  as in the shared transcript (routers/agent.shareable);
* raw target intel is left out the same way (tool names and the final answer
  stay);
* a sign-in recording review keeps neither side: its input is the trace;
* every stored credential of the project, every configured provider or
  service token and every value a tool passed under a secret-sounding name
  is replaced wherever it appears, then app/redact.py and a few well-known
  key shapes are applied.

If a stored credential cannot be decrypted it cannot be masked, so the call
is recorded with no text at all. That, and any other failure here, never
costs the usage row.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import jobs, llmroute, redact
from ..models import (
    FindingSecret,
    LlmCall,
    LlmCallContent,
    LlmConnection,
    LlmProfile,
    Project,
    Target,
    TestAccount,
    TestAccountSecret,
    Vuln,
)
from ..targetshare import in_project
from .untrusted import unframe

log = logging.getLogger(__name__)

RETAIN_KEY = "llm_call_contents.retain_days"
DEFAULT_RETAIN_DAYS = 30

#: Characters kept, after masking. One block, then each section of a call.
MAX_BLOCK = 20_000
MAX_SYSTEM = 40_000
MAX_INPUT = 120_000
MAX_OUTPUT = 80_000

AFTER_TRACE = ("[withheld: this round read a recording trace, and what was "
               "said after it can quote the trace]")
INTEL = "[withheld: this round read raw target intel; re-read it in intel]"
RECORDING = "[withheld: a sign-in recording review reads the recorded trace]"
UNMASKABLE = ("A stored credential could not be decrypted, so the text could "
              "not be checked and none of it was kept.")

#: A value passed under one of these names is a secret wherever it turns up.
_SECRET_KEY = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|"
    r"access[_-]?key|cookie|authorization)$")

#: Credentials recognisable by shape, for one nobody has recorded yet.
_SHAPES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:.*?-----END [A-Z ]*PRIVATE KEY-----|.*)"
    r"|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    re.S)


# ------------------------------------------------------------- the messages
def _part(role: str, kind: str, text: Any = "", name: str | None = None,
          ref: str | None = None) -> dict:
    return {"role": role, "type": kind, "text": text, "name": name, "ref": ref}


def _plain(content: Any) -> str:
    """A tool result or a message body that may be a list of blocks."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            b.get("text", "") if isinstance(b, dict) and b.get("type") == "text"
            else f"[{b.get('type', 'block') if isinstance(b, dict) else 'block'}]"
            for b in content)
    return json.dumps(content, default=str)


def _parts(messages: list) -> list[dict]:
    """Either provider's message list as one flat list of what was said."""
    out: list[dict] = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "user")
        content = m.get("content")
        if role == "tool":                                   # openai
            out.append(_part("tool", "tool_result", _plain(content),
                             ref=m.get("tool_call_id")))
            continue
        if thought := m.get("reasoning_content"):
            out.append(_part(role, "thinking", _plain(thought)))
        if isinstance(content, list):                        # anthropic
            for b in content:
                if not isinstance(b, dict):
                    continue
                kind = b.get("type")
                if kind == "text":
                    out.append(_part(role, "text", b.get("text") or ""))
                elif kind == "thinking":
                    out.append(_part(role, "thinking", b.get("thinking") or ""))
                elif kind == "tool_use":
                    out.append(_part(role, "tool_call", b.get("input") or {},
                                     b.get("name"), b.get("id")))
                elif kind == "tool_result":
                    out.append(_part("tool", "tool_result",
                                     _plain(b.get("content")),
                                     ref=b.get("tool_use_id")))
                else:
                    out.append(_part(role, "text", f"[{kind}]"))
        elif content:
            out.append(_part(role, "text", _plain(content)))
        for c in m.get("tool_calls") or []:                  # openai
            fn = c.get("function") or {}
            out.append(_part(role, "tool_call", fn.get("arguments") or "{}",
                             fn.get("name"), c.get("id")))
    names = {p["ref"]: p["name"] for p in out if p["type"] == "tool_call"}
    for p in out:
        if p["type"] == "tool_result":
            p["name"] = names.get(p["ref"])
    return out


def _decoded(text: Any) -> Any:
    if not isinstance(text, str):
        return text
    body = unframe(text)
    if body.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def _named_secrets(value: Any, found: set[str]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, str) and len(v) >= 8 and _SECRET_KEY.search(str(k)):
                found.add(v)
            else:
                _named_secrets(v, found)
    elif isinstance(value, list):
        for v in value:
            _named_secrets(v, found)


def _withhold(inbound: list[dict], outbound: list[dict], kind: str) -> None:
    """Whole values that are not stored, decided by where they came from."""
    from ..routers.agent import INTEL_TRACE_TOOLS, SECRET_TOOLS, WITHHELD, WITHHELD_TRACE
    from .inteltools import LOCAL_INTEL_TOOLS

    # An unattended turn's `get_host` leaves the file preview out.
    intel = LOCAL_INTEL_TOOLS if kind == "mission" else INTEL_TRACE_TOOLS
    if kind == "signin_review":
        for p in inbound + outbound:
            p["text"] = RECORDING
        return
    for p in inbound + outbound:
        if p["type"] == "tool_result" and p["name"] in SECRET_TOOLS:
            p["text"] = (WITHHELD_TRACE if p["name"] == "get_test_recording"
                         else WITHHELD)
    for i, p in enumerate(outbound):
        if p["type"] == "tool_call" and p["name"] == "get_test_recording":
            for later in outbound[i + 1:]:
                later["text"] = (WITHHELD_TRACE if later["name"] == "get_test_recording"
                                 and later["type"] == "tool_result" else AFTER_TRACE)
            break
    if any(p["name"] in intel for p in outbound
           if p["type"] == "tool_call"):
        answer = next((p for p in reversed(outbound)
                       if p["type"] == "text" and p["role"] == "assistant"), None)
        for p in outbound:
            if p is not answer:
                p["text"] = INTEL


class _Masker:
    def __init__(self, known: set[str]):
        self.known = redact.ordered(known)

    def __call__(self, value: Any) -> str:
        """Any stored value, safe to keep. Masked whole, cut afterwards."""
        decoded = _decoded(value) if not isinstance(value, dict | list) else value
        if decoded is not None and isinstance(decoded, dict | list):
            text = json.dumps(redact.clean(decoded, self.known), default=str,
                              ensure_ascii=False)
        else:
            text = redact.text(unframe(str(value or "")), self.known)
        text = redact.replace(text, self.known)
        return _SHAPES.sub(redact.MASK, text).replace("\x00", "")


def _cut(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return (f"{text[:limit]}\n[truncated: {len(text) - limit} more characters]",
            True)


def _section(parts: list[dict], limit: int, mask: _Masker,
             *, keep_newest: bool) -> tuple[list[dict], bool]:
    """Masked, capped parts. An over-long history loses its oldest first."""
    out: list[dict] = []
    used, cut = 0, False
    order = list(reversed(parts)) if keep_newest else parts
    for n, p in enumerate(order):
        text, short = _cut(mask(p["text"]), MAX_BLOCK)
        if used + len(text) > limit:
            text, short = _cut(text, max(0, limit - used))
            if used >= limit:
                out.append(_part("system", "note",
                                 f"[truncated: {len(order) - n} "
                                 f"{'earlier' if keep_newest else 'further'} "
                                 "part(s) not kept]"))
                cut = True
                break
        used += len(text)
        cut = cut or short
        out.append({"role": p["role"], "type": p["type"], "name": p["name"],
                    "text": text})
    if keep_newest:
        out.reverse()
    return out, cut


# ----------------------------------------------------------- what is secret
async def _known(session: AsyncSession, project_id: int) -> set[str] | None:
    """Every secret this project's text could hold. None if one is unreadable."""
    from .. import credseal, secretcrypto
    from ..routers.settings import load_all
    from ..settings_spec import SECRET_KEYS
    from . import missionscrub

    found: set[str] = set(await missionscrub.stored(session, project_id))
    cfg = await load_all(session)
    for key in SECRET_KEYS:
        found.add(str(cfg.get(key) or "").strip())
    project = await session.get(Project, project_id)
    if project is not None:
        for col in Project.__table__.columns:
            if col.name.endswith("_token"):
                found.add(str(getattr(project, col.name) or "").strip())
    for token in (await session.execute(select(LlmProfile.token).where(
            LlmProfile.project_id == project_id))).scalars():
        found.add((token or "").strip())
    for row in (await session.execute(select(LlmConnection))).scalars():
        found.add(llmroute.token_of(row).strip())
    findings = (await session.execute(
        select(FindingSecret).join(Vuln, Vuln.id == FindingSecret.vuln_id)
        .join(Target, Target.id == Vuln.target_id)
        .where(in_project(project_id)))).scalars().all()
    accounts = (await session.execute(
        select(TestAccountSecret)
        .join(TestAccount, TestAccount.id == TestAccountSecret.account_id)
        .where(TestAccount.project_id == project_id))).scalars().all()
    try:
        for row in findings:
            found |= redact.forms(secretcrypto.reveal(row), "", "token")
        for row in accounts:
            found |= redact.forms(credseal.open_value(row), "", "token")
    except Exception:                                        # noqa: BLE001
        return None
    found.discard("")
    return found


# ----------------------------------------------------------------- recording
def _build(reply, known: set[str], kind: str) -> LlmCallContent:
    history = list(getattr(reply, "history", None) or [])
    sent = getattr(reply, "sent", None)
    sent = len(history) if sent is None else sent
    parts = _parts(history)
    split = len(_parts(history[:sent]))
    inbound, outbound = parts[:split], parts[split:]
    if not outbound and getattr(reply, "text", ""):
        outbound = [_part("assistant", "text", reply.text)]

    for p in parts:
        decoded = _decoded(p["text"])
        _named_secrets(decoded, known)
        # What this tool returns is a credential, under any field name, and
        # the model may repeat it in its answer.
        if (p["type"] == "tool_result" and p["name"] == "get_finding_secret"
                and isinstance(decoded, dict) and not decoded.get("error")):
            known |= {v for v in decoded.values()
                      if isinstance(v, str) and len(v) >= 8}
    mask = _Masker(known)
    _withhold(inbound, outbound, kind)

    system, cut_s = _cut(mask(getattr(reply, "system", "") or ""), MAX_SYSTEM)
    inbound, cut_i = _section(inbound, MAX_INPUT, mask, keep_newest=True)
    outbound, cut_o = _section(outbound, MAX_OUTPUT, mask, keep_newest=False)
    return LlmCallContent(
        system=system, input=json.dumps(inbound, ensure_ascii=False),
        output=json.dumps(outbound, ensure_ascii=False),
        truncated=cut_s or cut_i or cut_o)


async def retain_days(session: AsyncSession) -> int:
    """How long call text is kept. 0 means none is recorded."""
    from ..routers.settings import load_all
    try:
        return max(0, int((await load_all(session)).get(RETAIN_KEY)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return DEFAULT_RETAIN_DAYS


async def add_call(session: AsyncSession, call: LlmCall) -> None:
    """`session.add(call)`, with what was said attached. Every usage row is
    added through here; the caller still owns the commit.

    A call with no project is in nobody's log, so nothing is kept for it.
    """
    reply = call.__dict__.pop("_reply", None)
    await jobs.account(session, call)
    if reply is not None and call.project_id is not None:
        try:
            async with session.begin_nested():
                if await retain_days(session):
                    known = await _known(session, call.project_id)
                    # Off the loop: masking a long history against many
                    # secrets is CPU work, and the server is one process.
                    call.content = (
                        LlmCallContent(withheld=UNMASKABLE) if known is None
                        else await asyncio.to_thread(_build, reply, known, call.kind))
        except Exception as e:                               # noqa: BLE001
            # The type only: the message could quote the text.
            log.warning("llm call content not recorded: %s", type(e).__name__)
    session.add(call)
