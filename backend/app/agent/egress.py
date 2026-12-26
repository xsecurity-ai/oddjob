"""Scope-aware egress guard for agent-directed external requests.

WHY THIS FILE EXISTS
--------------------
The in-product agent can be handed a tool that reaches OUT -- a URL to
fetch, a host to dial, the web-research tool of feat-09. Nothing stopped
one of those from reaching a destination the engagement has no authority
over. The approval gate (`gate.py`) answers "may the agent DO this action
at all"; this answers a narrower, orthogonal question: "is the external
destination this call names inside the project's scope." A deny here is
not a policy an operator wrote by hand -- it is the same scope document
that already governs every target, packet and import, applied at the one
place an agent-directed request leaves the building.

THE CHOKEPOINT, AND ONLY THE CHOKEPOINT
---------------------------------------
Consulted at exactly one place: `app/agent/tools.py`'s `run`, the single
door every in-process tool result passes through -- the same door where
feat-01 frames output as untrusted and feat-03 (`gate.py`) gates actions.
One door, so a call cannot find a surface that was left unguarded. `run`
has no database session, so like the gate this reads the context the chat
endpoint set on a contextvar (`gate.current()`, REUSED -- there is no
second notion of "which project" and no second context) and opens its own
short-lived session to load scope and record decisions.

With no gate context set -- every test that calls `run` directly, every
MCP/HTTP caller that is not the agent loop -- `guard` returns None and the
call runs exactly as before. Guarding is strictly opt-in, exactly as the
gate is.

ONE SCOPE NOTION, REUSED
------------------------
Every scope decision goes through the existing predicates and nothing
new:

  * `scopegate.as_host`     a destination's host, URL/`host:port`/brackets
                            peeled off, the same parsing the Ghost gate uses
  * `scopegate.index_for`   the project's loaded `ScopeIndex`
  * `ScopeIndex.check`      the in/out/barred ruling -- NOT re-implemented
  * `hosts.address_refusal` the SSRF floor: link-local (169.254.169.254),
                            loopback, unspecified, multicast, reserved

No live DNS is done here, for the same reason `scopegate` does none: a
lookup would both send traffic and make a scope decision depend on what a
resolver said this second.

WHAT COUNTS AS A DESTINATION
----------------------------
Deliberately NARROW, so the guard does not mistake DATA for a destination.
`web_research`'s `query` is a search string SENT TO a configured provider,
not a host the agent dials -- treating every dotted token as a destination
would refuse a perfectly legal query that happens to name the client's
software. So a destination is only: a URL-shaped value (one containing
`://`) anywhere in the args, or any value under an explicit destination
key (`url`, `host`, `target`, ...). A tool whose args carry neither -- the
web-research tool among them -- names no destination and passes untouched.

`add_repository` sends nothing: it writes down an address for a person to
authorize. A code hosting site (github.com) in its `url` is therefore not
refused for being out of scope. It is not a target either, and recording or
pulling from it adds nothing to scope. The out list still wins.

FAIL CLOSED
-----------
The ask is explicit: an unresolvable or ambiguous destination is REFUSED,
never waved through. Three ways a destination is refused without ever
consulting the scope list, each because the guard cannot CONFIRM the
destination is in scope:

  * it does not parse to a host (`as_host` empty) -- "could not confirm"
  * it is a link-local / loopback / unspecified / reserved address
    (`address_refusal`) -- the SSRF posture the callback-probe endpoint
    and the Ghost gate already take
  * there is no project in context to decide scope against -- "could not
    confirm in scope"

A destination that parses and has a project to check against gets the
ordinary scope ruling: in scope -> allowed, OUTSIDE/BARRED -> refused.

ENFORCE vs WARN
---------------
The site setting `agent.egress_enforce` chooses. Default `enforce`: a
refusing destination blocks the call and the model is handed the reason.
`warn`: the same ruling is AUDITED but the call proceeds -- for an
operator bringing an estate under the guard who wants to see what it would
stop before it stops it. Anything other than the literal `warn` reads as
enforce (fail-safe). Changing the setting is audited by the ordinary
settings path (`settings.update`).

Every decision -- allow, deny or warn -- is written to `audit_events` (the
existing table; no new one), so there is a record of each destination the
agent reached for and what the guard said about it.
"""
from __future__ import annotations

from dataclasses import dataclass

from .. import hosts
from ..scopegate import as_host

#: Site setting: "enforce" (block out-of-scope) or "warn" (audit only).
ENFORCE_SETTING = "agent.egress_enforce"

#: Argument keys whose value is a destination the agent directs a request
#: AT -- a URL or host it fetches or dials -- rather than data it merely
#: carries. A SMALL allowlist on purpose: see the module docstring on why
#: `web_research`'s `query` must not be read as a destination.
DEST_KEYS = frozenset({"url", "urls", "uri", "uris", "target", "targets",
                       "host", "hosts", "endpoint", "endpoints"})


def destinations(args: dict | None) -> list[str]:
    """The agent-directed external destinations a tool call names.

    A string value is split on whitespace and each token counts if it is
    URL-shaped (contains ``://``) or the value sits under a destination key
    (`DEST_KEYS`) -- so a URL embedded in a free-text argument is pulled out
    on its own, while a destination key's bare `host[:port]` tokens are all
    taken. Lists and nested objects are walked -- the args are free-form
    JSON and a destination a level down is still a destination. Order
    preserved, duplicates kept out so one destination is audited once.
    """
    out: list[str] = []

    def take(v, forced: bool) -> None:
        if isinstance(v, str):
            for tok in v.split():
                if tok and (forced or "://" in tok) and tok not in out:
                    out.append(tok)
        elif isinstance(v, (list, tuple)):
            for item in v:
                take(item, forced)
        elif isinstance(v, dict):
            for k, item in v.items():
                take(item, forced or k in DEST_KEYS)

    if isinstance(args, dict):
        for k, v in args.items():
            take(v, k in DEST_KEYS)
    return out


@dataclass(frozen=True)
class EgressDecision:
    """What the guard decided about one tool call.

    `allow` False means the call must NOT run; `reason` is the sentence
    handed to the model in its place. `destination` is the host the
    refusal is about. `enforced` records whether the refusal actually
    blocked (enforce) or was warn-only (always paired with allow True).
    """
    allow: bool
    reason: str = ""
    destination: str | None = None
    enforced: bool = True


def _verdict(idx, project_id, raw: str) -> tuple[bool, str, str]:
    """-> (allowed, host, reason) for one destination. Pure given `idx`.

    Fails closed: an unparseable destination, an SSRF-refused address, or
    the absence of a project to decide against are each a refusal with a
    "could not confirm in scope" reason rather than a pass.
    """
    host = as_host(raw)
    if not host:
        return (False, raw,
                f"could not confirm {raw!r} is in scope: it does not parse "
                f"to a host")
    why = hosts.address_refusal(host)
    if why:
        return False, host, why
    if idx is None:
        return (False, host,
                f"could not confirm {host} is in scope: no project in context")
    ruling = idx.check(host)
    if ruling.allowed:
        return True, host, ruling.reason
    return False, host, f"out of scope: {ruling.reason}"


def _hosting_site(tool_name: str, args: dict, raw: str, idx) -> str | None:
    """The code hosting site a model proposes a repository on, or None."""
    if tool_name != "add_repository" or idx is None or raw != args.get("url"):
        return None
    from ..repos import urls
    from ..scope import BARRED
    try:
        loc = urls.parse(raw)
    except urls.BadLocation:
        return None
    barred = idx.check(loc.host).verdict == BARRED
    return loc.host if loc.shared_host and not barred else None


async def guard(tool_name: str, args: dict | None) -> EgressDecision | None:
    """Consult the egress guard for one tool call. None = not wired.

    Reads `gate.current()`; with no context (the default, and every test
    that drives `run` directly) returns None and the call runs as before.
    Extracts the call's destinations; with none, allows. Otherwise loads
    the project's scope once and the enforce/warn setting, rules on each
    destination, audits every ruling, and -- in enforce mode -- blocks on
    the first refusal.
    """
    from . import gate
    from .inteltools import LOCAL_INTEL_TOOLS
    ctx = gate.current()
    if ctx is None:
        return None

    if tool_name in LOCAL_INTEL_TOOLS:
        # URL-shaped text here is local Markdown or a search operand, not
        # a destination. The approval gate still matches the complete call.
        return EgressDecision(allow=True)

    dests = destinations(args or {})
    if not dests:
        return EgressDecision(allow=True)

    from .. import audit
    from ..db import SessionLocal
    from ..routers.settings import get_value
    from ..scopegate import index_for

    async with SessionLocal() as s:
        raw_mode = await get_value(s, ENFORCE_SETTING)
        enforce = str(raw_mode or "enforce").strip().lower() != "warn"

        code = await _project_code(s, ctx.project_id)
        idx = (await index_for(s, ctx.project_id)
               if ctx.project_id is not None else None)

        blocked: EgressDecision | None = None
        for raw in dests:
            if site := _hosting_site(tool_name, args or {}, raw, idx):
                allowed, host, reason = True, site, (
                    "a code hosting site, recorded for a person to authorize")
            else:
                allowed, host, reason = _verdict(idx, ctx.project_id, raw)
            if allowed:
                action = "agent.egress.allow"
            elif enforce:
                action = "agent.egress.deny"
            else:
                action = "agent.egress.warn"
            await audit.record(
                s, "agent", action, project_code=code,
                detail=f"{tool_name} -> {host}: {reason}")
            if not allowed and enforce and blocked is None:
                blocked = EgressDecision(
                    allow=False, destination=host, enforced=True,
                    reason=(
                        f"Egress refused: {reason}. This request was NOT sent "
                        f"-- its destination could not be confirmed inside the "
                        f"project's scope (fail-closed). Reach only an in-scope "
                        f"target, or ask the operator to add it to scope."))
                break
        await s.commit()

    return blocked or EgressDecision(allow=True)


async def _project_code(session, project_id: int | None) -> str | None:
    """The project's code for the audit row, or None. Never raises."""
    if project_id is None:
        return None
    try:
        from sqlalchemy import select

        from ..models import Project
        return (await session.execute(
            select(Project.code).where(Project.id == project_id))
        ).scalar_one_or_none()
    except Exception:                                # noqa: BLE001
        return None
