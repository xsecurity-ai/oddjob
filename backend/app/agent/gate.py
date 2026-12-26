"""The interception / approval gate: match a call, decide, record who decided.

WHY THIS FILE EXISTS
--------------------
Control over what the in-product agent may DO used to be coarse: a
site-wide write switch and the project ACLs. Either the agent could write
or it could not. There was no way to say "it may do most things on its
own, but hold anything that reaches outside the database for me to look
at", and no record of who let a given action run.

This module is that gate. An operator writes RULES; a rule matches a
tool/action call and either HOLDS it for approval or DENIES it outright.
Every decision is stamped with its decider -- a human in the panel, an
automatic rule, or the thread's `turbo` switch -- because "who let this
run" is the whole question the gate answers.

THE CHOKEPOINT
--------------
It is consulted at exactly one place: `app/agent/tools.py`'s `run`, the
single door every in-process tool result passes through (and where
feat-01 already frames output as untrusted). One door, so a call cannot
find the surface that was left ungated, exactly as the untrusted-framing
argument runs. `run` has no database session, so the gate carries its
context on a contextvar (`active()`) set by the chat endpoint, and opens
its own short-lived session to read rules and record decisions -- the
same shape `app/agent/accounting.py` uses for the usage row.

THE THREE WAYS A RULE MATCHES
-----------------------------
A call is rendered two ways and a rule is tried against the relevant one:

  * `string`  -- a literal substring of the RENDERED call: the tool name
                 followed by its arguments as sorted JSON. Case-sensitive.
  * `regex`   -- `re.search` over that same rendered call.
  * `argv_prefix` -- a JSON array of 1-8 tokens that must equal the
                 leading NON-FLAG tokens of a SIMPLE command assembled
                 from the call's string arguments. Flags (tokens starting
                 with `-`) are dropped before comparing. A compound
                 command -- anything carrying a pipe, a subshell, a
                 redirection, a command substitution, or a separator --
                 is NOT a simple command and never matches an argv rule
                 (use `string`/`regex` for those). This is deliberately
                 strict: an argv rule says "this exact program, however
                 it is flagged", and a shell one-liner that merely
                 contains the program name is a different thing.

The matcher is a pure function (`rule_matches`) with no database and no
I/O, so its corners -- prefix exactness, flags ignored, compound commands
rejected -- are tested directly.

REQUIRE APPROVAL
----------------
Beside the rules an operator writes, every tool has a Require Approval
setting (`app/tooldefs.py` for the defaults, `ToolPolicy` for a site
admin's change). A call it holds is released for ONE run, not for the rest
of the thread. Auto-approval -- a chat's turbo, a project's standing order
for agentic sessions, an API key's switch -- skips it, deletes and admin
changes included, and the audit says which switch did.

TURBO DOES NOT OVERRIDE DENY
----------------------------
`turbo` auto-approves what a `require` rule held, recording
`decided_by=turbo`. It does NOT touch a `deny`: deny is evaluated first
and short-circuits, so the one thing an operator marked "never" stays
never even with turbo on. That asymmetry is the point of having two
effects rather than one.
"""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import re
import shlex
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta

from .. import tooldefs
from ..models import Approval, ApprovalRule
from .inteltools import LOCAL_INTEL_TOOLS

#: How long an approval of a Require Approval call waits to be used.
APPROVAL_TTL = timedelta(hours=24)

#: Shell metacharacters that make a command NOT a single simple command.
#: Their mere presence -- even inside quotes -- disqualifies the string
#: from argv-prefix matching, which is the safe direction: an argv rule
#: declines to match rather than matching a prefix of something compound.
_COMPOUND = ("|", "&", ";", "<", ">", "`", "$(", "${", "(", ")", "\n",
             "\r")


def call_subjects(tool_name: str,
                  args: dict | None) -> tuple[str, list[str]]:
    """Render one call two ways: the full subject, and command candidates.

    -> (rendered, commands)

    `rendered` is `tool_name` plus the arguments as sorted-key JSON. It is
    what `string`/`regex` rules match and what the panel shows a human.

    `commands` is the list of command-shaped strings an `argv_prefix` rule
    is tried against: each individual string argument value (because the
    command usually lives in ONE argument -- `command`, `raw`, `cmd` --
    beside bookkeeping ones like `kind` that would otherwise push the real
    program out of argv[0]), plus the values joined, as a fallback for a
    call that spreads a command across several. An argv rule matches if it
    matches ANY candidate, so a `["nmap"]` rule still catches a
    `{kind: shell, command: "nmap ..."}` call.
    """
    args = args or {}
    try:
        rendered = f"{tool_name} " + json.dumps(args, sort_keys=True,
                                                default=str)
    except (TypeError, ValueError):
        rendered = f"{tool_name} {args!r}"
    parts = [v for v in args.values() if isinstance(v, str) and v.strip()]
    commands: list[str] = []
    for p in parts:
        if p not in commands:
            commands.append(p)
    joined = " ".join(parts)
    if joined and joined not in commands:
        commands.append(joined)
    return rendered, commands


def command_for_record(commands: list[str]) -> str | None:
    """The command string to keep on the decision row, for the audit trail.

    The simple-command candidate with the most tokens -- the fullest
    command the call carried -- or None when none parses as one.
    """
    best: str | None = None
    best_len = 0
    for c in commands:
        argv = _simple_argv(c)
        if argv is not None and len(argv) >= best_len:
            best, best_len = c, len(argv)
    return best


def _simple_argv(command: str | None) -> list[str] | None:
    """The parsed argv of `command` IF it is a single simple command.

    None for a compound command (pipe, subshell, substitution,
    redirection, separator) or one that does not lex -- in every one of
    which an argv-prefix rule must decline to match.
    """
    if not command or not command.strip():
        return None
    if any(tok in command for tok in _COMPOUND):
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    return argv or None


def _non_flag(argv: list[str]) -> list[str]:
    """`argv` with flag tokens (those starting with `-`) removed."""
    return [t for t in argv if not t.startswith("-")]


def _argv_tokens(pattern: str) -> list[str] | None:
    """The 1-8 token list an argv_prefix pattern holds, or None if invalid.

    The pattern is stored as a JSON array string. A pattern that is not a
    JSON list of 1-8 non-empty strings never matches -- a malformed rule
    is inert, not an error at decision time.
    """
    try:
        toks = json.loads(pattern)
    except (TypeError, ValueError):
        return None
    if (not isinstance(toks, list) or not (1 <= len(toks) <= 8)
            or not all(isinstance(t, str) and t != "" for t in toks)):
        return None
    return toks


def rule_matches(pattern_type: str, pattern: str, rendered: str,
                 commands: list[str] | str | None) -> bool:
    """Whether a rule of this type/pattern matches the rendered call.

    Pure: no database, no I/O. `rendered` is the string/regex subject;
    `commands` is the argv subject -- a list of candidate command strings
    (a bare string is accepted too, for direct testing). An argv rule
    matches if it matches ANY candidate. See the module docstring for the
    semantics of each type.
    """
    if pattern_type == "string":
        return bool(pattern) and pattern in rendered
    if pattern_type == "regex":
        try:
            return re.search(pattern, rendered) is not None
        except re.error:
            # A rule that will not compile is inert, not a crash in the
            # agent loop -- the panel is where a bad regex is noticed.
            return False
    if pattern_type == "argv_prefix":
        want = _argv_tokens(pattern)
        if want is None:
            return False
        if commands is None:
            cands: list[str] = []
        elif isinstance(commands, str):
            cands = [commands]
        else:
            cands = commands
        for c in cands:
            argv = _simple_argv(c)
            if argv is None:
                continue
            if _non_flag(argv)[: len(want)] == want:
                return True
        return False
    return False


def subject_key(session_id: int | None, tool_name: str, rendered: str) -> str:
    """The dedupe/lookup key: sha256(session | tool | rendered call).

    Same call, same thread -> same key, so a retry finds the first
    decision instead of stacking a second pending row, and an approval
    granted in the panel lets the next identical attempt through.
    """
    raw = f"{session_id or 0}\x00{tool_name}\x00{rendered}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------- context
@dataclass(frozen=True)
class GateContext:
    """What the chokepoint needs to gate a call, carried on a contextvar.

    Set by the chat endpoint around the provider loop; absent everywhere
    else, which is what makes the gate opt-in -- a tool call with no
    context set (a test harness, a surface that has not wired it) runs
    exactly as it did before this feature existed.
    """
    project_id: int | None
    #: The thread the call is in -- the "task" turbo is scoped to.
    session_id: int | None
    #: The per-thread auto-approve switch.
    turbo: bool = False
    #: Who switched it on. See `AgentSession.turbo_by_id`.
    turbo_by_id: int | None = None
    #: Calls this context holds whether or not a rule names them, as
    #: (tool, args) -> why, or None. Agentic sessions use it.
    hold: Callable[[str, dict], str | None] | None = None
    #: Asked when a call would be held: the user an automatic approval is
    #: recorded against, or None to wait for a person. Never reaches a deny.
    auto: Callable[[], Awaitable[int | None]] | None = None
    #: The same for the create, edit and delete tools of `app/tooldefs.py`,
    #: which a project lets its sessions use by a switch of their own.
    auto_edit: Callable[[], Awaitable[int | None]] | None = None
    #: A call a person has refused stays refused, rather than being asked
    #: again. For runs with nobody reading along.
    sticky_denials: bool = False
    #: Whose model is calling. An approval outside a thread is bound to them.
    user_id: int | None = None
    #: The name of an API key whose owner let it skip approvals.
    key_bypass: str | None = None
    #: False for a surface the operator's own rules were never written for:
    #: the MCP server's older tools. Require Approval still applies.
    rules: bool = True
    #: Approvals already marked as run, by whoever is about to run them.
    claimed: set[int] = field(default_factory=set)


_ACTIVE: contextvars.ContextVar[GateContext | None] = contextvars.ContextVar(
    "oddjob_gate_context", default=None)


@contextlib.contextmanager
def active(ctx: GateContext) -> Iterator[None]:
    """Make `ctx` the gate context for the duration of the block."""
    token = _ACTIVE.set(ctx)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def current() -> GateContext | None:
    """The gate context in force, or None when the gate is not wired."""
    return _ACTIVE.get()


# --------------------------------------------------------------- decision
@dataclass(frozen=True)
class GateDecision:
    """What the gate decided about one call.

    `allow` False means the action must NOT run; `reason` is the sentence
    the model is handed in its place -- an honest "this is held / this is
    refused", not a silent drop. `approval_id` points at the row recorded
    so the panel and the model are talking about the same thing.
    """
    allow: bool
    reason: str = ""
    approval_id: int | None = None
    decided_by: str | None = None


async def decide(tool_name: str, args: dict | None, *,
                 preview: str | None = None,
                 min_role: str | None = None) -> GateDecision | None:
    """Consult the gate for one call. None means "no gate in force".

    Reads the contextvar; with no context (the default) the gate is not
    wired and this returns None so `run` behaves exactly as before. With
    a context it opens its own session, evaluates the project's rules and
    the site-wide ones together, records the decision, and returns it.

    Deny is checked first and wins outright. A `require` match is
    auto-approved when the thread's turbo is on (decided_by=turbo), let
    through when this exact call already has a standing approval in the
    thread, or otherwise HELD -- a pending row, and `allow` False.

    `preview` is what the call would do, for the person deciding, and
    `min_role` what they must hold at least.
    """
    ctx = current()
    if ctx is None:
        return None

    from sqlalchemy import or_, select

    from ..db import SessionLocal
    from ..models import utcnow
    from ..toolrun import requires_approval

    args = args or {}
    min_role = min_role or tooldefs.min_role(tool_name)
    rendered, commands = call_subjects(tool_name, args)
    key = subject_key(ctx.session_id, tool_name, rendered)
    lookup = [Approval.subject_key == key]
    if ctx.session_id is None and ctx.user_id is not None:
        # No thread to tell two callers, or two engagements, apart.
        lookup += [Approval.requested_by_id == ctx.user_id,
                   Approval.project_id == ctx.project_id]
    # Keep exact-call binding and matching on the unredacted call. The
    # approval panel is not the conversation: do not put document edits,
    # search text, or other arbitrary strings into a durable approval row.
    if tool_name in LOCAL_INTEL_TOOLS:
        # Slack has no AgentSession; a standing approval for the exact
        # text in one engagement must not approve it in another.
        lookup.append(Approval.project_id == ctx.project_id)
        target_id = args.get("target_id")
        target = f" target_id={target_id}" if type(target_id) is int else ""
        subject = f"{tool_name}{target} [intel arguments withheld]"
        command = None
    else:
        # Everyone on the engagement can read an approval.
        subject, shown = call_subjects(tool_name, tooldefs.mask_args(tool_name, args))
        command = command_for_record(shown)

    def row_for(**kw) -> Approval:
        return Approval(
            project_id=ctx.project_id, session_id=ctx.session_id,
            tool_name=tool_name, subject=subject, command=command,
            subject_key=key, preview=preview, min_role=min_role,
            requested_by_id=ctx.user_id, **kw)

    async with SessionLocal() as s:
        rules = (await s.execute(
            select(ApprovalRule).where(
                ApprovalRule.enabled.is_(True),
                or_(ApprovalRule.project_id.is_(None),
                    ApprovalRule.project_id == ctx.project_id))
            .order_by(ApprovalRule.id))).scalars().all() if ctx.rules else []

        deny = next((r for r in rules if r.effect == "deny"
                     and rule_matches(r.pattern_type, r.pattern, rendered,
                                      commands)), None)
        if deny is not None:
            # Record the refusal once per distinct call in the thread --
            # a model looping on a denied action must not write a row a
            # call. Deny ALWAYS wins; turbo never reaches here.
            existing = (await s.execute(
                select(Approval).where(*lookup, Approval.status == "denied")
                .limit(1))).scalars().first()
            if existing is None:
                s.add(row_for(rule_id=deny.id, status="denied",
                              decided_by="rule", decided_at=utcnow()))
                await s.commit()
            return GateDecision(
                allow=False, decided_by="rule",
                reason=(f"Denied by approval rule '{deny.name}'. This action "
                        f"is refused by policy and will not run; turbo does "
                        f"not override a deny. Ask the operator if you believe "
                        f"it should be allowed."))

        need = next((r for r in rules if r.effect == "require"
                     and rule_matches(r.pattern_type, r.pattern, rendered,
                                      commands)), None)
        builtin = ctx.hold(tool_name, args) if ctx.hold else None
        policy = (tooldefs.dangerous_call(tool_name, args)
                  and await requires_approval(s, tool_name)
                  and not await settled(s, ctx.project_id, tool_name, args))
        if need is None and builtin is None and not policy:
            return GateDecision(allow=True)
        held_by = (f"rule '{need.name}'" if need is not None else builtin
                   or "this tool's Require Approval setting")
        rule_id = need.id if need is not None else None

        if ctx.sticky_denials:
            refused = (await s.execute(
                select(Approval).where(*lookup, Approval.status == "denied",
                                       Approval.decided_by == "human")
                .limit(1))).scalars().first()
            if refused is not None:
                return GateDecision(
                    allow=False, approval_id=refused.id, decided_by="human",
                    reason=("A person denied this exact action. It has not "
                            "run and will not. Do not retry it or work "
                            "around it."
                            + (f" Their note: {refused.note}" if refused.note else "")))

        # A standing approval for this exact call in this thread lets it
        # through -- this is how "approve in the panel, then the model
        # retries" resolves without re-prompting.
        # One that Require Approval held is spent by the run it allows.
        standing = [*lookup, Approval.status == "approved"]
        if policy:
            standing.append(or_(
                Approval.id.in_(ctx.claimed),
                Approval.ran_at.is_(None)
                & (Approval.decided_at > utcnow() - APPROVAL_TTL)))
        approved = (await s.execute(
            select(Approval).where(*standing).order_by(Approval.id.desc())
            .limit(1).with_for_update())).scalars().first()
        if approved is not None and policy:
            ctx.claimed.discard(approved.id)
            approved.ran_at = approved.ran_at or utcnow()
            await s.commit()
        if approved is not None:
            return GateDecision(allow=True, approval_id=approved.id,
                                decided_by=approved.decided_by)

        who = auto_user = None
        if ctx.key_bypass is not None:
            who = "key"
        elif ctx.turbo and (not policy or await _may_release(
                s, ctx, ctx.turbo_by_id, min_role)):
            who = "turbo"
        elif auto := (ctx.auto_edit if policy and tool_name in tooldefs.BY_NAME
                      else ctx.auto):
            auto_user = await auto()
            if auto_user is not None and (not policy or await _may_release(
                    s, ctx, auto_user, min_role)):
                who = "auto"
        if who is not None:
            row = row_for(
                rule_id=rule_id, status="approved", decided_by=who,
                decided_at=utcnow(), ran_at=utcnow(),
                decided_by_user_id=auto_user)
            s.add(row)
            if policy:
                await _record_bypass(
                    s, ctx, subject, {
                        "key": f"the switch on API key {ctx.key_bypass!r}",
                        "turbo": "auto-approve on this chat",
                        "auto": "the project's auto-approve for agentic "
                                "sessions"}[who])
            await s.commit()
            return GateDecision(allow=True, approval_id=row.id,
                                decided_by=who)

        # Held. One pending row per distinct call; a retry finds it.
        pending = (await s.execute(
            select(Approval).where(*lookup, Approval.status == "pending")
            .limit(1))).scalars().first()
        if pending is None:
            pending = row_for(rule_id=rule_id, status="pending")
            s.add(pending)
            await s.commit()
        return GateDecision(
            allow=False, approval_id=pending.id,
            reason=(f"Held for operator approval by {held_by}. This "
                    f"action has NOT run. It waits as approval {pending.id} on "
                    f"the Waiting Approvals page; once a person approves it, "
                    f"make the same call again. Do not work around it."))


async def settled(s, project_id: int | None, tool_name: str, args: dict) -> bool:
    """A call Require Approval has nothing to ask about: pulling again a
    repository this engagement already holds a copy of."""
    if tool_name != "pull_repository":
        return False
    from ..models import Repository
    try:
        repo = await s.get(Repository, int(args.get("repository_id")))
    except (TypeError, ValueError):
        return False
    return bool(repo and repo.project_id == project_id and repo.snapshot)


async def _may_release(s, ctx: GateContext, user_id: int | None,
                       min_role: str) -> bool:
    """Whether whoever threw a switch could have approved this call: it is
    their own call, or they hold the role it needs."""
    from ..models import ROLE_ORDER, User
    from ..security import effective_role, is_site_admin_member
    if user_id is None:
        return False
    if user_id == ctx.user_id:
        return True
    user = await s.get(User, user_id)
    if user is None or not user.is_active:
        return False
    if min_role == "site" or ctx.project_id is None:
        return await is_site_admin_member(s, user_id)
    role = await effective_role(s, user, ctx.project_id)
    return ROLE_ORDER.get(role or "", -1) >= ROLE_ORDER[min_role]


async def _record_bypass(s, ctx: GateContext, subject: str, switch: str) -> None:
    from .. import audit
    from ..models import Project, User
    code = None
    if ctx.project_id is not None:
        code = (await s.get(Project, ctx.project_id)).code
    user = await s.get(User, ctx.user_id) if ctx.user_id is not None else None
    await audit.record(
        s, "mcp" if ctx.key_bypass is not None else "agent",
        "tool.approval_bypassed", user=user, project_code=code,
        detail=f"Approval skipped by {switch}: {subject}")
