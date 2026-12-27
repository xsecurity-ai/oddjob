"""Holding a finding until it has been validated.

A finding that a TOOL or a MODEL reported is not a vulnerability entry
until something has checked it. While a model is configured for the
project and a Ghost that can sandbox a script is online, such a finding
is written as a CANDIDATE; `agent/validator.py` then writes a bash or
python proof, has a Ghost run it, and publishes the finding, or records
it as a false positive.

**Why a column on `vulns` and not a second table.** Findings are created
by importers, asset scanning, the version matcher, takeover detection,
the NSE sweep, agent tools, the bulk API and several routes, and all of
them upsert on the `vulns` row. A second table would need every one of
them taught a second write path, and the one that was missed would
publish unchecked. So there is one rule, applied to every INSERT
(`_before_flush`), and one filter, applied to every ORM SELECT
(`_only_published`): a held row does not exist for lists, counts,
reports, exports, Slack or any other reader unless that reader asks for
it with `include_held`.

The filter is deliberately the default. A query that forgets about this
module hides candidates; it cannot show them.

**What it does not cover:** SQL written against the table rather than
the ORM class. There is none for `vulns` today.
"""
from __future__ import annotations

import contextlib
import contextvars
import os
from collections.abc import Iterator

from sqlalchemy import event, or_, select
from sqlalchemy.orm import Session, with_loader_criteria

#: Waiting for a proof to be written or run.
CANDIDATE = "candidate"
#: A proof is on a Ghost, or its result is being judged.
VALIDATING = "validating"
#: Positively disproved. Kept, hidden, so a re-scan neither recreates it
#: nor spends another validation on it. This is the suppression record.
FALSE_POSITIVE = "false_positive"
#: A proof is written and a person has to approve it before it runs
#: (app/pocapproval.py).
AWAITING = "awaiting_approval"
HIDDEN = (CANDIDATE, VALIDATING, AWAITING, FALSE_POSITIVE)

#: Published states. NULL is a finding a person entered, or one that
#: predates validation.
VALIDATED = "validated"
COULD_NOT = "could_not_validate"
NOT_VALIDATED = "not_validated"
#: A person published a finding over a false-positive verdict.
OVERRIDDEN = "published_override"

#: Who is writing: None (a tool: scanners, workers, Ghost results),
#: "person", or "agent" (a model, in the product or over MCP).
ORIGIN: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "finding_origin", default=None)

#: Session/statement option that lets a reader see held rows.
INCLUDE = "include_held"
SEE = {INCLUDE: True}


def enabled() -> bool:
    return os.environ.get("ODDJOB_FINDING_VALIDATION", "1") not in (
        "0", "false", "no")


def mark_person() -> None:
    """This request is a person entering findings: do not hold them.

    Only when nothing said otherwise first. A route reached through an
    agent tool, or through the MCP server, is still the model writing.
    """
    if ORIGIN.get() is None:
        ORIGIN.set("person")


@contextlib.contextmanager
def origin(who: str | None) -> Iterator[None]:
    token = ORIGIN.set(who)
    try:
        yield
    finally:
        ORIGIN.reset(token)


def is_held(vuln) -> bool:
    return vuln is not None and vuln.validation_state in HIDDEN


# --------------------------------------------------------- can it be checked?
def model_ready(session: Session, project) -> bool:
    """Is there a model that could write a proof for this project?

    The same rules as `routers.agent._resolve`, read synchronously
    because the caller is inside a flush.
    """
    from .models import LlmProfile, Setting
    keys = ["agent.provider", "agent.local_base_url", "agent.anthropic_token",
            "agent.openai_token", "agent.local_token"]
    cfg = {s.key: s.value for s in session.execute(
        select(Setting).where(Setting.key.in_(keys))).scalars()}
    provider = (project.agent_provider or cfg.get("agent.provider")
                or "anthropic").lower()
    if provider == "local":
        ok = (project.agent_local_base_url or cfg.get("agent.local_base_url")
              or "").strip()
    else:
        if provider not in ("anthropic", "openai"):
            provider = "anthropic"
        ok = (getattr(project, f"agent_{provider}_token", None)
              or cfg.get(f"agent.{provider}_token") or "").strip()
    if ok:
        return True
    return session.execute(select(LlmProfile.id).where(
        LlmProfile.project_id == project.id,
        LlmProfile.token.is_not(None)).limit(1)).first() is not None


#: What a Ghost reports in its tool inventory when it can run a script
#: that nobody has read: python3, bash, root to drop from, and iptables to
#: confine it with. ghost/internal/tasks/pocsandbox_unix.go.
SANDBOX_TOOL = "script_sandbox"


def has_sandbox(tools_json: str | None) -> bool:
    return f'"{SANDBOX_TOOL}"' in (tools_json or "")


def ghost_query(project_id: int):
    from .models import Agent
    return (select(Agent.id)
            .where(Agent.project_id == project_id, Agent.status == "online",
                   Agent.tools.contains(f'"{SANDBOX_TOOL}"', autoescape=True))
            .limit(1))


def _can_validate(session: Session, target_id: int) -> bool:
    cache = session.info.setdefault("_can_validate", {})
    from .models import Project, Target
    target = session.get(Target, target_id)
    if target is None:
        return False
    pid = target.project_id
    if pid not in cache:
        project = session.get(Project, pid)
        cache[pid] = bool(
            project is not None
            and session.execute(ghost_query(pid)).first() is not None
            and model_ready(session, project))
    return cache[pid]


def _source_only(session: Session, target_id: int, scanner: str | None) -> bool:
    """A flaw read from a repository (app/repos/). A script has nothing to run
    against but the site hosting the code, which is not a target. A leaked
    secret is different: its issuer is asked, and no script is written."""
    from .agent.validator import SECRET_SCANNERS
    from .models import Target
    target = session.get(Target, target_id)
    return (target is not None and target.kind == "repo"
            and (scanner or "") not in SECRET_SCANNERS)


def _before_flush(session: Session, _ctx, _instances) -> None:
    from .models import Vuln, utcnow
    fresh = [o for o in session.new
             if isinstance(o, Vuln) and o.validation_state is None]
    if ORIGIN.get() == "person":
        # A person filing a report that names a candidate has entered the
        # finding by hand: it is not held any more.
        for o in session.dirty:
            if (isinstance(o, Vuln) and o.validation_state == CANDIDATE
                    and session.is_modified(o)):
                o.validation_state = None
    if not fresh:
        _queue_triage(session, [o for o in session.new if isinstance(o, Vuln)])
        return
    _remember_dismissed(session, fresh)
    fresh = [v for v in fresh if v.validation_state is None]
    if ORIGIN.get() == "person" or not enabled():
        _queue_triage(session, fresh)
        return
    # Read per flush: a Ghost can go offline between two of them.
    session.info.pop("_can_validate", None)
    with session.no_autoflush:
        for v in fresh:
            tid = v.target_id or (v.target.id if v.target is not None else None)
            if tid is None:
                continue
            if _source_only(session, tid, v.scanner):
                v.validation_state = NOT_VALIDATED
                v.validation_reason = (
                    "published without validation: it was read from source "
                    "code, and there is no host to run a proof against")
            elif _can_validate(session, tid):
                v.validation_state = CANDIDATE
                v.validation_queued_at = utcnow()
            else:
                v.validation_state = NOT_VALIDATED
                v.validation_reason = (
                    "published without validation: no model was configured, "
                    "or no Ghost able to run a sandboxed script was online")
    _queue_triage(session, fresh)


def _remember_dismissed(session: Session, fresh: list) -> None:
    """A tool found again what is in the trash as a false positive: hide it.

    Only a tool, which a scan somebody imported is too: `scanner_severity` is
    the severity a tool read. A person or a model that files a finding has
    something to say, and one that vanished as they did would look like a fault.
    """
    from .models import utcnow
    from .trash import REMEMBERED, dismissed_again
    if ORIGIN.get() is not None:
        fresh = [v for v in fresh if v.scanner_severity is not None]
    with session.no_autoflush:
        again = dismissed_again(session, fresh)
    for v in again:
        v.validation_state = v.triage = FALSE_POSITIVE
        v.validation_reason = v.triage_note = (
            "found again by a scan. The same finding is in the trash as a "
            "false positive; restore that one if it is real")
        v.triage_by, v.triage_at = REMEMBERED, utcnow()


def _queue_triage(session: Session, new: list) -> None:
    """Mark published findings for the `auto_triage` standing order.

    Held ones are queued when they are published. Decided here rather than
    by the worker so that switching the order or a model on later never
    reaches back over what already existed.
    """
    from .models import Project, Target, utcnow
    new = [v for v in new if v.validation_state not in HIDDEN
           and v.ai_triage_queued_at is None]
    if not new:
        return
    ready: dict[int, bool] = {}
    with session.no_autoflush:
        for v in new:
            tid = v.target_id or (v.target.id if v.target is not None else None)
            target = session.get(Target, tid) if tid else None
            if target is None:
                continue
            pid = target.project_id
            if pid not in ready:
                project = session.get(Project, pid)
                ready[pid] = bool(project and project.auto_triage
                                  and model_ready(session, project))
            if ready[pid]:
                v.ai_triage_queued_at = utcnow()


def _only_published(state) -> None:
    if not state.is_select or state.is_column_load or state.is_relationship_load:
        return
    if (state.execution_options.get(INCLUDE)
            or state.session.info.get(INCLUDE)):
        return
    from .models import Poc, Vuln
    state.statement = state.statement.options(
        with_loader_criteria(
            Vuln, or_(Vuln.validation_state.is_(None),
                      Vuln.validation_state.not_in(HIDDEN)),
            include_aliases=True),
        with_loader_criteria(Poc, Poc.held.is_(False), include_aliases=True))


def published_only(session, stmt) -> list:
    """The same filter as WHERE clauses, for a query made of bare tables.

    `_only_published` attaches to the ORM entities a statement selects. A
    count over `get_final_froms()` selects none, so it would count rows
    whose list does not show them.
    """
    from sqlalchemy.sql.selectable import Join

    from .models import Poc, Vuln
    if session.info.get(INCLUDE) or stmt.get_execution_options().get(INCLUDE):
        return []
    # Joins only. A table inside a joined subquery is not in the outer FROM,
    # and naming it here would cross join the count with it.
    tables, todo = set(), list(stmt.get_final_froms())
    while todo:
        f = todo.pop()
        if isinstance(f, Join):
            todo += [f.left, f.right]
        else:
            tables.add(f)
    out = []
    if Vuln.__table__ in tables:
        c = Vuln.__table__.c.validation_state
        out.append(or_(c.is_(None), c.not_in(HIDDEN)))
    # Only when proofs are what is being counted: beside findings they are
    # an outer join, where a filter would drop every finding with no proof.
    elif Poc.__table__ in tables:
        out.append(Poc.__table__.c.held.is_(False))
    return out


def install() -> None:
    if not event.contains(Session, "before_flush", _before_flush):
        event.listen(Session, "before_flush", _before_flush)
        event.listen(Session, "do_orm_execute", _only_published)
