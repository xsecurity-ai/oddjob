"""The log book: what was tried against a target, and how it went.

The timeline (`app/timeline.py`) records everything that HAPPENED to a
target, most of it written by importers. This records what somebody
TRIED, with an outcome, and exists for one reader: whoever goes through
the target next -- a person, the in-product assistant, an MCP client --
and needs to know what has already been attempted so it is not attempted
again. That makes the failures the valuable half. A finding records
only what worked; "default credentials on the Tomcat manager: refused"
otherwise lives in one tester's terminal history and nowhere else.

One module, three front doors (the HTTP routes in `routers/logbook.py`,
the agent tools in `agent/logbooktools.py`, the MCP tools over HTTP),
so the rules -- what an outcome may be, how long an action is, what a
check matches -- are said once.

**Visibility follows notes.** An entry hangs off the target, and a
target shared into several engagements shows the same log book in each
of them, exactly as its notes, services and findings do (see
`TargetShare`). `project_id` records which engagement the entry was
written in; it is provenance, not a wall.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime

from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import lineage, redact
from .models import (
    LOGBOOK_OUTCOMES,
    LOGBOOK_SOURCES,
    LogbookEntry,
    Project,
    Target,
)
from .timeline import record

log = logging.getLogger("oddjob.logbook")

ACTION_MAX = 200
DETAIL_MAX = 50_000
TECHNIQUE_MAX = 64
TAG_MAX = 40
TAGS_MAX = 20
URL_MAX = 4000

#: How many entries the digest handed to an agent with a host carries.
#: Enough to cover a working session on a box; capped because the digest
#: rides along with every `get_host` / `get_target`, and a target with a
#: thousand automatic replay entries must not cost a thousand lines of
#: context on every look.
DIGEST_N = 30

#: Fields a caller may set, and their references. Derived lists below
#: read this rather than repeating it.
REF_FIELDS = ("port", "url", "web_id", "task_id", "vuln_id", "poc_id")
EDITABLE = ("action", "outcome", "technique", "detail", "tags", "hands_on_minutes", *REF_FIELDS)

#: Ordering for the digest: what failed first, because "do not repeat
#: this" is the instruction the digest exists to carry.
_OUTCOME_ORDER = {"failure": 0, "partial": 1, "inconclusive": 2,
                  "success": 3, "info": 4}


class LogbookError(ValueError):
    """A value the log book refuses. Its message is shown to the caller."""


def _clean_outcome(v) -> str:
    o = str(v or "").strip().lower()
    if o not in LOGBOOK_OUTCOMES:
        raise LogbookError(
            f"outcome must be one of {', '.join(LOGBOOK_OUTCOMES)}; got {v!r}")
    return o


def _clean_action(v) -> str:
    a = " ".join(str(v or "").split())
    if not a:
        raise LogbookError("action is required: one line saying what was tried")
    if len(a) > ACTION_MAX:
        raise LogbookError(f"action is at most {ACTION_MAX} characters; put "
                           f"the rest in detail")
    return a


def _clean_technique(v) -> str | None:
    t = str(v or "").strip().lower()
    if not t:
        return None
    if len(t) > TECHNIQUE_MAX:
        raise LogbookError(f"technique is at most {TECHNIQUE_MAX} characters "
                           f"(a short category: sqli, auth, recon)")
    return t


def _clean_detail(v) -> str | None:
    d = str(v or "").replace("\x00", "").strip()
    if not d:
        return None
    if len(d) > DETAIL_MAX:
        raise LogbookError(f"detail is at most {DETAIL_MAX} characters")
    return d


def _clean_tags(v) -> str | None:
    if v is None or v == "":
        return None
    if isinstance(v, str):
        v = v.replace(",", " ").split()
    if not isinstance(v, (list, tuple)):
        raise LogbookError("tags must be a list of short strings")
    out: list[str] = []
    for x in v:
        s = str(x).strip().lower()
        if not s:
            continue
        if len(s) > TAG_MAX:
            raise LogbookError(f"a tag is at most {TAG_MAX} characters")
        if s not in out:
            out.append(s)
    if len(out) > TAGS_MAX:
        raise LogbookError(f"at most {TAGS_MAX} tags")
    return json.dumps(out) if out else None


def _clean_int(name: str, v) -> int | None:
    if v is None or v == "":
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise LogbookError(f"{name} must be an integer") from None
    if name == "port" and not 0 < n < 65536:
        raise LogbookError("port must be 1-65535")
    if n < 0:
        raise LogbookError(f"{name} must not be negative")
    return n


def _clean_url(v) -> str | None:
    u = str(v or "").replace("\x00", "").strip()
    if not u:
        return None
    if len(u) > URL_MAX:
        raise LogbookError(f"url is at most {URL_MAX} characters")
    return u


def clean(fields: dict, *, partial: bool = False) -> dict:
    """Validate what a caller sent. -> only the keys present, cleaned.

    `partial` is an edit: absent keys stay absent, and `action`/`outcome`
    are required only when they are being set.
    """
    out: dict = {}
    for k in EDITABLE:
        if k not in fields:
            if not partial and k in ("action", "outcome"):
                raise LogbookError(f"{k} is required")
            continue
        v = fields[k]
        if k == "action":
            out[k] = _clean_action(v)
        elif k == "outcome":
            out[k] = _clean_outcome(v)
        elif k == "technique":
            out[k] = _clean_technique(v)
        elif k == "detail":
            out[k] = _clean_detail(v)
        elif k == "tags":
            out[k] = _clean_tags(v)
        elif k == "url":
            out[k] = _clean_url(v)
        elif k == "hands_on_minutes":
            if v is not None and (type(v) is not int or not 0 <= v <= 2_147_483_647):
                raise LogbookError(
                    "hands_on_minutes must be a non-negative whole number of minutes")
            out[k] = v
        else:
            out[k] = _clean_int(k, v)
    return out


def _summary(e: LogbookEntry) -> str:
    tech = f" ({e.technique})" if e.technique else ""
    return f"log book: [{e.outcome}] {e.action}{tech}"


async def create(session: AsyncSession, target: Target, project_id: int, *,
                 source: str, actor: str | None, user_id: int | None,
                 fields: dict) -> LogbookEntry:
    """Write one entry and its timeline line. Caller commits.

    Raises LogbookError for a value it refuses.
    """
    if source not in LOGBOOK_SOURCES:
        raise LogbookError(f"source must be one of {', '.join(LOGBOOK_SOURCES)}")
    vals = clean(fields)
    e = LogbookEntry(target_id=target.id, project_id=project_id,
                     author_user_id=user_id, source=source,
                     actor=(actor or None) and str(actor)[:128], **vals)
    session.add(e)
    await session.flush()
    # The timeline is the narrative of the target; an attempt belongs in
    # it, so the one place a person reads "what happened here" has it.
    await record(session, target.id, "logbook", _summary(e),
                 detail=e.detail, actor=e.actor, source=f"logbook:{e.id}")
    # And the exploration graph: every attempt -- success OR failure --
    # becomes a `fact` node anchored to the host it was tried against, so
    # the coverage ledger can tell a host that was looked at from one that
    # was not. Additive and best-effort: `emit` rolls back only itself if
    # it conflicts, never this write (see app/lineage.py). The fact is a
    # VIEW of the entry -- it carries the one-line action and a
    # back-reference, and the body stays here in `target_logbook`.
    await lineage.emit(
        session, project_id, node_type="fact", title=e.action,
        outcome=e.outcome, source=e.source, actor=e.actor, logbook_id=e.id,
        task_id=e.task_id,
        anchors=[{"target_id": target.id, "web_id": e.web_id,
                  "endpoint": e.url}])
    return e


async def update(session: AsyncSession, e: LogbookEntry, fields: dict, *,
                 actor: str | None) -> LogbookEntry:
    """Apply an edit and record it on the timeline. Caller commits."""
    vals = clean(fields, partial=True)
    changed = [k for k, v in vals.items() if getattr(e, k) != v]
    for k in changed:
        setattr(e, k, vals[k])
    if changed:
        await session.flush()
        await record(session, e.target_id, "logbook",
                     f"log book entry edited ({', '.join(changed)}): "
                     f"[{e.outcome}] {e.action}",
                     actor=actor, source=f"logbook:{e.id}")
    return e


async def record_auto(session: AsyncSession, *, target_id: int,
                      project_id: int, key: str, source: str,
                      actor: str | None, action: str, outcome: str,
                      technique: str | None = None,
                      detail: str | None = None,
                      **refs) -> LogbookEntry | None:
    """An entry written by the code that ran the attempt. Never raises.

    `key` makes it idempotent: one PoC run, one replay, one entry, no
    matter how many times the ghost delivers the result (it retries a
    submission it did not see acknowledged). Inside a savepoint, so a
    refusal here undoes only the entry and never the result being filed
    around it -- the same promise `timeline.record` makes, for the same
    reason: the log book is a side effect of the real work.

    Caller commits.
    """
    try:
        key = key[:64]
        if (await session.execute(select(LogbookEntry.id).where(
                LogbookEntry.auto_key == key))).first() is not None:
            return None
        async with session.begin_nested():
            t = await session.get(Target, target_id)
            if t is None:
                return None
            fields = {"action": str(action)[:ACTION_MAX], "outcome": outcome,
                      "technique": technique,
                      "detail": (detail or None) and str(detail)[:DETAIL_MAX],
                      **{k: v for k, v in refs.items() if k in REF_FIELDS}}
            e = await create(session, t, project_id, source=source,
                             actor=actor, user_id=None, fields=fields)
            e.auto_key = key
            await session.flush()
        return e
    except Exception:                            # noqa: BLE001
        log.warning("automatic log book entry %s not written", key,
                    exc_info=True)
        return None


# ------------------------------------------------------------------ reads
def _shown_detail_sql():
    """`shown_detail` in SQL, so a search matches what is shown and no more."""
    from .pocwork import VERDICTS
    return case(*((LogbookEntry.detail.like(word + " — %"), word) for word in VERDICTS.values()),
                else_=LogbookEntry.detail)


def _shown_action_sql():
    """`redact.replayed` in SQL."""
    return case((LogbookEntry.action.like("%eplay%"),
                 func.regexp_replace(LogbookEntry.action, redact.URL_PATTERN, r"\1\2", "g")),
                else_=LogbookEntry.action)


def filtered(stmt, *, outcome: str | None = None, source: str | None = None,
             technique: str | None = None, q: str | None = None):
    """Narrow a SELECT over LogbookEntry by the shared filters.

    `outcome` and `source` take a comma list. `q` is a case-insensitive
    substring over action, detail, technique and tags.
    """
    def _many(v):
        return [x.strip().lower() for x in str(v).split(",") if x.strip()]

    if outcome:
        stmt = stmt.where(LogbookEntry.outcome.in_(_many(outcome)))
    if source:
        stmt = stmt.where(LogbookEntry.source.in_(_many(source)))
    if technique and technique.strip():
        stmt = stmt.where(LogbookEntry.technique == technique.strip().lower())
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(_shown_action_sql().ilike(like),
                              _shown_detail_sql().ilike(like),
                              LogbookEntry.technique.ilike(like),
                              LogbookEntry.tags.ilike(like)))
    return stmt


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def shown_detail(detail: str | None) -> str | None:
    """`detail` without what a proof run said. Entries written by older builds
    hold the whole verdict after its first words; those words are all that stay."""
    from .pocwork import VERDICTS
    for word in VERDICTS.values():
        if (detail or "").startswith(word + " — "):
            return word
    return detail


def shown_event(summary: str, detail: str | None) -> tuple[str, str | None]:
    """A timeline line and its detail as they are shown. Older builds copied a
    tool's own summary onto the names it discovered."""
    if summary.startswith("found by amass"):
        detail = None
    return redact.replayed(summary), shown_detail(detail)


def _shown_url(e: LogbookEntry, url: str | None) -> str | None:
    if url and (e.auto_key or "").startswith("replay-task:"):
        return redact.cut_urls(url)
    return url


def _hides_url(e: LogbookEntry, detail: str | None) -> bool:
    """A proof run's URL is the target it reported, whatever its verdict says."""
    return detail != e.detail or (e.auto_key or "").startswith("poc-task:")


def out(e: LogbookEntry, *, host: str | None = None,
        project: str | None = None, can_edit: bool = False) -> dict:
    """The full shape, for the API and the UI."""
    try:
        tags = json.loads(e.tags) if e.tags else []
    except ValueError:
        tags = []
    detail = shown_detail(e.detail)
    refs = {k: getattr(e, k) for k in REF_FIELDS}
    if "url" in refs and _hides_url(e, detail):
        refs["url"] = None
    if "url" in refs:
        refs["url"] = _shown_url(e, refs["url"])
    return {
        "id": e.id, "target_id": e.target_id, "host": host,
        "project": project, "created_at": _iso(e.created_at),
        "updated_at": _iso(e.updated_at),
        "author_user_id": e.author_user_id, "source": e.source,
        "actor": e.actor, "action": redact.replayed(e.action), "outcome": e.outcome,
        "technique": e.technique, "detail": detail, "hands_on_minutes": e.hands_on_minutes,
        **refs,
        "tags": tags, "automatic": e.auto_key is not None,
        "can_edit": can_edit,
    }


def line(e: LogbookEntry) -> dict:
    """The compact shape an agent reads: outcome | action | technique |
    when | who. Detail is cut to a line -- the agent can ask for more
    with list_logbook, and the digest's job is "has this been done"."""
    detail = shown_detail(e.detail)
    d = " ".join((detail or "").split())
    return {"outcome": e.outcome, "action": redact.replayed(e.action),
            "technique": e.technique, "when": _iso(e.created_at),
            "who": e.actor or e.source, "source": e.source,
            **({"hands_on_minutes": e.hands_on_minutes} if e.hands_on_minutes is not None else {}),
            **({"detail": d[:160] + ("…" if len(d) > 160 else "")} if d else {}),
            **{k: _shown_url(e, e.url) if k == "url" else getattr(e, k) for k in REF_FIELDS
               if getattr(e, k) is not None and (k != "url" or not _hides_url(e, detail))}}


async def counts(session: AsyncSession, target_id: int) -> dict[str, int]:
    rows = (await session.execute(
        select(LogbookEntry.outcome, func.count())
        .where(LogbookEntry.target_id == target_id)
        .group_by(LogbookEntry.outcome))).all()
    return {o: int(n) for o, n in rows}


async def digest(session: AsyncSession, target_id: int,
                 n: int = DIGEST_N) -> dict:
    """What has been tried on this target, compact, for an agent's context.

    The most recent `n`, then ordered failures first, partial and
    inconclusive next, successes and info last -- the order of "what
    not to repeat". Counts cover every entry, not only the `n` shown,
    and `truncated` says when there were more.
    """
    c = await counts(session, target_id)
    total = sum(c.values())
    rows = (await session.execute(
        select(LogbookEntry).where(LogbookEntry.target_id == target_id)
        .order_by(LogbookEntry.created_at.desc(), LogbookEntry.id.desc())
        .limit(n))).scalars().all()
    rows = sorted(rows, key=lambda e: _OUTCOME_ORDER.get(e.outcome, 9))
    outd: dict = {"total": total, "counts": c,
                  "recent": [line(e) for e in rows]}
    if total > len(rows):
        outd["truncated"] = (f"showing the {len(rows)} most recent of {total}; "
                             f"list_logbook or logbook_check for the rest")
    if not total:
        outd["note"] = ("nothing recorded: no attempt against this target "
                        "has been logged. That is not the same as nothing "
                        "having been tried.")
    return outd


def verdict(rows: list[LogbookEntry]) -> str:
    """"3 prior attempts: 2 failed (a; b), 1 succeeded (c)"."""
    if not rows:
        return "no prior attempts recorded"
    words = {"failure": "failed", "success": "succeeded", "partial": "partial",
             "inconclusive": "inconclusive", "info": "info"}
    parts = []
    for o in ("failure", "partial", "inconclusive", "success", "info"):
        got = [e for e in rows if e.outcome == o]
        if not got:
            continue
        names = "; ".join(redact.replayed(e.action) for e in got[:3])
        more = f"; +{len(got) - 3} more" if len(got) > 3 else ""
        parts.append(f"{len(got)} {words[o]} ({names}{more})")
    n = len(rows)
    return f"{n} prior attempt{'s' if n != 1 else ''}: " + ", ".join(parts)


async def check(session: AsyncSession, target_id: int, *,
                technique: str | None = None, q: str | None = None,
                limit: int = 50) -> dict:
    """"Have we tried this?" -> matching prior attempts and a verdict.

    Matches an exact technique, OR a case-insensitive substring of `q`
    over action, detail, technique and tags -- either, not both, because
    the question is "anything like this", and an attempt filed under
    `auth` that says "default creds" in its action is the same attempt
    as a query for "default creds" with no technique.
    """
    tech = (technique or "").strip().lower()
    text = (q or "").strip()
    if not tech and not text:
        raise LogbookError("give a technique, a q, or both")
    conds = []
    if tech:
        conds.append(LogbookEntry.technique == tech)
    if text:
        like = f"%{text}%"
        conds.append(or_(_shown_action_sql().ilike(like),
                         _shown_detail_sql().ilike(like),
                         LogbookEntry.technique.ilike(like),
                         LogbookEntry.tags.ilike(like)))
    rows = (await session.execute(
        select(LogbookEntry).where(LogbookEntry.target_id == target_id,
                                   or_(*conds))
        .order_by(LogbookEntry.created_at.desc(), LogbookEntry.id.desc())
        .limit(max(1, min(int(limit or 50), 200))))).scalars().all()
    return {"verdict": verdict(list(rows)), "matches": [line(e) for e in rows],
            "returned": len(rows)}


async def project_codes(session: AsyncSession, ids) -> dict[int, str]:
    ids = list({i for i in ids if i is not None})
    if not ids:
        return {}
    return dict((await session.execute(
        select(Project.id, Project.code).where(Project.id.in_(ids)))).all())
