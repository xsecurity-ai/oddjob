"""Log book tools for the in-product assistant.

The same rules as the HTTP routes and the MCP tools, because all three
call `app/logbook.py`. The project is the conversation's, never the
model's; writes appear only when the site switch allows them AND the
caller holds `user` on the engagement, as for the assistant's other
writes.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from .. import logbook
from ..models import ROLE_ORDER, LogbookEntry, Target

#: Said in every description, because the point of the feature is that
#: the model does it unprompted.
WHY = ("A failed attempt is as valuable as a success -- it tells the next "
       "person not to repeat it.")


def build_logbook_tools(session, project, user, allow_writes, role, find_target,
                        tscoped):
    """`find_target(host)` and `tscoped()` are the caller's own scoping
    closures from `tools.build`, so a host outside the conversation's
    reach is not found here either."""
    from .tools import MAX_ROWS, Tool, _obj, _rows

    async def list_logbook(host: str = "", outcome: str = "", technique: str = "",
                           q: str = "", limit: int = 50, offset: int = 0) -> dict:
        n = max(1, min(int(limit or 50), MAX_ROWS))
        stmt = select(LogbookEntry, Target.host).join(
            Target, Target.id == LogbookEntry.target_id)
        if host:
            t = await find_target(host)
            if t is None:
                return {"error": f"no target {host!r} in this conversation's scope"}
            stmt = stmt.where(LogbookEntry.target_id == t.id)
        else:
            stmt = stmt.where(tscoped())
        stmt = logbook.filtered(stmt, outcome=outcome or None,
                                technique=technique or None, q=q or None)
        total = int((await session.execute(
            select(func.count()).select_from(stmt.subquery()))).scalar_one())
        rows = (await session.execute(
            stmt.order_by(LogbookEntry.created_at.desc(), LogbookEntry.id.desc())
            .limit(n).offset(max(0, int(offset))))).all()
        return _rows([{"id": e.id, "host": h, **logbook.line(e)} for e, h in rows],
                     MAX_ROWS, total, offset)

    async def logbook_check(host: str, technique: str = "", q: str = "") -> dict:
        t = await find_target(host)
        if t is None:
            return {"error": f"no target {host!r} in this conversation's scope"}
        try:
            return {"host": t.host,
                    **await logbook.check(session, t.id, technique=technique, q=q)}
        except logbook.LogbookError as e:
            return {"error": str(e)}

    reads = [
        Tool("list_logbook",
             "The log book: what has been TRIED against targets and how it "
             "went (success, failure, partial, inconclusive, info), newest "
             "first. One host, or the whole engagement with host omitted. "
             "Filter by outcome (comma list), technique, or q (text). Read "
             "it before proposing an attack so you do not repeat one that "
             "already failed. " + WHY,
             _obj({"host": {"type": "string"},
                   "outcome": {"type": "string",
                               "description": "success, failure, partial, "
                                              "inconclusive, info; comma list"},
                   "technique": {"type": "string"},
                   "q": {"type": "string"},
                   "limit": {"type": "integer"}}), list_logbook,
             title="List log book entries",
             summary="Shows what was tried against targets and how it went."),
        Tool("logbook_check",
             "Have we tried this? Prior attempts against a host that match a "
             "technique exactly (sqli, auth, recon...) or mention `q` in "
             "their action/detail, with outcome and when, and a one-line "
             "verdict (\"3 prior attempts: 2 failed (...), 1 succeeded "
             "(...)\" or \"no prior attempts recorded\"). Call it before "
             "repeating an attempt.",
             _obj({"host": {"type": "string"}, "technique": {"type": "string"},
                   "q": {"type": "string"}}, ["host"]), logbook_check,
             title="Check earlier attempts",
             summary="Tells you whether a technique was already tried on a host."),
    ]
    if not allow_writes:
        return reads

    async def add_logbook_entry(host: str, action: str, outcome: str,
                                detail: str = "", technique: str = "",
                                tags: list | str | None = None,
                                port: int | None = None, url: str = "",
                                web_id: int | None = None, task_id: int | None = None,
                                vuln_id: int | None = None,
                                poc_id: int | None = None) -> dict:
        if project is None or ROLE_ORDER.get(role or "", -1) < ROLE_ORDER["user"]:
            return {"error": "writing to the log book needs one engagement in "
                             "view and user access on it"}
        t = await find_target(host)
        if t is None:
            return {"error": f"no target {host!r} in {project.code}"}
        fields = {"action": action, "outcome": outcome, "detail": detail,
                  "technique": technique, "tags": tags, "port": port, "url": url,
                  "web_id": web_id, "task_id": task_id, "vuln_id": vuln_id,
                  "poc_id": poc_id}
        try:
            entry = logbook.clean(fields)
        except logbook.LogbookError as err:
            return {"error": str(err)}
        # A retry only when every field says the same: another URL, port or
        # evidence reference is another attempt.
        had = (await session.execute(select(LogbookEntry).where(
            LogbookEntry.target_id == t.id,
            *(getattr(LogbookEntry, k) == entry.get(k)
              for k in logbook.EDITABLE if k != "hands_on_minutes"),
            LogbookEntry.created_at > datetime.now(UTC) - timedelta(days=1))
            .limit(1))).scalars().first()
        if had is not None:
            return {"ok": True, "id": had.id, "host": t.host, "outcome": had.outcome,
                    "note": "already recorded"}
        try:
            e = await logbook.create(session, t, project.id, source="assistant",
                                     actor=f"assistant({user.username})",
                                     user_id=user.id, fields=fields)
        except logbook.LogbookError as err:
            return {"error": str(err)}
        await session.commit()
        from ..events import broker
        await broker.publish("logbook", action="create", host=t.host,
                             project=project.code)
        return {"ok": True, "id": e.id, "host": t.host, "outcome": e.outcome}

    return reads + [
        Tool("add_logbook_entry",
             "Record an attempt against a host in its log book: what was "
             "tried (`action`, one line), and the `outcome` -- success, "
             "failure, partial, inconclusive (ran, proved nothing) or info. "
             "Log EVERY meaningful attempt, including the ones that did not "
             "work. " + WHY + " Put commands, payloads and why it failed in "
             "`detail` (markdown); a short `technique` (sqli, auth, recon) "
             "is what logbook_check matches on.",
             _obj({"host": {"type": "string"},
                   "action": {"type": "string", "description": "one line, ≤200"},
                   "outcome": {"type": "string",
                               "enum": ["success", "failure", "partial",
                                        "inconclusive", "info"]},
                   "detail": {"type": "string"},
                   "technique": {"type": "string"},
                   "tags": {"type": "array", "items": {"type": "string"}},
                   "port": {"type": "integer"}, "url": {"type": "string"},
                   "web_id": {"type": "integer"}, "task_id": {"type": "integer"},
                   "vuln_id": {"type": "integer"}, "poc_id": {"type": "integer"}},
                  ["host", "action", "outcome"]),
             add_logbook_entry, writes=True,
             title="Add log book entry",
             summary="Records what was tried against a host and how it went."),
    ]
