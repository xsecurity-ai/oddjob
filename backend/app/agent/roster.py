"""The AI that works here: what each one is for, whether it is on, which model
it uses, how far it may go, and what it did lately.

Built from the settings and limits the agents themselves read. Nothing here is
switched: each row names where that is done.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import skillstore, tooldefs, toolstats
from ..models import AgentMission, LlmCall, utcnow
from . import missions, modelroute, sessions, turnbudget

DAYS = 30


@dataclass(frozen=True)
class Agent:
    key: str
    title: str
    role: str
    #: The site setting that switches it, or "" when only a model is needed.
    setting: str = ""
    default_on: bool = True
    #: A task of `modelroute`, when it can have a model of its own.
    task: str = ""
    #: The `LlmCall.kind` values it is recorded under.
    kinds: tuple[str, ...] = ()
    #: Where a person starts, stops or limits it.
    where: str = ""


AGENTS = (
    Agent("assistant", "Assistant", "Answers questions in the AI chat and does what it is asked.",
          kinds=("chat",), where="AI, Chat"),
    Agent("slack", "Slack assistant", "Answers in a project's Slack channel when mentioned.",
          "slack.answer_questions", False, kinds=("slack",), where="Site Config, Slack"),
    Agent("mission", "AI Tasks", "Works on one goal unattended until it is met or a limit is.",
          kinds=("mission",), where="AI, AI Tasks"),
    Agent("session", "Agentic testing sessions",
          "Tests one host or service unattended once its scans have finished.",
          kinds=("session",), where="Project settings, Agentic testing"),
    Agent("remediation", "Remediation writer", "Drafts how to fix a finding that does not say.",
          "agent.auto_remediation", task=modelroute.REMEDIATION, kinds=("remediation",),
          where="Site Config, Agent"),
    Agent("cvss", "CVSS scorer", "Suggests a CVSS vector for findings without one.",
          "agent.auto_cvss", task=modelroute.REMEDIATION, kinds=("cvss",),
          where="Site Config, Agent"),
    Agent("vendor", "Vendor lookup", "Names the vendor of software found on targets.",
          "agent.auto_vendor", task=modelroute.REMEDIATION, kinds=("vendor",),
          where="Site Config, Agent"),
    Agent("poc", "PoC writer", "Drafts a proof of concept for a finding. A person approves it.",
          task=modelroute.POC, kinds=("poc",), where="Project settings, and each finding"),
    Agent("reports", "Report writer", "Drafts reports from selected findings and applies edits.",
          kinds=("report_draft", "report_revise"), where="Reports"),
    Agent("signin", "Sign-in reviewer", "Checks a recorded sign-in before it is replayed.",
          kinds=("signin_review",), where="Credentials"),
)


def tool_sets(names: set[str]) -> dict[str, set[str]]:
    """Agent -> which of `names` it can be given. A background worker has none:
    it is sent text and answers with text."""
    # What `missions` adds once a person lets a run edit records.
    edits = {op.name for op in tooldefs.OPS if op.unattended}
    return {"assistant": set(names),
            "slack": names - {"get_test_recording"},
            "mission": names & (missions.READ_TOOLS | missions.WRITE_TOOLS | edits),
            "session": names & (sessions.READ | sessions.WRITE | edits)}


def _limits(key: str, cfg: dict) -> list[str]:
    steps = f"{cfg.get('agent.max_steps') or 12} model calls a turn"
    tokens = f"{turnbudget.TURN_TOKENS:,} tokens a turn"
    if key in ("assistant", "slack"):
        return [steps]
    if key == "mission":
        return ["turns, time and tokens are chosen when it is started", steps, tokens]
    if key == "session":
        return [f"{sessions.MAX_RUNNING} at once", f"{sessions.MAX_TURNS} turns",
                f"{sessions.MAX_MINUTES // 60} hours",
                f"{sessions.MAX_TOKENS:,} tokens", tokens]
    return ["one model call for each item"]


async def _used(session: AsyncSession, since: datetime) -> dict[str, dict]:
    """kind -> calls, tokens and the last one. A session's calls are recorded
    as `mission`, so they are told apart by the run they belong to."""
    kind = case((AgentMission.kind == "session", "session"), else_=LlmCall.kind)
    rows = (await session.execute(
        select(kind, func.count(), func.sum(LlmCall.total_tokens), func.max(LlmCall.created_at))
        .outerjoin(AgentMission, (AgentMission.session_id == LlmCall.session_id)
                   & (LlmCall.kind == "mission"))
        .where(LlmCall.created_at >= since).group_by(kind))).all()
    return {k: {"calls": n, "tokens": int(t or 0), "last": at} for k, n, t, at in rows}


async def roster(session: AsyncSession, names: set[str], *, usage: bool) -> list[dict]:
    from ..routers.agent import _resolve
    provider, token, model, _source, base_url, cfg = await _resolve(session, None)
    ready = bool(base_url if provider == "local" else token)
    used = await _used(session, utcnow() - timedelta(days=DAYS)) if usage else {}
    sets = tool_sets({n for n in names if not toolstats.is_off(n)})
    skills = len(await skillstore.catalogue(session, "agent"))
    out = []
    for a in AGENTS:
        on = bool(cfg.get(a.setting, a.default_on)) if a.setting else True
        if a.key == "slack":
            on = on and bool(cfg.get("slack.enabled", True))
        mine = [used.pop(k) for k in a.kinds if k in used]
        out.append({
            "key": a.key, "title": a.title, "role": a.role, "where": a.where,
            "enabled": on and ready,
            "why_off": ("" if on and ready else "switched off" if not on
                        else "no site model"),
            "setting": a.setting or None, "provider": provider if ready else None,
            "model": (modelroute.route(cfg, a.task, model) if a.task else model)
            if ready else None,
            "limits": _limits(a.key, cfg), "tools": len(sets.get(a.key, ())),
            # Those it can load, which takes the tool that loads them.
            "skills": skills if "get_skill" in sets.get(a.key, ()) else 0,
            "usage": _sum(mine) if usage else None})
    if used:
        out.append({"key": "other", "title": "Other", "role": "Model calls recorded as: "
                    + ", ".join(sorted(used)) + ".", "where": "", "enabled": None,
                    "why_off": "", "setting": None, "provider": None, "model": None,
                    "limits": [], "tools": 0, "skills": 0, "usage": _sum(list(used.values()))})
    return out


def _sum(rows: list[dict]) -> dict:
    return {"calls": sum(r["calls"] for r in rows), "tokens": sum(r["tokens"] for r in rows),
            "last": max((r["last"] for r in rows), default=None)}
