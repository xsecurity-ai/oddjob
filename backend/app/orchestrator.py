"""Campaign orchestrator (planner) — what the agent WOULD do, per target.

Given an engagement, rank its targets (`app/ranking.py`) and, for each of the
top ones, work out the campaign step the pieces already shipped imply:

  * which skills the host's fingerprint matches  (skillindex, Phase 1.2)
  * which Ghost tasks each skill would run        (skill.ghost_tasks, Phase 1.1)
  * whether the agent may queue them on its own, or must hold for the
    plan-confirm, or draft for a human              (roe.skill_gate, Phase 4.1)
  * whether scope / the RoE ceiling refuses a task at all (roe.refusal)

This is the DRY-RUN planner. It reads and decides, and queues NOTHING. The
plan it returns -- hosts, tasks, and the scope/RoE refusals, each named -- is
the same contract `task_ghost` honours: nothing runs against a client until a
person confirms. Executing the plan (queuing the `queue` tasks once a human
says go) is a separate step; the planner is what makes that safe to build, and
it is also what lets a worker survive a context limit -- the plan is state, and
3.1's fact-graph is where it can be kept.

The decision per task:

  queue     a recon-tier skill, in scope        -> auto-eligible
  confirm   an active-tier skill                 -> needs the plan-confirm
  operator  an operator-go / untiered skill      -> drafted for a person
  refused   scope or the RoE ceiling forbids it  -> never runs
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import ranking, roe, skillindex, skills
from .models import Project, Service, Target, WebAddress
from .targetshare import in_project

DEFAULT_LIMIT = 10
MAX_LIMIT = 100


async def _signals(session: AsyncSession, target_id: int):
    """The host's fingerprint signals, the same way skillhints reads them."""
    svcs = (await session.execute(
        select(Service).where(Service.target_id == target_id))).scalars().all()
    webs = (await session.execute(
        select(WebAddress).where(WebAddress.target_id == target_id))).scalars().all()
    return skillindex.host_signals(
        [{"port": s.port, "name": s.name, "product": s.product,
          "version": s.version, "banner": s.banner} for s in svcs],
        [{"url": w.url, "title": w.title, "webserver": w.webserver} for w in webs])


def _decide(project: Project, skill: skills.Skill, kind: str) -> tuple[str, str]:
    """How this skill's `kind` task would be handled. -> (decision, reason).

    Scope is checked FIRST: a task the engagement forbids is `refused`
    whatever the skill's tier, because the tier can only ever restrict, never
    widen, what scope and `max_impact` allow (Phase 4.1).
    """
    refusal = roe.refusal(project, kind)
    if refusal:
        return "refused", refusal
    gate = roe.skill_gate(skill.roe_tier)
    if gate == "auto":
        return "queue", f"{skill.roe_tier} skill, within scope — auto-eligible"
    if gate == "confirm":
        return "confirm", f"{skill.roe_tier} skill needs the plan-confirm before it queues"
    return "operator", (f"{skill.roe_tier or 'untiered'} skill is operator-run; "
                        f"draft it for a person rather than queue it")


async def plan(session: AsyncSession, project: Project, *,
               limit: int = DEFAULT_LIMIT, kind: str = "all") -> dict:
    """A dry-run campaign plan for one engagement. Queues NOTHING.

    Ranks the project's targets, and for the top `limit` names the skills each
    fingerprint matches, the Ghost tasks those skills would run, and for each
    task whether it is auto-eligible, needs the confirm, is operator-run, or is
    refused by scope. The caller (or the agent) decides what to do with it; the
    plan itself changes nothing.
    """
    res = await ranking.rank(session, in_project(project.id), kind=kind)
    catalogue = skills.load_all()
    index = skillindex.index(catalogue)
    considered = min(max(1, min(limit, MAX_LIMIT)), len(res["targets"]))

    targets_out: list[dict] = []
    totals = {"queue": 0, "confirm": 0, "operator": 0, "refused": 0}
    for row in res["targets"][:considered]:
        members = (await session.execute(
            select(Target).where(in_project(project.id),
                                 Target.host == row["host"]))).scalars()
        # Target shares grant membership. Retain the planner's existing
        # holding-project restriction; using the membership helper must not
        # make a shared-in target newly eligible for planning.
        t = next((member for member in members if member.project_id == project.id), None)
        if t is None:
            continue
        exp, blob = await _signals(session, t.id)
        matched = skillindex.rank(index, exp, blob)
        skill_plans: list[dict] = []
        for m in matched:
            skl = skillindex.pick(catalogue, m["slug"])
            if skl is None:
                continue
            tasks = []
            for task_kind in (skl.ghost_tasks or []):
                decision, reason = _decide(project, skl, task_kind)
                totals[decision] += 1
                tasks.append({"kind": task_kind, "decision": decision,
                              "reason": reason})
            skill_plans.append({"slug": skl.slug, "roe_tier": skl.roe_tier,
                                "gate": roe.skill_gate(skl.roe_tier),
                                "tasks": tasks})
        if skill_plans:
            targets_out.append({"host": row["host"], "score": row["score"],
                                "skills": skill_plans})

    return {"project": project.code, "dry_run": True, "queued": 0,
            "ranked_of": res["ranked_of"], "considered": considered,
            "targets": targets_out, "totals": totals,
            "note": ("dry run — nothing was queued. `queue` tasks are "
                     "auto-eligible (recon-tier, in scope); `confirm` tasks "
                     "need the plan-confirm; `operator` tasks are drafted for a "
                     "person; `refused` are out of scope/RoE and will not run.")}
