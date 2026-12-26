"""Campaign orchestrator (planner) — what the agent WOULD do, per target.

Given an engagement, rank its targets (`app/ranking.py`) and, for each of the
top ones, work out the campaign step the pieces already shipped imply:

  * which skills the host's fingerprint matches  (skillindex, Phase 1.2)
  * which Ghost tasks each skill would run        (skill.ghost_tasks, Phase 1.1)
  * whether the agent may queue them on its own, or must hold for the
    plan-confirm, or draft for a human              (roe.skill_gate, Phase 4.1)
  * whether scope / the RoE ceiling refuses a task at all (roe.refusal)

`plan()` is the DRY-RUN planner. It reads and decides, and queues NOTHING.

`execute()` is the other half, and it is gated: with `confirm=False` (the
default) it is `plan()` and queues nothing; with `confirm=True` it queues the
`queue`-marked tasks and ONLY those -- the recon-tier, in-scope ones the plan
already judged auto-eligible. `confirm` tasks are held for a person, `operator`
tasks are drafted, `refused` tasks never run. Every queue routes through
`create_pooled_task`, the one chokepoint the Ghost page and `task_ghost` use,
so the scope gate and the rules of engagement are applied in exactly one place
and the orchestrator cannot queue anything an operator could not. Each queue it
makes is written to 3.1's fact-graph as a `campaign:<host>` intent, so the run
is a record and can survive a context limit.

`confirm_tasks()` is the per-task human go: `execute()` holds every `confirm`
task for a person, and this queues the specific ones an operator approves by
`(host, skill, kind)` — and only those, and only while they are still
`confirm`-tier in a fresh plan, so the confirm can release an active-tier task
a person looked at but never escalate an operator or refused one.

Validation and the finding write themselves are NOT this function's job: a
queued Ghost task reports back through the existing import + verification
pipeline, which is where the result becomes a finding. `execute()` is the
decision to run; the rest of the stack carries it out.

The decision per task:

  queue     a recon-tier skill, in scope        -> auto-eligible
  confirm   an active-tier skill                 -> needs the plan-confirm
  operator  an operator-go / untiered skill      -> drafted for a person
  refused   scope or the RoE ceiling forbids it  -> never runs
"""
from __future__ import annotations

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import collateral, concurrency, factgraph, ranking, roe, skillindex, skills, skillstore
from .models import Project, Service, Target, WebAddress
from .targetshare import in_project

DEFAULT_LIMIT = 10
MAX_LIMIT = 100


async def _signals(session: AsyncSession, target_id: int):
    """The host's fingerprint signals, the same way skillhints reads them."""
    svcs = (await session.execute(
        select(Service).where(Service.target_id == target_id))).scalars().all()
    # Only the three columns the signals read (#470). A plain
    # `select(WebAddress)` loads every captured request and response
    # body on the host -- a crawled site is thousands of exchanges of up
    # to 2 MB each -- and the software worker runs this for every target
    # a fingerprint sweep touches, in one session that keeps them all.
    webs = (await session.execute(
        select(WebAddress.url, WebAddress.title, WebAddress.webserver)
        .where(WebAddress.target_id == target_id))).all()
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
    res = await ranking.rank(
        session, and_(in_project(project.id), collateral.listed(project.id)), kind=kind)
    catalogue = await skillstore.catalogue(session, "agent")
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


async def execute(session: AsyncSession, project: Project, user, *,
                  limit: int = DEFAULT_LIMIT, kind: str = "all",
                  confirm: bool = False) -> dict:
    """Run the campaign plan — the gated half. With `confirm=False` this is
    `plan()` and queues NOTHING; with `confirm=True` it queues the
    `queue`-marked tasks and only those.

    Every queue routes through `create_pooled_task` (the same chokepoint
    `task_ghost` and the Ghost page use), so the scope gate and the RoE are
    enforced there, once; a task that gate refuses lands in `errors`, not on a
    client. Each queue is recorded to the fact-graph as a `campaign:<host>`
    intent. Validation and the finding are left to the existing import pipeline
    the queued task reports into.
    """
    p = await plan(session, project, limit=limit, kind=kind)
    if not confirm:
        return {**p, "executed": False,
                "note": (f"dry run — pass confirm to queue the "
                         f"{p['totals']['queue']} auto-eligible task(s). "
                         f"Nothing was queued.")}

    from fastapi import HTTPException

    from .routers.agents import (
        PRIORITY_INTERACTIVE,
        TaskIn,
        create_pooled_task,
    )

    queued: list[dict] = []
    held: list[dict] = []
    errors: list[dict] = []
    for tgt in p["targets"]:
        host = tgt["host"]
        for skill in tgt["skills"]:
            for t in skill["tasks"]:
                if t["decision"] != "queue":
                    held.append({"host": host, "skill": skill["slug"],
                                 "kind": t["kind"], "decision": t["decision"]})
                    continue
                try:
                    body = TaskIn(kind=t["kind"], args={"targets": [host]},
                                  priority=PRIORITY_INTERACTIVE)
                    out = await create_pooled_task(body, pr=project, user=user,
                                                   session=session)
                except (HTTPException, ValueError) as e:
                    await session.rollback()
                    errors.append({"host": host, "skill": skill["slug"],
                                   "kind": t["kind"],
                                   "error": str(getattr(e, "detail", e))})
                    continue
                queued.append({"host": host, "skill": skill["slug"],
                               "kind": t["kind"], "task_id": out.id})
                await factgraph.record(
                    session, project.id, "intent", f"campaign:{host}",
                    f"queued {t['kind']} via skill {skill['slug']} "
                    f"(task {out.id})", source="orchestrator")
                await session.commit()

    return {"project": project.code, "executed": True,
            "queued": len(queued), "tasks": queued, "held": held,
            "errors": errors, "considered": p["considered"],
            "note": (f"queued {len(queued)} auto-eligible (recon-tier, "
                     f"in-scope) task(s); held {len(held)} for confirm/operator "
                     f"or as refused. Results import through the usual "
                     f"pipeline. {len(errors)} were refused at dispatch."
                     if queued or held else
                     "nothing was auto-eligible to queue.")}


async def confirm_tasks(session: AsyncSession, project: Project, user, *,
                        approvals, limit: int = DEFAULT_LIMIT,
                        kind: str = "all") -> dict:
    """Queue the `confirm`-tier tasks an operator has approved INDIVIDUALLY —
    the per-task human go `execute()` deliberately does not make on its own.

    `execute(confirm=True)` queues the auto-eligible `queue` tasks and holds
    everything else. This is the next step for the held `confirm`-tier ones: a
    person reviews `plan()` and approves specific tasks by their
    `(host, skill, kind)` triple; this queues those, and ONLY those.

    The approval is a *request*, never the authority. The decision is re-derived
    from a fresh `plan()` each call — the client says which task it approves,
    the orchestrator says whether that task is still `confirm`-tier right now. A
    triple that resolves to a `queue`, `operator` or `refused` task is REJECTED,
    not queued: a per-task confirm may not auto-run a recon task behind the
    plan-confirm's back, escalate an operator-go task, or override a scope/RoE
    refusal. The confirm tier can only release an active-tier task a person has
    looked at; it can never widen what scope and `max_impact` allow.

    Each approved queue still routes through `create_pooled_task` — the same
    chokepoint `execute()` and `task_ghost` use — so scope and the RoE are
    enforced there once more, and each is written to the fact-graph as a
    `campaign:<host>` intent noting the human confirm. With no approvals it
    queues nothing and returns the `confirm`-tier tasks available to approve.
    """
    p = await plan(session, project, limit=limit, kind=kind)
    wanted = {(a.get("host"), a.get("skill"), a.get("kind")) for a in approvals}

    from fastapi import HTTPException

    from .routers.agents import (
        PRIORITY_INTERACTIVE,
        TaskIn,
        create_pooled_task,
    )

    available: list[dict] = []   # confirm-tier tasks a person could approve
    queued: list[dict] = []
    rejected: list[dict] = []    # approvals for non-confirm tasks — refused here
    errors: list[dict] = []
    seen: set = set()
    for tgt in p["targets"]:
        host = tgt["host"]
        for skill in tgt["skills"]:
            for t in skill["tasks"]:
                triple = (host, skill["slug"], t["kind"])
                if t["decision"] != "confirm":
                    # A per-task confirm releases ONLY confirm-tier tasks. An
                    # approval aimed at anything else is refused, loudly.
                    if triple in wanted:
                        seen.add(triple)
                        rejected.append(
                            {"host": host, "skill": skill["slug"],
                             "kind": t["kind"], "decision": t["decision"],
                             "reason": (f"a per-task confirm only queues "
                                        f"confirm-tier tasks; this is "
                                        f"{t['decision']} — {t.get('reason', '')}")})
                    continue
                available.append({"host": host, "skill": skill["slug"],
                                  "kind": t["kind"], "reason": t.get("reason")})
                if triple not in wanted:
                    continue
                seen.add(triple)
                try:
                    body = TaskIn(kind=t["kind"], args={"targets": [host]},
                                  priority=PRIORITY_INTERACTIVE)
                    out = await create_pooled_task(body, pr=project, user=user,
                                                   session=session)
                except (HTTPException, ValueError) as e:
                    await session.rollback()
                    errors.append({"host": host, "skill": skill["slug"],
                                   "kind": t["kind"],
                                   "error": str(getattr(e, "detail", e))})
                    continue
                queued.append({"host": host, "skill": skill["slug"],
                               "kind": t["kind"], "task_id": out.id})
                await factgraph.record(
                    session, project.id, "intent", f"campaign:{host}",
                    f"confirmed + queued {t['kind']} via skill {skill['slug']} "
                    f"(task {out.id}) — per-task human go", source="orchestrator")
                await session.commit()

    unmatched = [{"host": h, "skill": s, "kind": k}
                 for (h, s, k) in wanted if (h, s, k) not in seen]

    return {"project": project.code, "confirmed": True,
            "queued": len(queued), "tasks": queued, "available": available,
            "rejected": rejected, "unmatched": unmatched, "errors": errors,
            "considered": p["considered"],
            "note": (f"queued {len(queued)} operator-approved confirm-tier "
                     f"task(s) through the usual chokepoint; {len(rejected)} "
                     f"approval(s) refused (not confirm-tier), "
                     f"{len(unmatched)} matched no current task, "
                     f"{len(errors)} refused at dispatch."
                     if approvals else
                     f"no approvals — {len(available)} confirm-tier task(s) "
                     f"are available to approve. Queues nothing.")}


async def fanout(session: AsyncSession, project: Project, *,
                 workers: int | None = None, limit: int = DEFAULT_LIMIT,
                 kind: str = "all") -> dict:
    """Split the campaign plan into DISJOINT host shards for parallel
    sub-agents. Queues nothing — it is the division of labour, not the work.

    The plan's targets are already ranked, so a round-robin deal spreads the
    high- and low-value hosts evenly across the workers without a bin-packing
    solve. No host lands in two shards and every planned host lands in one, so
    the agents never double-work. The worker count and each shard's slice of
    the shared connection budget come from `app/concurrency.py`; coordinate the
    run through the fact-graph (3.1).
    """
    p = await plan(session, project, limit=limit, kind=kind)
    targets = p["targets"]
    nw = concurrency.workers_for(len(targets), workers)
    per_conn = concurrency.connections_per_worker(nw)

    buckets: list[list[dict]] = [[] for _ in range(nw)]
    for i, tgt in enumerate(targets):          # round-robin by rank
        buckets[i % nw].append(tgt)

    shards = []
    for i, bucket in enumerate(buckets):
        tasks = sum(len(sk["tasks"]) for t in bucket for sk in t["skills"])
        shards.append({"worker": i + 1,
                       "hosts": [t["host"] for t in bucket],
                       "targets": len(bucket), "tasks": tasks,
                       "connection_budget": per_conn})

    return {"project": project.code, "workers": nw,
            "connection_budget_total": concurrency.CONNECTION_BUDGET,
            "connections_per_worker": per_conn,
            "max_workers": concurrency.MAX_WORKERS,
            "considered": p["considered"], "planned_targets": len(targets),
            "shards": shards,
            "note": ("disjoint host sets for ≤N parallel sub-agents; each keeps "
                     "to its own connection budget so the total in flight stays "
                     "under the shared ceiling. No host appears in two shards; "
                     "coordinate through the fact-graph.")}
