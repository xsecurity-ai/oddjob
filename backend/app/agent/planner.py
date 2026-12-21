"""The autonomous planner loop (feat-06), first slice.

WHAT THIS IS
------------
The in-product agent is tool-at-a-time and operator-steered: it answers a
question, then stops. There is no engine that, on its own, reads what the
engagement has NOT looked at yet and turns it into the next concrete move.
This module is that engine, still deliberately SMALL and SAFE: it reads the
exploration frontier (feat-04), ranks what is worth doing next
worst-explored-first, and -- only when autonomy is switched on for the
project -- advances exactly ONE bounded cycle. Slice one recorded intents
only; slice two (`autonomy_fire_probes`) lets a cycle also dispatch one
real read-only probe to conclude an open intent. Both stay behind the gate,
the ROE, the budget and the noise profile.

It is NOT a background daemon and NOT a mass-targeting mechanism. The two
halves are:

  * **propose** -- always available. Ranks the frontier into an ordered
    plan with a rationale per step, and (when writes are on) records the
    plan as a planner `goal` node with an `intent` under it per dark/stale
    host. Records nothing against the client's network; writes only the
    goal/intent layer of the graph, exactly as `add_exploration_step`
    does, through the same `lineage.emit` seam.

  * **step** -- opt-in, default OFF. One bounded cycle: pick the top
    ACTIONABLE frontier move, run the appropriate existing agent action,
    through the approval gate and paced by the noise governor, then re-read
    the frontier so the one subject it advanced is visible. Bounded by the
    project's `autonomy_max_cycles`; with that at 0 the planner only
    proposes.

TWO ACTIONS A CYCLE CAN TAKE
----------------------------
The frontier has two forward moves, and they are two separate opt-ins:

  * **record an intent** (slice one). A genuinely dark host becomes a
    recorded INTENT to probe it: the transition `untested_asset ->
    open_intent`. Real progress on the coverage ledger, costs NO packets,
    reversible. This is always what a cycle does for a probe/recheck move.

  * **fire a probe** (slice two, `autonomy_fire_probes`). An open intent
    with nothing concluded under it is ADVANCED by queuing one
    conservative, read-only ghost task (`PROBE_KIND`) against its host and
    marking the intent concluded in the same commit. This is the one action
    that puts packets on the client's estate, so it is a SECOND, separate
    switch on top of `autonomy_max_cycles`: recording an intent and
    dispatching a probe are two deliberate decisions, not one. It still
    passes the gate, the ROE window/ceiling, the budget and the noise
    profile -- the same stack the chat agent's tasking goes through.

Concluding the intent on dispatch is what makes a re-fire impossible: the
yields edge and the queued task land together, so the next frontier read no
longer shows the intent as open. A host that already has an open intent is
not re-proposed as a probe (dedup by construction: it shows under
`open_intents`, an `advance_intent` move). The multi-cycle loop that spends
the whole `autonomy_max_cycles` ceiling in one call is still a follow-up;
`step` runs exactly one.

SAFETY, in one place
--------------------
  * **Budget (feat-02).** A cycle is not started unless the task budget can
    cover it; at the ceiling it stops. `TaskBudget.assess` decides.
  * **Gate (feat-03).** The cycle's action goes through `gate.decide`; a
    deny is honored and never worked around, a hold stops the cycle.
  * **Noise (feat-02).** The action is taken inside the project's noise
    `slot`, so planner-driven work paces per the engagement profile.
  * **Missing-half honesty.** A planner that cannot act says which half is
    missing -- `no_model`, `no_budget`, `no_frontier` (and the operational
    `autonomy_off` / `writes_off`) -- rather than looping silently.

`rank` is a pure function over a `FrontierOut`, so the ordering is tested
without a database. The orchestration (`propose`, `step`) takes an
already-read frontier and the session, so the router stays thin and the
auth/scoping lives once, in `routers/exploration.py`, which both read
through.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy.ext.asyncio import AsyncSession

from .. import lineage, roe
from ..models import Project
from ..noise import NoiseGovernor, pacing_for
from ..schemas import CycleOut, FrontierOut, PlanOut, PlanStep
from . import gate
from .accounting import usage_totals
from .taskbudget import Budget as TaskBudget

if TYPE_CHECKING:
    from ..models import User

#: The three move kinds a plan step can be.
PROBE = "probe_asset"       # a dark host -> record an intent to probe it
RECHECK = "recheck_fact"    # only-inconclusive host -> worth another look
ADVANCE = "advance_intent"  # an intent already open -> fire a real probe

#: The probe a fired cycle queues to conclude an open intent (feat-06 s2).
#: portscan is the gentlest real reconnaissance there is -- `read_only` in
#: the ROE map, so it clears any technique ceiling, and discovering a host's
#: open ports is exactly the fact that makes a dark host not-dark. Richer
#: probe selection (httpx for a web host, a finding sweep) is a follow-up;
#: this slice fires one conservative kind so the first unattended packet the
#: planner ever sends is the mildest one.
PROBE_KIND = "portscan"

#: The agent tool name the dispatch is gated under, so an operator's
#: `task_ghost` approval rule governs a planner-fired probe exactly as it
#: governs one the chat agent queues.
PROBE_TOOL = "task_ghost"

#: The title the planner's own goal node carries, so a graph reader can
#: tell the engine's objective from an operator's.
GOAL_TITLE = "autonomous planner: cover the frontier"


def rank(frontier: FrontierOut, *, fire_probes: bool = False) -> list[PlanStep]:
    """Order the frontier worst-explored-first into concrete moves. Pure.

    The three frontier lists arrive already sorted within themselves
    (oldest intent first, dark-before-scanned, stalest fact first); this
    interleaves them by priority:

      1. `advance_intent` -- something was STARTED and nothing concluded
         under it. Finish what you started comes first. Concluding it needs
         a real probe: actionable only when `fire_probes` is on for the
         project (the `step` cycle then queues one read-only probe and marks
         the intent concluded). With `fire_probes` off it is proposed with
         its rationale but never auto-run, exactly as in slice one.
      2. `probe_asset` -- a genuinely dark host (no intent on it yet).
         Actionable: record an intent to probe it. A host that already
         carries an open intent is NOT actionable (it is an advance move),
         which dedups a re-propose by construction.
      3. `recheck_fact` -- a host whose only attempts were inconclusive.
         Actionable unless it already has an open intent.

    `actionable` is the one bit the cycle reads: it executes the top
    actionable move and leaves the rest as a plan. `fire_probes` only ever
    raises an `advance_intent` from proposed to actionable; it never widens
    what a probe/recheck move does.
    """
    # Hosts that already have an OPEN intent under them -- read straight
    # off the frontier, no second query. A move onto one of these would
    # duplicate an intent, so it is proposed but not actionable.
    open_hosts = {i.host for i in frontier.open_intents if i.host}

    steps: list[PlanStep] = []
    for i in frontier.open_intents:
        tail = ("record no new intent -- queue one read-only probe and mark "
                "it concluded" if fire_probes
                else "concluding it needs a real probe (fire_probes is off)")
        steps.append(PlanStep(
            kind=ADVANCE, subject=i.title, host=i.host, target_id=i.target_id,
            intent_node_id=i.node_id,
            rationale=(
                f"intent open {i.age_hours:.0f}h with nothing concluded "
                f"under it; {tail}"),
            actionable=fire_probes, source="open_intents"))
    for a in frontier.untested_assets:
        dark = a.intents == 0 and a.host not in open_hosts
        steps.append(PlanStep(
            kind=PROBE, subject=a.host, host=a.host, target_id=a.target_id,
            rationale=f"{a.reason}; record an intent to probe it",
            actionable=dark, source="untested_assets"))
    for f in frontier.stale_facts:
        fresh_intent = f.host not in open_hosts
        steps.append(PlanStep(
            kind=RECHECK, subject=f.host, host=f.host, target_id=f.target_id,
            rationale=(
                f"{f.inconclusive_facts} inconclusive attempt(s) and nothing "
                f"conclusive; worth another look"),
            actionable=fresh_intent, source="stale_facts"))
    return steps


def first_actionable(steps: list[PlanStep]) -> PlanStep | None:
    """The top move a bounded cycle can run on its own now, or None."""
    return next((s for s in steps if s.actionable), None)


def _block_reason(*, autonomy_max_cycles: int, model_configured: bool,
                  allow_writes: bool, budget_ok: bool,
                  has_actionable: bool) -> str | None:
    """Which half, if any, stops a cycle. Order is "what to fix first".

    Pure, so both `propose` (to explain why the loop is idle) and `step`
    (to refuse honestly) read the same verdict.
    """
    if autonomy_max_cycles < 1:
        return "autonomy_off"
    if not model_configured:
        return "no_model"
    if not allow_writes:
        return "writes_off"
    if not budget_ok:
        return "no_budget"
    if not has_actionable:
        return "no_frontier"
    return None


_NOTE = {
    "autonomy_off": "autonomy is off for this engagement; the planner only "
                    "proposes. Set autonomy_max_cycles above 0 to let it act.",
    "no_model": "no agent model is configured, so the planner cannot drive "
                "an action. Set one in Site Config or the project.",
    "writes_off": "agent writes are off, so the planner cannot record a move. "
                  "Enable writes in Site Config.",
    "no_budget": "the task budget cannot cover a cycle; it stops at the "
                 "ceiling rather than starting one it cannot finish.",
    "no_frontier": "nothing on the frontier is actionable right now -- every "
                   "dark host already has an open intent, or there are none.",
}


async def _budget_ok(session: AsyncSession, cfg: dict, project_id: int,
                     *, max_steps: int) -> bool:
    """Whether the task budget would let a cycle start. Reads feat-08's
    accounting, exactly as the chat route does, so a planner cycle is
    charged against the same ceiling as a chat run."""
    bud = TaskBudget.from_config(cfg, hard_step_cap=max_steps)
    if not bud.active:
        return True
    spent = await usage_totals(session, project_id=project_id)
    return bud.assess(spent).may_start


async def propose(session: AsyncSession, project: Project, frontier: FrontierOut,
                  *, cfg: dict, model_configured: bool, allow_writes: bool,
                  actor: str, fire_probes: bool = False, limit: int = 12,
                  max_steps: int = 12, record: bool = True) -> PlanOut:
    """Rank the frontier and (optionally) record the plan as goal/intents.

    Always returns the ranked plan and the readiness it was built against;
    `blocked` names the missing half a cycle would hit. When `record` and
    writes are on, the top actionable NEW moves (up to `limit`) are written
    as a planner `goal` with an `intent` per host under it, through the same
    `lineage.emit` seam `add_exploration_step` uses -- so the frontier
    picks them up as open intents on the next read. An `advance_intent` move
    is never recorded here: it already HAS its intent node (that is what
    makes it an advance), so recording it would duplicate the node -- it is
    the `step` cycle, not `propose`, that acts on it.
    """
    steps = rank(frontier, fire_probes=fire_probes)
    budget_ok = await _budget_ok(session, cfg, project.id, max_steps=max_steps)
    actionable = [s for s in steps if s.actionable]
    blocked = _block_reason(
        autonomy_max_cycles=project.autonomy_max_cycles,
        model_configured=model_configured, allow_writes=allow_writes,
        budget_ok=budget_ok, has_actionable=bool(actionable))

    # Only PROBE/RECHECK moves become NEW intent nodes; an ADVANCE move is
    # an already-open intent and must not be re-recorded.
    to_record = [s for s in actionable if s.kind != ADVANCE]
    goal_id: int | None = None
    recorded = 0
    # Recording the plan is a write; it needs writes on. A refusal to
    # record is not a refusal to PROPOSE -- the ranked plan still comes
    # back, so an operator sees the moves even read-only.
    if record and allow_writes and to_record:
        goal = await lineage.emit(
            session, project.id, node_type="goal", title=GOAL_TITLE,
            detail="Proposed by the autonomous planner from the frontier.",
            source="planner", actor=actor)
        if goal is not None:
            goal_id = goal.id
            for s in to_record[:max(1, int(limit))]:
                node = await lineage.emit(
                    session, project.id, node_type="intent", title=s.subject,
                    detail=s.rationale, source="planner", actor=actor,
                    anchors=([{"target_id": s.target_id}]
                             if s.target_id is not None else ()),
                    edges=[(goal.id, "spawns")])
                if node is not None:
                    s.recorded_id = node.id
                    recorded += 1
            await session.commit()

    note = _NOTE.get(blocked or "", "")
    if blocked is None:
        note = (f"ready: {len(actionable)} actionable move(s); "
                f"autonomy_max_cycles={project.autonomy_max_cycles}, "
                f"fire_probes={'on' if fire_probes else 'off'}.")
    return PlanOut(
        project=frontier.project, generated_at=frontier.generated_at,
        autonomy_max_cycles=project.autonomy_max_cycles,
        model_configured=model_configured, budget_ok=budget_ok,
        has_frontier=bool(actionable), blocked=blocked, note=note,
        steps=steps[:max(1, int(limit))], goal_id=goal_id, recorded=recorded,
        counts=dict(frontier.counts), fire_probes=fire_probes)


async def step(session: AsyncSession, project: Project, frontier: FrontierOut,
               *, cfg: dict, model_configured: bool, allow_writes: bool,
               actor: str, reread, fire_probes: bool = False,
               user: User | None = None, max_steps: int = 12) -> CycleOut:
    """Run ONE bounded planner cycle, or say why it cannot.

    `reread` is an async callable returning a fresh `FrontierOut` -- the
    planner re-reads the frontier AFTER acting so the one subject it moved
    is observable (the router passes its scoped reader). The cycle:

      1. Refuse with the missing half if it is not ready (autonomy off, no
         model, writes off, no budget, nothing actionable).
      2. Pick the top actionable move.
      3. Take it inside the project's noise `slot` and through the approval
         gate: a deny or a hold STOPS the cycle (`blocked=gate`), never
         worked around.
      4. Act, then re-read the frontier. The act depends on the move:

         * a **probe/recheck** move records an intent via `lineage.emit`,
           exactly as slice one did -- no packets.
         * an **advance** move (only reachable when `fire_probes` is on)
           FIRES a real probe: it queues one conservative, read-only ghost
           task (`PROBE_KIND`) against the host and, atomically with that
           queue, marks the open intent concluded (a `yields` edge to a
           fact recording the dispatch). Concluding on dispatch is what
           stops the planner ever firing twice at the same intent, and it
           needs the gate, the ROE window/ceiling, the budget and the noise
           profile all to pass -- the same stack the chat agent's tasking
           goes through. `user` is the operator who ran the step; the queued
           task is recorded as requested by them.

    One subject, worst first, bounded failure: any error turns into a
    readable refusal, not a crash, so the engine outlives a single bad
    cycle.
    """
    before = dict(frontier.counts)
    budget_ok = await _budget_ok(session, cfg, project.id, max_steps=max_steps)
    steps = rank(frontier, fire_probes=fire_probes)
    top = first_actionable(steps)
    blocked = _block_reason(
        autonomy_max_cycles=project.autonomy_max_cycles,
        model_configured=model_configured, allow_writes=allow_writes,
        budget_ok=budget_ok, has_actionable=top is not None)
    if blocked is not None:
        return CycleOut(
            project=frontier.project, generated_at=frontier.generated_at,
            executed=False, blocked=blocked, note=_NOTE.get(blocked, ""),
            step=top, frontier_before=before, frontier_after=before,
            autonomy_max_cycles=project.autonomy_max_cycles, cycles_run=0)

    assert top is not None  # _block_reason returned None, so one exists

    # The planner owns its own gate context (it has no chat thread): every
    # action it takes is consulted exactly as the tool chokepoint does, and
    # a deny or a hold stops the cycle with the gate's own sentence.
    gov = NoiseGovernor(pacing_for(project.noise_profile))
    try:
        with gate.active(gate.GateContext(
                project_id=project.id, session_id=None, turbo=False)):
            # An ADVANCE move fires a real probe (only reachable with
            # fire_probes on); everything else records an intent, no packets.
            if top.kind == ADVANCE:
                return await _fire_probe(
                    session, project, top, actor=actor, user=user, gov=gov,
                    frontier=frontier, before=before, reread=reread)

            args = {"kind": "intent", "title": top.subject,
                    "detail": top.rationale, "host": top.host or ""}
            decision = await gate.decide("add_exploration_step", args)
            if decision is not None and not decision.allow:
                return CycleOut(
                    project=frontier.project,
                    generated_at=frontier.generated_at, executed=False,
                    blocked="gate", note="the action was denied or held by the "
                    "approval gate; the planner does not work around it.",
                    gate_reason=decision.reason, step=top,
                    frontier_before=before, frontier_after=before,
                    autonomy_max_cycles=project.autonomy_max_cycles,
                    cycles_run=0)
            # Paced per the engagement's profile, keyed on the host the
            # action concerns -- so planner work leans on a host no harder
            # than the operator asked it to.
            async with gov.slot(top.host or project.code):
                node = await lineage.emit(
                    session, project.id, node_type="intent",
                    title=top.subject, detail=top.rationale, source="planner",
                    actor=actor,
                    anchors=([{"target_id": top.target_id}]
                             if top.target_id is not None else ()))
            if node is None:
                return CycleOut(
                    project=frontier.project,
                    generated_at=frontier.generated_at, executed=False,
                    blocked="no_frontier",
                    note="the move was not recorded (it may already exist).",
                    step=top, frontier_before=before, frontier_after=before,
                    autonomy_max_cycles=project.autonomy_max_cycles,
                    cycles_run=0)
            top.recorded_id = node.id
            await session.commit()
    except Exception as e:                                   # noqa: BLE001
        # Bounded failure: one bad cycle is reported, not raised. The engine
        # is meant to outlive any single error.
        return CycleOut(
            project=frontier.project, generated_at=frontier.generated_at,
            executed=False, blocked="error",
            note=f"the cycle failed and was rolled back: {type(e).__name__}",
            step=top, frontier_before=before, frontier_after=before,
            autonomy_max_cycles=project.autonomy_max_cycles, cycles_run=0)

    after = dict((await reread()).counts)
    return CycleOut(
        project=frontier.project, generated_at=datetime.now(UTC).isoformat(),
        executed=True, step=top, recorded_id=top.recorded_id,
        note=f"recorded an intent to {top.kind.replace('_', ' ')} "
             f"{top.subject}; re-read the frontier.",
        frontier_before=before, frontier_after=after,
        autonomy_max_cycles=project.autonomy_max_cycles, cycles_run=1)


async def _fire_probe(session: AsyncSession, project: Project, top: PlanStep, *,
                      actor: str, user: User | None, gov: NoiseGovernor,
                      frontier: FrontierOut, before: dict, reread) -> CycleOut:
    """Advance one open intent by FIRING a real probe (feat-06 slice 2).

    Runs inside the caller's `gate.active` context and its bounded
    try/except. The order is the safety:

      gate -> ROE (window + ceiling) -> noise slot -> conclude the intent
      (uncommitted) -> queue the probe (which commits both atomically).

    Concluding the intent is a `yields` edge to a fact that records the
    dispatch. It and the queued task land in one commit, so the invariant
    holds: an intent is marked done exactly when its probe is queued --
    never one without the other. That is what makes a re-fire impossible
    (next frontier read no longer shows the intent as open) and what makes
    a rollback safe (neither the conclusion nor the task persists).
    """
    code, gen = frontier.project, frontier.generated_at

    def refuse(blocked: str, note: str, *, gate_reason: str | None = None
               ) -> CycleOut:
        return CycleOut(
            project=code, generated_at=gen, executed=False, blocked=blocked,
            note=note, gate_reason=gate_reason, step=top,
            frontier_before=before, frontier_after=before,
            autonomy_max_cycles=project.autonomy_max_cycles, cycles_run=0)

    if user is None:
        return refuse("writes_off", "a fired cycle needs an operator to "
                      "charge the probe to, and none was supplied.")
    if not top.host:
        return refuse("error", "the open intent names no host to probe.")

    # 1. The approval gate, under the tasking tool's own name, so an
    #    operator's `task_ghost` rule governs a planner-fired probe too.
    decision = await gate.decide(PROBE_TOOL,
                                 {"kind": PROBE_KIND, "targets": [top.host]})
    if decision is not None and not decision.allow:
        return refuse("gate", "the probe was denied or held by the approval "
                      "gate; the planner does not work around it.",
                      gate_reason=decision.reason)

    # 2. The rules of engagement: the window must be open and the technique
    #    ceiling must permit a read-only probe. portscan is read_only, so in
    #    practice only a closed window stops it here -- but it is the same
    #    check, by the same name, the chat tasking path runs.
    why = roe.refusal(project, PROBE_KIND)
    if why:
        return refuse("roe", why)

    from fastapi import HTTPException

    from ..routers.agents import TaskIn, create_pooled_task

    # 3. Paced per the engagement's profile, keyed on the host. Conclude
    #    first, then queue: create_pooled_task commits the shared session,
    #    so the yields edge and the task row persist together.
    async with gov.slot(top.host):
        fact = await lineage.emit(
            session, project.id, node_type="fact",
            title=f"dispatched {PROBE_KIND} against {top.host}",
            detail=top.rationale, source="planner", actor=actor,
            anchors=([{"target_id": top.target_id}]
                     if top.target_id is not None else ()),
            edges=([(top.intent_node_id, "yields")]
                   if top.intent_node_id is not None else ()))
        # If the conclusion could not be written, do NOT queue the probe:
        # an un-concluded intent with a live task under it would re-fire.
        if fact is None:
            await session.rollback()
            return refuse("error", "could not record the intent's conclusion; "
                          "no probe was queued.")
        try:
            out = await create_pooled_task(
                TaskIn(kind=PROBE_KIND, args={"targets": [top.host]}),
                pr=project, user=user, session=session)
        except HTTPException as e:
            # Rolls back the uncommitted conclusion with it (same txn).
            await session.rollback()
            return refuse("dispatch",
                          f"the probe could not be queued: {e.detail}")
        # Cosmetic backref only; the edge and the task already committed.
        fact.task_id = out.id
        await session.commit()

    top.recorded_id = fact.id
    after = dict((await reread()).counts)
    return CycleOut(
        project=code, generated_at=datetime.now(UTC).isoformat(),
        executed=True, step=top, recorded_id=fact.id, task_id=out.id,
        probe_kind=PROBE_KIND,
        note=f"queued a {PROBE_KIND} against {top.subject} (task {out.id}) "
             f"and marked the intent concluded; it runs when a ghost claims "
             f"it.", frontier_before=before, frontier_after=after,
        autonomy_max_cycles=project.autonomy_max_cycles, cycles_run=1)
