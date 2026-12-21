"""A ceiling on what one engagement's agent may spend.

The Ghost measures its own parallelism and the LiteLLM proxy has a
loop guard, but neither is a budget: nothing stopped an engagement's
in-product agent from spending tokens without limit, and "it went in
circles for an afternoon" was a bill, not an alert. feat-08 made the
spend visible -- one row per call in `LlmCall`, summed by
`accounting.usage_totals` -- and this is the half that acts on it.

You cannot budget what you cannot see, so this reads the SAME totals
feat-08 exposes rather than counting anything itself. That is also why
a budget survives a restart for free: the spend is in the table, so
the sum after a restart is the sum before it, and a cap measured
against that sum does not care that the process is new.

# Two ceilings

    task   the whole engagement's spend -- every call charged to the
           project, across threads and background workers. "This
           engagement may spend N tokens / M turns, full stop." The
           per-engagement cap the gap was about.

    run    one agent invocation -- one `/chat`, one remediation. A
           bound on a single answer, so one confused question cannot
           eat the whole task budget in a single loop.

A cap of 0 is "no limit", matching every other numeric setting here
(`agent.max_steps`, `agent.context_tokens`): a deployment that has
configured nothing is not suddenly capped at zero.

# Three decisions, from two numbers

Given what a task has already spent (`usage_totals` -> `total_tokens`,
`turns`) and the caps, `assess` answers:

  * **May a run start at all?** No, once the task is already at its
    ceiling. And no when the budget LEFT cannot cover a whole run --
    starting one that must stop halfway is worse than not starting:
    it spends tokens to produce an answer cut off mid-sentence. "Does
    not start a run the remaining budget cannot cover" is this rule.

  * **How many steps may it take?** The per-run turn cap, tightened to
    whatever the task has left. As the task nears its ceiling this
    falls, which is the "force a wrap-up near the limit" behaviour:
    the model is handed a smaller step budget and has to conclude
    inside it rather than keep calling tools.

The caller turns a refusal into an HTTP status; this module decides,
and stays out of the transaction so the same logic serves the chat
route and a background worker without either importing the other.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

#: Site-setting keys the caps come from. Read through the settings dict
#: the chat route already has (`cfg`), so adding a cap is one
#: `settings_spec` entry and no new plumbing -- the pattern
#: `agent.max_steps` and `agent.context_tokens` already use.
TASK_TOKEN_KEY = "agent.task_token_budget"
TASK_TURN_KEY = "agent.task_turn_budget"
RUN_TOKEN_KEY = "agent.run_token_budget"
RUN_TURN_KEY = "agent.run_turn_budget"

#: Environment fallbacks, for a deployment that sets limits from the
#: container rather than the database -- the ODDJOB_* convention the
#: rest of the app reads config by. Only consulted when the setting is
#: at its "no limit" default, so the database wins when both are set.
_ENV = {
    TASK_TOKEN_KEY: "ODDJOB_TASK_TOKEN_BUDGET",
    TASK_TURN_KEY: "ODDJOB_TASK_TURN_BUDGET",
    RUN_TOKEN_KEY: "ODDJOB_RUN_TOKEN_BUDGET",
    RUN_TURN_KEY: "ODDJOB_RUN_TURN_BUDGET",
}


def _cap(cfg: dict, key: str) -> int:
    """One cap from settings, falling back to the environment, else 0.

    Negative or unparseable reads as 0 (no limit): a cap is a ceiling,
    and a ceiling below zero is not a stricter limit, it is a mistake,
    and the safe reading of a mistake in a spend limit is to not
    enforce a nonsense number rather than to refuse every run."""
    raw = cfg.get(key)
    if not raw:
        raw = os.environ.get(_ENV[key], "")
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return 0
    return n if n > 0 else 0


@dataclass(frozen=True)
class Verdict:
    """What `assess` decided. `may_start` gates the run; `step_ceiling`
    caps its tool loop; `reason` is the operator-facing refusal, set
    only when `may_start` is False."""
    may_start: bool
    step_ceiling: int
    reason: str = ""
    #: Surfaced so a caller can log or show how close the task is,
    #: without re-deriving it. -1 on a dimension with no cap.
    task_tokens_left: int = -1
    task_turns_left: int = -1


@dataclass(frozen=True)
class Budget:
    """The caps for one project, resolved from settings/env once.

    `active` is false when nothing is capped, which lets the caller
    skip the `usage_totals` read entirely on a deployment that has set
    no budget -- the common case, and one that should cost it nothing."""
    task_tokens: int = 0
    task_turns: int = 0
    run_tokens: int = 0
    run_turns: int = 0
    #: The per-run tool-loop ceiling a deployment configured elsewhere
    #: (`agent.max_steps`). Carried so `assess` never returns a ceiling
    #: above it -- the budget only ever tightens the loop, never widens
    #: one the operator set.
    hard_step_cap: int = 50

    @property
    def active(self) -> bool:
        return bool(self.task_tokens or self.task_turns
                    or self.run_tokens or self.run_turns)

    @classmethod
    def from_config(cls, cfg: dict, *, hard_step_cap: int = 50) -> Budget:
        return cls(
            task_tokens=_cap(cfg, TASK_TOKEN_KEY),
            task_turns=_cap(cfg, TASK_TURN_KEY),
            run_tokens=_cap(cfg, RUN_TOKEN_KEY),
            run_turns=_cap(cfg, RUN_TURN_KEY),
            hard_step_cap=max(1, int(hard_step_cap or 1)),
        )

    def assess(self, spent: dict) -> Verdict:
        """Decide from what the task has already spent.

        `spent` is an `accounting.usage_totals` result: it carries
        `total_tokens` and `turns` (zeros, never missing, for a task
        that has spent nothing). The decision reads only those two, so
        a totals dict from any scope -- the whole project, or one
        thread -- can be handed in according to what "task" means to
        the caller."""
        used_tokens = int(spent.get("total_tokens") or 0)
        used_turns = int(spent.get("turns") or 0)

        tokens_left = self.task_tokens - used_tokens if self.task_tokens else -1
        turns_left = self.task_turns - used_turns if self.task_turns else -1

        # Already at or past a ceiling: nothing starts.
        if self.task_tokens and used_tokens >= self.task_tokens:
            return Verdict(False, 1,
                           f"task token budget reached: {used_tokens} of "
                           f"{self.task_tokens} tokens spent on this "
                           f"engagement.",
                           task_tokens_left=0, task_turns_left=turns_left)
        if self.task_turns and used_turns >= self.task_turns:
            return Verdict(False, 1,
                           f"task turn budget reached: {used_turns} of "
                           f"{self.task_turns} turns spent on this "
                           f"engagement.",
                           task_tokens_left=tokens_left, task_turns_left=0)

        # Budget left, but not enough to cover a whole run: a run that
        # must stop halfway spends tokens for a cut-off answer, so it is
        # refused rather than started. "A whole run" is the per-run
        # token cap when one is set; with none set, any budget left is
        # enough to begin.
        if self.task_tokens and self.run_tokens and tokens_left < self.run_tokens:
            return Verdict(False, 1,
                           f"not enough task budget to cover a run: "
                           f"{tokens_left} tokens left, a run may use up to "
                           f"{self.run_tokens}. Raise the task budget or "
                           f"lower the per-run cap.",
                           task_tokens_left=tokens_left,
                           task_turns_left=turns_left)

        # May start. The step ceiling is the per-run turn cap, never
        # above the operator's own hard cap, and tightened so the run
        # cannot carry the task past its turn budget -- which is what
        # forces a wrap-up as the ceiling nears.
        ceiling = self.hard_step_cap
        if self.run_turns:
            ceiling = min(ceiling, self.run_turns)
        if turns_left >= 0:
            ceiling = min(ceiling, turns_left)
        ceiling = max(1, ceiling)
        return Verdict(True, ceiling,
                       task_tokens_left=tokens_left, task_turns_left=turns_left)
