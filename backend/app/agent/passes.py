"""A task that goes over its goal several times.

Until the last pass, `mission_complete` ends the pass and not the task: the
answer to it asks for something the pass before did not do. A pass in which no
new call was made does not count, and two of those in a row end the task, so
an agent with nothing left to try cannot go round for ever.
"""
from __future__ import annotations

import hashlib
import json
import re

from ..models import AgentMission, utcnow

MAX_PASSES = 10

FIRST = ("Read everything recorded about the target, then test what is known and "
         "what is obvious. List every lead you see.")
#: What the passes between the first and the last ask for, in turn.
MIDDLE = (
    "Go to what you skipped. Name each service, page, parameter and lead you left "
    "alone, say why, and test it now.",
    "Take the leads that came to nothing and try them again with other techniques: "
    "other inputs, encodings, methods, paths and tools.",
    "Look for chains and flaws of logic: what two weak findings give together, steps "
    "done out of order, one user's data reached as another, trust between parts.",
)
LAST = ("Challenge every place you concluded there was nothing. Say what would have "
        "shown a flaw and whether you looked for exactly that; where you did not, "
        "look. Then finish with a report on the whole task.")

#: Calls that say nothing about whether a pass did anything.
_KEEPING = frozenset({
    "mission_complete", "sleep", "ask_person", "list_goals", "set_goal", "goal_met",
    "ghost_task_status", "list_ghost", "ghost_task_kinds", "whoami",
    "list_agents", "steer_agent", "pause_agent", "resume_agent",
})
#: How a refused, held or failed call reads, framed or not.
_NOT_RUN = re.compile(r'^\s*\{"error":', re.M)
_SEEN, _SUMMARY = 4000, 4000


def ask(n: int, total: int) -> str:
    if n <= 1:
        return FIRST
    return LAST if n >= total else MIDDLE[(n - 2) % len(MIDDLE)]


def log_of(m: AgentMission) -> list[dict]:
    """Each pass that was ended: {n, summary, counted, at}."""
    return json.loads(m.pass_state or "{}").get("log") or []


class Passes:
    """The passes of one task during one turn."""

    def __init__(self, m: AgentMission) -> None:
        state = json.loads(m.pass_state or "{}")
        self.total, self.no = m.passes, m.pass_no
        self.empty: int = state.get("empty", 0)
        self.new: bool = state.get("new", False)
        self.seen: dict[str, None] = dict.fromkeys(state.get("seen", ()))
        self.log: list[dict] = state.get("log", [])
        #: A pass was ended this turn.
        self.moved = False
        self.over: tuple[str, str] | None = None

    def store(self, m: AgentMission) -> None:
        if self.total <= 1:
            return
        m.pass_no = self.no
        m.pass_state = json.dumps({
            "empty": self.empty, "new": self.new, "log": self.log,
            "seen": list(self.seen)[-_SEEN:]})

    def ran(self, tool: str, args: dict | None, result: str) -> None:
        """Note a call. It is new when this task has not made it before."""
        if self.total <= 1 or tool in _KEEPING or _NOT_RUN.search(result[:2000]):
            return
        key = hashlib.sha256(json.dumps(
            [tool, args or {}], sort_keys=True, default=str).encode()).hexdigest()[:16]
        if key not in self.seen:
            self.seen[key] = None
            self.new = True

    def prompt(self) -> str:
        if self.total <= 1:
            return ""
        return (f"\n\nThis task is done in {self.total} passes and you are on pass "
                f"{self.no}. {ask(self.no, self.total)}"
                + ("" if self.no >= self.total else
                   " `mission_complete` ends this pass, not the task."))

    def end(self, summary: str, reachable: bool) -> str | None:
        """End the pass. -> what to do next, or None when the task is over."""
        if self.total <= 1:
            return None
        self.moved = True
        self.log.append({"n": self.no, "summary": summary[:_SUMMARY],
                         "counted": self.new, "at": utcnow().isoformat(timespec="seconds")})
        where = f"it ended in pass {self.no} of {self.total}"
        if self.no >= self.total:
            self.over = ("done", f"it finished all {self.total} passes")
        elif not reachable:
            self.over = ("stopped", f"nothing on the target can be reached; {where}")
        elif self.new:
            self.no, self.empty, self.new = self.no + 1, 0, False
            return (f"Pass {self.no - 1} of {self.total} is recorded and the task goes "
                    f"on. Pass {self.no}: {ask(self.no, self.total)}")
        elif self.empty:
            self.over = ("stopped", f"two passes in a row did nothing new; {where}")
        else:
            self.empty = 1
            return (f"This pass did nothing that had not been done before, so it does "
                    f"not count; a second one like it ends the task. Pass {self.no} "
                    f"again: {ask(self.no, self.total)}")
        return None
