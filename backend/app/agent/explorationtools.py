"""The exploration graph's one write tool for the in-product assistant.

`fact` and `finding` nodes are born at the seams where their rows are
already written (`logbook.create`, `add_finding`/`create_vuln`). The
`goal` and `intent` layers are the one thing nothing else records -- an
operator objective, and a concrete thing worth trying -- so the assistant
writes them here, through `lineage.emit`, under the same user-role gate
as `add_logbook_entry`.

Agent-only on purpose: unlike the log book, these nodes have no HTTP
front door in this slice (`routers/exploration.py` is read-only), so
`add_exploration_step` is waived in `oddjob_mcp.py`'s `AGENT_ONLY`. The
planner (feat-06) reads the graph; it does not write it.
"""
from __future__ import annotations

from .. import lineage
from ..models import EXPLORATION_EDGE_TYPES, ROLE_ORDER

#: The layers this tool may create. `fact`/`finding` are refused here --
#: they must ride their source row so the graph stays a view, never a
#: second copy that can drift.
STEP_KINDS = ("goal", "intent")

#: The edge a step of each kind draws to its parent, when one is given.
_DEFAULT_EDGE = {"intent": "spawns", "goal": "spawns"}


def build_exploration_tools(session, project, user, allow_writes, role,
                            find_target):
    """`find_target(host)` is the caller's own scoping closure from
    `tools.build`, so an intent cannot be anchored to a host outside the
    conversation's reach."""
    from .tools import Tool, _obj

    if not allow_writes:
        return []

    async def add_exploration_step(kind: str, title: str, detail: str = "",
                                   host: str = "", parent_id: int | None = None,
                                   edge: str = "") -> dict:
        if project is None or ROLE_ORDER.get(role or "", -1) < ROLE_ORDER["user"]:
            return {"error": "writing the exploration graph needs one "
                             "engagement in view and user access on it"}
        k = (kind or "").strip().lower()
        if k not in STEP_KINDS:
            return {"error": f"kind must be one of {', '.join(STEP_KINDS)}; "
                             f"facts and findings are recorded by logging an "
                             f"attempt or filing a finding, not here"}
        anchors = []
        if host:
            t = await find_target(host)
            if t is None:
                return {"error": f"no target {host!r} in {project.code}"}
            anchors.append({"target_id": t.id})
        # A parent link: goal -> intent is `spawns`. The edge points INTO
        # the new node from the one that spawned it.
        edges = []
        if parent_id is not None:
            et = (edge or "").strip().lower() or _DEFAULT_EDGE.get(k, "spawns")
            if et not in EXPLORATION_EDGE_TYPES:
                return {"error": f"edge must be one of "
                                 f"{', '.join(EXPLORATION_EDGE_TYPES)}"}
            edges.append((parent_id, et))
        node = await lineage.emit(
            session, project.id, node_type=k, title=title, detail=detail or None,
            source="assistant", actor=f"assistant({user.username})",
            anchors=anchors, edges=edges)
        if node is None:
            return {"error": "the exploration step was not written (it may "
                             "duplicate an existing edge)"}
        await session.commit()
        return {"ok": True, "id": node.id, "kind": k, "title": node.title,
                "host": host or None,
                "linked_from": parent_id if edges else None}

    return [
        Tool("add_exploration_step",
             "Record a GOAL (an objective for this engagement) or an INTENT "
             "(a concrete thing worth trying next) on the exploration graph. "
             "Facts and findings are NOT recorded here -- they are born from "
             "logging an attempt (add_logbook_entry) or filing a finding "
             "(add_finding); this tool is only for the goal/intent layer "
             "nothing else captures. Optionally anchor an intent to a `host`, "
             "and link it to the goal that spawned it with `parent_id` (the id "
             "this tool returned for that goal). The frontier endpoint surfaces "
             "intents that have no fact or finding under them yet.",
             _obj({"kind": {"type": "string", "enum": list(STEP_KINDS)},
                   "title": {"type": "string",
                             "description": "one line, the label on the graph"},
                   "detail": {"type": "string"},
                   "host": {"type": "string",
                            "description": "anchor an intent to a target"},
                   "parent_id": {"type": "integer",
                                 "description": "the node id this step follows "
                                                "from (e.g. an intent's goal)"},
                   "edge": {"type": "string", "enum": list(EXPLORATION_EDGE_TYPES),
                            "description": "the link type to parent_id; "
                                           "defaults to spawns"}},
                  ["kind", "title"]),
             add_exploration_step, writes=True,
             title="Add exploration step",
             summary="Records a goal or an idea to try next on the exploration graph."),
    ]
