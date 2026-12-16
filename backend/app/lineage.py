"""The exploration graph's one write door.

Every lineage node is born here, at the seams where the rows it reflects
are already being written -- so the graph stays a VIEW over the existing
tables, filled from the same choke points, never a second place a caller
has to remember to update. The first slice wires exactly one seam:
`logbook.create` emits a `fact` node for every attempt it records.

**Additive and best-effort.** `emit` does its work inside a SAVEPOINT in
the CALLER's transaction and never commits of its own -- the caller
already commits (e.g. `logbook.create`, `add_finding`). If anything about
the lineage write fails or conflicts (a duplicate edge or anchor), the
savepoint rolls back and the node is dropped, and the host write it rode
along with is untouched. The lineage is an optimisation over the truth
that lives in `target_logbook`/`vulns`, exactly as `PortScanCoverage` is
"an optimisation" over `services` -- a refusal here must never fail the
real work.
"""
from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable, Mapping, Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    EXPLORATION_EDGE_TYPES,
    EXPLORATION_NODE_TYPES,
    LOGBOOK_OUTCOMES,
    LOGBOOK_SOURCES,
    ExplorationAnchor,
    ExplorationEdge,
    ExplorationNode,
)

log = logging.getLogger("oddjob.lineage")

TITLE_MAX = 1000
ACTOR_MAX = 128


def endpoint_hash(endpoint: str | None) -> str | None:
    """sha256 of a touched URL/path, the way `web_addresses.url_hash`
    carries uniqueness and the index for text too long to index."""
    if not endpoint:
        return None
    return hashlib.sha256(endpoint.encode("utf-8", "replace")).hexdigest()


def _clean_endpoint(v) -> str | None:
    # Postgres stores NUL in text and a captured URL can carry one; scrub
    # it, the same discipline the rest of the codebase runs on.
    s = str(v or "").replace("\x00", "").strip()
    return s or None


async def emit(session: AsyncSession, project_id: int, *,
               node_type: str, title: str,
               detail: str | None = None, outcome: str | None = None,
               source: str = "assistant", actor: str | None = None,
               session_id: int | None = None,
               logbook_id: int | None = None, vuln_id: int | None = None,
               task_id: int | None = None,
               anchors: Iterable[Mapping] = (),
               edges: Iterable[Sequence] = ()) -> ExplorationNode | None:
    """Insert one node, its anchors and its edges in the caller's txn.

    `anchors` is an iterable of mappings with a `target_id` and optional
    `service_id` / `web_id` / `endpoint`. `edges` is an iterable of
    `(src_id, edge_type)` -- a link INTO this new node from an existing
    one. Returns the node, or None if the lineage write was skipped.

    Never raises: a lineage failure must not fail the host write.
    """
    nt = str(node_type or "").strip().lower()
    if nt not in EXPLORATION_NODE_TYPES:
        log.warning("lineage.emit: unknown node_type %r, skipped", node_type)
        return None
    oc = str(outcome).strip().lower() if outcome is not None else None
    if oc is not None and oc not in LOGBOOK_OUTCOMES:
        oc = None          # an outcome the vocabulary does not know is dropped,
                           # not a reason to lose the node
    src = str(source or "").strip().lower()
    if src not in LOGBOOK_SOURCES:
        src = "assistant"
    try:
        async with session.begin_nested():
            node = ExplorationNode(
                project_id=project_id, session_id=session_id,
                node_type=nt, title=(str(title or "").strip() or "(untitled)")[:TITLE_MAX],
                detail=(str(detail).replace("\x00", "") if detail else None),
                outcome=oc, source=src,
                actor=(actor or None) and str(actor)[:ACTOR_MAX],
                logbook_id=logbook_id, vuln_id=vuln_id, task_id=task_id)
            session.add(node)
            await session.flush()

            # Dedupe on (target_id, endpoint_hash) so a caller handing the
            # same asset twice does not trip the unique constraint and lose
            # the whole node to the savepoint rollback.
            seen: set[tuple[int | None, str | None]] = set()
            for a in anchors:
                tid = a.get("target_id")
                if tid is None:
                    continue
                ep = _clean_endpoint(a.get("endpoint"))
                h = endpoint_hash(ep)
                key = (tid, h)
                if key in seen:
                    continue
                seen.add(key)
                session.add(ExplorationAnchor(
                    project_id=project_id, node_id=node.id, target_id=tid,
                    service_id=a.get("service_id"), web_id=a.get("web_id"),
                    endpoint=ep, endpoint_hash=h))

            for src_id, edge_type in edges:
                et = str(edge_type or "").strip().lower()
                if src_id is None or et not in EXPLORATION_EDGE_TYPES:
                    continue
                session.add(ExplorationEdge(
                    project_id=project_id, src_id=src_id, dst_id=node.id,
                    edge_type=et))
            await session.flush()
        return node
    except Exception:                                    # noqa: BLE001
        log.warning("lineage node (%s) not written for project %s",
                    nt, project_id, exc_info=True)
        return None
