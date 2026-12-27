"""Every long-running background loop, in one list.

A loop that dies leaves the app healthy: every endpoint answers and the work
simply stops. So each one is named here, the health page reads this list, and
`tests/test_health_refresh.py` reads `main.py` and fails when something is
started there that this list does not know.

Two kinds of entry. A worker object with `start()` names where it lives, and
its asyncio task is read from it. A plain coroutine is started with `spawn()`,
which keeps the task here. Either may call `report()` to say what it last did.
"""
from __future__ import annotations

import asyncio
import importlib
from collections.abc import Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any


@dataclass(frozen=True)
class Loop:
    key: str
    label: str
    #: ai | background
    group: str
    #: What stops happening when this stops.
    what: str
    #: `module:attribute` of the worker object; None for a `spawn`ed one.
    where: str | None = None
    #: It is meant to finish; ending is not a fault.
    once: bool = False
    #: Reports on every pass, so silence for this long is a fault.
    stale_after: timedelta | None = None


LOOPS: tuple[Loop, ...] = (
    Loop("missions", "Missions and sessions", "ai",
         "Missions and agentic sessions take their next turn", "agent.missions:worker"),
    Loop("remediation", "Remediation drafting", "ai",
         "Remediation is written for new findings", "agent.remediate:worker"),
    Loop("cvss", "CVSS scoring", "ai",
         "True positives get a CVSS vector", "agent.cvssworker:worker"),
    Loop("proofs", "Proof writing", "ai",
         "Proofs of concept are written and queued", "agent.pocworker:worker"),
    Loop("validation", "Finding validation", "ai",
         "Held findings are proved before they are published",
         "agent.validator:worker"),
    Loop("triage", "AI triage", "ai",
         "New findings get a verdict", "agent.triage:worker"),
    Loop("vendors", "Vendor lookup", "ai",
         "Software gets a vendor name", "agent.vendorworker:worker"),
    Loop("source_checks", "AI source checks", "ai",
         "A model reads repositories for flaws", "repos.review:worker"),
    Loop("ai_check", "AI connection check", "ai",
         "Model servers are checked for reachability", "aihealth:worker",
         stale_after=timedelta(minutes=30)),
    Loop("standing_orders", "Standing orders", "background",
         "Projects are enumerated and scanned on their own", "automation:worker"),
    Loop("fleet_sweep", "Ghost work sweep", "background",
         "Work held by dead or disabled Ghosts is settled", "fleetsweep:worker",
         stale_after=timedelta(minutes=15)),
    Loop("imports", "Deferred imports", "background",
         "Large scan results are imported", "importwork:worker"),
    Loop("assets", "JavaScript reading", "background",
         "Scripts served by targets are fetched and read", "assetwork:worker"),
    Loop("repositories", "Repositories", "background",
         "Pulled repositories are unpacked and scanned", "repos.work:worker"),
    Loop("software", "Known Software refresh", "background",
         "The software inventory follows new imports", "softwarework:worker"),
    Loop("version_match", "Version matching", "background",
         "Versions are matched to known vulnerabilities", "versionmatch:worker"),
    Loop("secret_verify", "Secret verification", "background",
         "Found secrets are checked", "secretautoverify:worker"),
    Loop("cloud", "Cloud management", "background",
         "Cloud Ghosts are scaled, rotated and cleaned up",
         stale_after=timedelta(minutes=20)),
    Loop("slack_socket", "Slack connection", "background",
         "Slack questions and commands are received", "slack_socket:worker"),
    Loop("slack_digest", "Slack digest", "background",
         "New targets are summarized in Slack", "slack:digest"),
    Loop("vulnfeeds", "Vulnerability feeds", "background",
         "CVE and exploit data is kept current"),
    Loop("geoip", "MaxMind refresh", "background",
         "Location databases are kept current"),
    Loop("retention", "Retention sweep", "background",
         "Old audit entries and raw output are removed",
         stale_after=timedelta(hours=26)),
    Loop("trash", "Trash", "background",
         "Deleted records are purged when their time is up", "trash:worker",
         stale_after=timedelta(hours=3)),
    Loop("audit_spool", "Audit writer", "background",
         "Request audit entries reach the database", "audit:spool"),
    Loop("shell_reaper", "Idle terminal cleanup", "background",
         "Terminals left idle are closed"),
    Loop("nse_backlog", "Script output backlog", "background",
         "Stored nmap script output is read once at startup", once=True),
    Loop("tool_stats", "Tool call counts", "background",
         "Counts of tool calls are written for the Tools page"),
    Loop("stallwatch", "Event loop watchdog", "background",
         "Stalls of the server process are logged", "stallwatch:watchdog"),
)
BY_KEY = {x.key: x for x in LOOPS}

_tasks: dict[str, asyncio.Task] = {}
_reports: dict[str, dict[str, Any]] = {}


def spawn(key: str, coro: Coroutine) -> asyncio.Task:
    """Start a registered plain loop. An unregistered key is a KeyError."""
    _ = BY_KEY[key]
    task = _tasks[key] = asyncio.create_task(coro, name=f"oddjob-{key}")
    return task


def report(key: str, last: str | None = None, *, error: str | None = None) -> None:
    """What a loop just did. An error stays until the next pass without one."""
    _ = BY_KEY[key]
    _reports[key] = {"at": datetime.now(UTC), "last": last, "error": error}


def _object(loop: Loop) -> Any:
    module, _, attr = (loop.where or "").partition(":")
    return getattr(importlib.import_module(f"{__package__}.{module}"), attr)


def _said(value: Any) -> str | None:
    if isinstance(value, dict):         # versionmatch: one entry per project
        return f"{len(value)} project(s) checked" if value else None
    return str(value) if value else None


def one(loop: Loop, now: datetime | None = None) -> dict:
    """One loop as the health page reads it."""
    from .servicehealth import safe_text
    now = now or datetime.now(UTC)
    obj = _object(loop) if loop.where else None
    task = (getattr(obj, "task", None) or getattr(obj, "_task", None)
            if obj is not None else _tasks.get(loop.key))
    rep = _reports.get(loop.key) or {}
    last = _said(getattr(obj, "last", None)) or rep.get("last")
    out: dict[str, Any] = {
        "label": loop.label, "group": loop.group, "what": loop.what,
        "running": task is not None and not task.done(),
        "last": safe_text(last), "last_at": rep["at"].isoformat() if rep else None}
    if task is None:
        out["state"] = "off"
        out["note"] = "not started in this process"
    elif task.done():
        exc = None if task.cancelled() else task.exception()
        if loop.once and exc is None:
            out["state"], out["note"] = "ok", "finished"
        else:
            # It will not come back without a restart, which reads the same as
            # "not started yet" unless it is said.
            out["state"] = "failing"
            out["stopped"] = type(exc).__name__ if exc else "exited"
            out["note"] = f"stopped: {out['stopped']}"
    elif rep.get("error") or getattr(obj, "consecutive_errors", 0):
        out["state"] = "attention"
        out["note"] = safe_text(rep.get("error")) or "the last attempts failed"
    elif (loop.stale_after and rep
          and now - rep["at"] > loop.stale_after):
        out["state"] = "failing"
        out["note"] = (f"no pass finished for "
                       f"{int((now - rep['at']).total_seconds() // 60)} minutes")
    else:
        out["state"] = "ok"
    return out


def snapshot() -> dict[str, dict]:
    """-> {key: row}, in the order above."""
    out = {}
    for loop in LOOPS:
        try:
            out[loop.key] = one(loop)
        except Exception as e:                   # noqa: BLE001
            out[loop.key] = {"label": loop.label, "group": loop.group,
                             "what": loop.what, "running": False,
                             "state": "failing", "last": None,
                             "note": f"could not be read: {type(e).__name__}"}
    return out
