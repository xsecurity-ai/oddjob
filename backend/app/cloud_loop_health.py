"""In-memory health record for the single cloud-management background loop.

The loop in ``main.py`` (``_cloud_ip_rotation``) runs three AWS-bound sections
sequentially in ONE asyncio task: per-account Elastic-IP rotation, the
autoscale sweep, and the per-account EIP/ENI sweep. Every AWS call is a boto3
call run via ``asyncio.to_thread`` with no timeout, so a single call to an
unreachable or misconfigured endpoint blocks its thread indefinitely and
freezes all three sections at once.

A live deployment ran ~20 hours in exactly that state: autoscaling did nothing,
a fleet that should have drained to its minimum (2) sat at 10 ghosts -- 9 of
them idle with zero completed tasks, never cordoned or terminated -- and
AWS describe errors were showing, yet nothing surfaced the stall. The loop's
try/excepts meant an exception would not have killed it, which is how we know
it was wedged on a hung call rather than crashing.

This record exists so that a stall is never silent again. It is updated each
iteration and surfaced in ``/api/health/site`` under ``cloud_loop``: after a
hang, the heartbeat goes stale and/or ``autoscale.last_error`` is set, instead
of the loop looking fine. It is in-memory only and reset on restart, exactly
like the other background-worker records in ``routers/health.py``.
"""
from __future__ import annotations

from datetime import UTC, datetime


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


class CloudLoopHealth:
    """Mutable, process-local health of the cloud-management loop."""

    def __init__(self) -> None:
        # Last time the loop reached the end of an iteration (just before the
        # 60s sleep). A stale value is the primary stall signal: the loop is
        # wedged on a hung AWS call and never came back round.
        self.heartbeat: datetime | None = None

        # The autoscale sweep specifically, because it is the section whose
        # silence an operator notices last (a fleet simply never drains).
        self.autoscale_last_started: datetime | None = None
        self.autoscale_last_finished: datetime | None = None
        self.autoscale_last_result: dict | None = None
        self.autoscale_last_error: str | None = None
        self.autoscale_last_error_at: datetime | None = None

    def mark_heartbeat(self) -> None:
        self.heartbeat = datetime.now(UTC)

    def autoscale_started(self) -> None:
        self.autoscale_last_started = datetime.now(UTC)

    def autoscale_finished(self, result: dict) -> None:
        self.autoscale_last_finished = datetime.now(UTC)
        self.autoscale_last_result = result

    def autoscale_errored(self, message: str) -> None:
        self.autoscale_last_error = message
        self.autoscale_last_error_at = datetime.now(UTC)

    def snapshot(self) -> dict:
        """The shape surfaced in site_health, matching the other health cards:
        timestamps as ISO strings, the last sweep result verbatim, and the last
        error (message + when) if the sweep raised or was bounded by a timeout."""
        return {
            "heartbeat": _iso(self.heartbeat),
            "autoscale": {
                "last_started": _iso(self.autoscale_last_started),
                "last_finished": _iso(self.autoscale_last_finished),
                "last_result": self.autoscale_last_result,
                "last_error": self.autoscale_last_error,
                "last_error_at": _iso(self.autoscale_last_error_at),
            },
        }


# The one process-local instance. main.py's loop writes to it; health.py reads
# it. Importing the module from either side yields the same object.
record = CloudLoopHealth()
