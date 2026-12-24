"""An overdue scan is stopped before anything replaces it."""
import asyncio
import json
from datetime import UTC, datetime, timedelta

from app.models import AgentTask
from app.routers import agents


class Session:
    def __init__(self):
        self.added = []

    async def scalar(self, query):
        return 1

    def add(self, row):
        self.added.append(row)


def overdue(error):
    then = datetime.now(UTC) - timedelta(hours=2)
    return AgentTask(id=1, project_id=1, kind="nmap", status="running",
                     started_at=then, cancel_requested_at=then, error=error,
                     args=json.dumps({"targets": ["a.acme.example"], "ports": "1-65535"}))


def test_a_stop_with_no_report_queues_the_rest_once():
    session, t = Session(), overdue(f"{agents.TIMING_OUT}; stopping it on the ghost")
    asyncio.run(agents.expire_cancels(session, [t]))
    asyncio.run(agents.expire_cancels(session, [t]))
    assert t.status == "failed" and t.error.startswith(agents.SPLIT_MARK)
    assert len(session.added) == 4


def test_an_operators_cancel_queues_nothing():
    session, t = Session(), overdue(None)
    asyncio.run(agents.expire_cancels(session, [t]))
    assert t.status == "cancelled" and not session.added


def test_a_row_somebody_else_holds_is_left_for_the_next_beat():
    class Held(Session):
        async def scalar(self, query):
            return None

    session, t = Held(), overdue(f"{agents.TIMING_OUT}; stopping it on the ghost")
    asyncio.run(agents.expire_cancels(session, [t]))
    assert t.status == "running" and not session.added
