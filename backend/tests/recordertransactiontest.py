"""Recorder refusals, transaction boundaries and project-private account activity."""
import asyncio
import json
import os
import pathlib
import sys
from datetime import UTC, datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from fastapi import HTTPException
from sqlalchemy import event, func, select
from sqlalchemy.exc import SQLAlchemyError

from app import livedrive
from app.db import SessionLocal
from app.models import (
    Agent,
    AuditEvent,
    BrowserJob,
    Event,
    Project,
    Target,
    TargetShare,
    TestAccount,
    TestAccountSecret,
    TestSession,
    User,
)
from app.routers.accounts import start_recording
from app.routers.agents import _desired_browsers

ORIGIN = "https://app.acme.example"
passed = 0


def check(label, outcome):
    global passed
    if not outcome:
        raise AssertionError(label)
    passed += 1
    print(f"  PASS  {label}")


class Socket:
    def __init__(self):
        self.frames = []

    async def send_text(self, raw):
        self.frames.append(json.loads(raw))


async def main():
    os.environ["ODDJOB_REPORT_KEY"] = "6b" * 32
    async with SessionLocal() as session:
        project = Project(code="FALCON", name="FALCON", client="ACME")
        other = Project(code="ACME", name="ACME", client="ACME")
        user = User(username="recorder", email="recorder@acme.example",
                    full_name="Recorder", password_hash="x")
        session.add_all([project, other, user])
        await session.flush()
        agent = Agent(project_id=project.id, name="FALCON", callback_key_hash="synthetic",
                      kex_public_key="synthetic", last_seen=datetime.now(UTC))
        target = Target(project_id=project.id, host="app.acme.example")
        session.add_all([agent, target])
        await session.flush()
        session.add(TargetShare(target_id=target.id, project_id=other.id))
        job = BrowserJob(project_id=project.id, agent_id=agent.id, requested_by=user.id,
                         kind="record", state="running", origin=ORIGIN)
        session.add(job)
        await session.commit()
        target_id, project_id, user_id = target.id, project.id, user.id
        job_id, agent_id = job.id, agent.id

        async def start_error(body):
            try:
                await start_recording(body, user, project, session)
            except HTTPException as exc:
                return exc
            return None

        for field in ("account_id", "target_id"):
            for value in ("7", True, 1.5, [], {}, 0, -1, 2**31):
                refusal = await start_error({"origin": ORIGIN, field: value})
                check(f"malformed {field} {value!r} is a 422",
                      refusal is not None and refusal.status_code == 422)

        state = livedrive._State(job=job, project=project, user=user, session=session)
        state.origins = [ORIGIN]
        state.steps = [{"kind": "goto", "url": ORIGIN + "/login"},
                       {"kind": "fill", "selector": "#password", "secret": "login.password"}]
        state.values = {"login.password": {"value": "synthetic-password", "origin": "supplied"}}
        state.session_facts = {"origin": ORIGIN, "status": 200, "final_url": ORIGIN + "/home",
                               "password_field": False, "session_cookie": True, "positive": True}
        state.cookies = [{"name": "sid", "value": "synthetic-session", "domain": "app.acme.example"}]
        ws = Socket()
        save = {"t": "save", "kind": "signin", "label": "private account", "target_id": target_id}
        await livedrive._on_frame(ws, state, save)
        check("a missing signed-in check is a correctable 422", ws.frames[-1].get("status") == 422 and not state.done)
        check("rollback leaves the socket's ORM state usable",
              (state.job.id, state.project.id, state.user.id) == (job_id, project_id, user_id))
        state.steps.append({"kind": "check", "expect": "authenticated", "selector": "#who"})
        await livedrive._on_frame(ws, state, {**save, "target_id": {"id": target_id}})
        check("a malformed save target is a correctable 422", ws.frames[-1].get("status") == 422 and not state.done)

        # The old implementation committed the account and session before
        # updating the job. Fail the job's commit to catch exactly that split.
        def reject_finalization(sync_session):
            if job.state == "done":
                raise SQLAlchemyError("injected job finalization failure")

        event.listen(session.sync_session, "before_commit", reject_finalization)
        try:
            await livedrive._on_frame(ws, state, save)
        finally:
            event.remove(session.sync_session, "before_commit", reject_finalization)
        check("a failed finalization keeps the recording live", ws.frames[-1].get("status") == 500 and not state.done)
        async with SessionLocal() as observer:
            for model in (TestAccount, TestAccountSecret, TestSession):
                count = await observer.scalar(select(func.count()).select_from(model))
                check(f"failed finalization committed no {model.__name__} rows", count == 0)
            persisted_job = await observer.get(BrowserJob, job_id)
            check("failed finalization leaves the job open", persisted_job.closed_at is None and persisted_job.account_id is None)

        await livedrive._on_frame(ws, state, save)
        check("the same state and socket can save successfully", ws.frames[-1].get("t") == "saved" and state.done)
        account_id = ws.frames[-1]["account_id"]
        async with SessionLocal() as observer:
            persisted_job = await observer.get(BrowserJob, job_id)
            check("the account and closed job become visible together",
                  persisted_job.account_id == account_id and persisted_job.state == "done" and persisted_job.closed_at is not None)
            check("a shared target gets no account timeline event",
                  await observer.scalar(select(func.count()).select_from(Event).where(Event.target_id == target_id)) == 0)
            check("the account write is in the owning project's audit",
                  await observer.scalar(select(func.count()).select_from(AuditEvent).where(
                      AuditEvent.action == "testaccount.record", AuditEvent.project_code == project.code)) == 1)

        # Retire in another transaction, after the recorder has loaded the
        # account. A stale identity-map object must not authorise a held fill.
        existing = await session.get(TestAccount, account_id)
        fresh_job = BrowserJob(project_id=project_id, agent_id=agent_id, requested_by=user_id,
                               kind="record", state="running", origin=ORIGIN, account_id=account_id)
        session.add(fresh_job)
        await session.commit()
        existing_state = livedrive._State(job=fresh_job, project=project, user=user, session=session)
        async with SessionLocal() as other_session:
            row = await other_session.get(TestAccount, account_id)
            row.retired_at = datetime.now(UTC)
            await other_session.commit()
        check("the recorder still has a stale account before the held request", existing.retired_at is None)
        await livedrive._on_frame(ws, existing_state, {"t": "held", "name": "login.password"})
        check("held access rechecks retirement before opening the value",
              ws.frames[-1].get("status") == 409 and not existing_state.values)
        refusal = await start_error({"origin": ORIGIN, "account_id": account_id})
        check("starting a recording for the retired account is refused",
              refusal is not None and refusal.status_code == 409 and "retired" in refusal.detail)

        # The heartbeat already read the stale open row when the recorder
        # won the race to finalize it in a separate transaction.
        stale = datetime.now(UTC) - timedelta(hours=1)
        fresh_job.updated_at = stale
        await session.commit()
        fresh_id = fresh_job.id

        class SaveDuringHeartbeat:
            def __init__(self):
                self.selected = False

            async def execute(self, stmt):
                result = await session.execute(stmt)
                if not self.selected:
                    self.selected = True
                    async with SessionLocal() as winner:
                        saved = await winner.get(BrowserJob, fresh_id)
                        saved.state, saved.closed_at = "done", datetime.now(UTC)
                        await winner.commit()
                return result

            async def commit(self):
                await session.commit()

        await _desired_browsers(SaveDuringHeartbeat(), agent_id)
        async with SessionLocal() as observer:
            saved = await observer.get(BrowserJob, fresh_id)
            check("a stale heartbeat cannot overwrite a completed save", saved.state == "done" and saved.closed_at is not None)
            abandoned = BrowserJob(project_id=project_id, agent_id=agent_id, requested_by=user_id,
                                   kind="record", state="running", origin=ORIGIN, updated_at=stale)
            observer.add(abandoned)
            await observer.commit()
            await _desired_browsers(observer, agent_id)
            await observer.refresh(abandoned)
            check("a genuinely abandoned recording is still closed", abandoned.state == "cancelled" and abandoned.closed_at is not None)


asyncio.run(main())
print(f"\n{passed} passed, 0 failed")
