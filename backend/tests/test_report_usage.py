"""Spend is recorded even when the user is deleted during the model call."""
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app.db import SessionLocal, engine
from app.models import Base, LlmCall, Project
from app.routers.reports_draft import _record_usage


async def test_usage_survives_a_deleted_user():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    reply = SimpleNamespace(usage=None, turns=1, stop_reason="end_turn")
    async with SessionLocal() as s:
        pr = Project(code="U" + uuid4().hex[:8].upper(), name="usage")
        s.add(pr)
        await s.commit()
        pid = pr.id
        await _record_usage(s, reply, provider="p", model="m", project_id=pid,
                            user_id=2_000_000_000, kind="report_draft")
        users = (await s.execute(select(LlmCall.user_id).where(
            LlmCall.project_id == pid))).all()
        assert users == [(None,)]
        await s.execute(delete(Project).where(Project.id == pid))
        await s.commit()
    await engine.dispose()
