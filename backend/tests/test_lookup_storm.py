"""Lookup results arriving together: one apply at a time, and a failed
apply still accepts the result."""
import asyncio
import os
from types import SimpleNamespace

import httpx

from app.main import app
from app.models import Project
from app.routers import agents, enumerate


async def test_concurrent_applies_coalesce(monkeypatch):
    running, peak, runs = [0], [0], [0]

    published = []

    async def publish(channel, **kw):
        published.append((channel, kw["project"]))

    async def slow(session, pr, **kw):
        running[0] += 1
        runs[0] += 1
        peak[0] = max(peak[0], running[0])
        await asyncio.sleep(0.05)
        running[0] -= 1
        return enumerate.AutoReport(created=["a.acme.example"])

    async def commit():
        pass

    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        async def commit(self):
            pass

        async def get(self, *a):
            return SimpleNamespace(id=1, code="STORM")

    monkeypatch.setattr(enumerate, "apply_auto", slow)
    monkeypatch.setattr(enumerate.broker, "publish", publish)
    monkeypatch.setattr(enumerate, "SessionLocal", Session)
    got = await asyncio.gather(*(enumerate.apply_coalesced(
        Session(), SimpleNamespace(id=1), actor="t") for _ in range(20)))
    await asyncio.gather(*enumerate._follow_ups)

    # The one that ran, then one follow-up for all the rest.
    assert peak[0] == 1 and runs[0] == 2
    assert got.count(None) == 19
    assert not enumerate._wanted
    # Only the follow-up announces here; the caller announces its own run.
    assert ("targets", "STORM") in published


async def test_failed_apply_still_accepts_the_result(monkeypatch):
    async def boom(session, pr, **kw):
        # A failed flush, which leaves every loaded object unreadable.
        session.add(Project(code=pr.code, name="duplicate"))
        await session.flush()

    monkeypatch.setattr(agents, "apply_coalesced", boom)
    base = os.environ["ODDJOB_TEST_BASE"]
    async with httpx.AsyncClient(base_url=base, timeout=30) as web:
        cred = {"username": "admin", "password": "correct-horse-battery-9"}
        await web.post("/api/auth/setup", json=cred)
        token = (await web.post("/api/auth/login", json=cred)).json()["access_token"]
        web.headers["Authorization"] = f"Bearer {token}"
        await web.post("/api/projects", json={"code": "STORM", "name": "Storm"})
        ghost = (await web.post("/api/ghosts?project=STORM", json={"name": "g"})).json()
        task = (await web.post(f"/api/ghosts/{ghost['agent']['id']}/tasks?project=STORM",
                               json={"kind": "nslookup",
                                     "args": {"targets": ["a.acme.example"]}})).json()

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url=base) as ghostc:
        r = await ghostc.post(f"/api/ghosts/tasks/{task['id']}/result",
                              headers={"X-Ghost-Key": ghost["callback_key"]},
                              json={"status": "done", "output": "a.acme.example 192.0.2.1"})

    assert r.status_code == 200, r.text
    assert "error" in r.json()["imported"]["lookup"]
    async with httpx.AsyncClient(base_url=base, headers=web.headers) as web2:
        got = (await web2.get("/api/ghosts/tasks?project=STORM")).text
    assert '"done"' in got
