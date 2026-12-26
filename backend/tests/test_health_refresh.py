"""The health page: what it monitors, what it calls a fault, and the fixes behind it.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_health_refresh.py`.
Placeholder data only.
"""
import ast
import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app import aihealth, geoip, healthchecks, servicehealth, workers

NOW = datetime(2026, 1, 15, 12, tzinfo=UTC)
APP = Path(__file__).resolve().parent.parent / "app"
KEY = "sk-fixture-0123456789abcdef"


# ------------------------------------------------- nothing started is forgotten
def test_every_loop_main_starts_is_registered():
    """A loop started in main.py that the health page does not know about can
    die unseen, which is what the registry is for."""
    tree = ast.parse((APP / "main.py").read_text())
    imported: dict[str, str] = {}
    spawned, started, bare = set(), set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            for n in node.names:
                imported[n.asname or n.name] = f"{node.module or ''}:{n.name}".lstrip(":")
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        said = ast.unparse(node.func)
        if said == "workers.spawn":
            spawned.add(node.args[0].value)
        elif said == "asyncio.create_task":
            bare.append(ast.unparse(node.args[0]))
        elif node.func.attr == "start" and not node.args:
            started.add(ast.unparse(node.func.value))
    known = {x.where for x in workers.LOOPS if x.where}
    seen = set()
    for name in started:
        head, _, attr = name.partition(".")
        where = imported[head]
        if attr:                                 # `_audit.spool` -> audit:spool
            where = f"{where.replace(':', '.')}:{attr}"
        seen.add(where)
    assert seen <= known, f"started in main.py and not in workers.LOOPS: {seen - known}"
    assert known <= seen, f"in workers.LOOPS and never started: {known - seen}"
    assert spawned == {x.key for x in workers.LOOPS if not x.where}
    # The one plain task that ends by itself within seconds of startup.
    assert bare == ["gctune.freeze_after(delay)"], f"start these with workers.spawn: {bare}"


async def test_a_dead_loop_is_failing_and_a_stopped_one_is_off():
    async def dies():
        raise RuntimeError(KEY)
    task = workers.spawn("geoip", dies())
    with pytest.raises(RuntimeError):
        await task
    row = workers.one(workers.BY_KEY["geoip"])
    assert row["state"] == "failing" and row["stopped"] == "RuntimeError"
    assert KEY not in json.dumps(row)
    workers._tasks.pop("geoip")
    assert workers.one(workers.BY_KEY["geoip"])["state"] == "off"


async def test_a_silent_loop_goes_stale():
    import asyncio
    task = workers.spawn("cloud", asyncio.sleep(60))
    try:
        workers.report("cloud", "pass finished")
        assert workers.one(workers.BY_KEY["cloud"])["state"] == "ok"
        later = datetime.now(UTC) + timedelta(hours=1)
        assert workers.one(workers.BY_KEY["cloud"], later)["state"] == "failing"
        workers.report("cloud", error="TimeoutError")
        assert workers.one(workers.BY_KEY["cloud"])["state"] == "attention"
    finally:
        task.cancel()
        workers._tasks.pop("cloud"), workers._reports.pop("cloud")


# ------------------------------------------------------------------- MaxMind
CFG = {"geoip.enabled": True, "geoip.account_id": "1", "geoip.license_key": "k",
       "geoip.editions": "GeoLite2-City"}


def disk(days):
    return {"GeoLite2-City": {"size": 1, "built": (NOW - timedelta(days=days)).isoformat()}}


@pytest.mark.parametrize("cfg,on_disk,kw,due", [
    (CFG, disk(6), {}, False),
    (CFG, disk(8), {}, True),
    (CFG, {}, {}, True),
    ({**CFG, "geoip.enabled": False}, disk(30), {}, False),
    ({**CFG, "geoip.license_key": ""}, disk(30), {}, False),
    # A failure is waited out, for longer each time, and never past a day.
    (CFG, disk(8), {"last_error": NOW - timedelta(minutes=30), "failures": 1}, False),
    (CFG, disk(8), {"last_error": NOW - timedelta(minutes=61), "failures": 1}, True),
    (CFG, disk(8), {"last_error": NOW - timedelta(hours=3), "failures": 4}, False),
    (CFG, disk(8), {"last_error": NOW - timedelta(hours=25), "failures": 40}, True),
    # After a restart nothing is counted, and the stored failure still holds.
    (CFG, {}, {"last_error": NOW - timedelta(minutes=5)}, False),
    # An older failure than the last success is over.
    (CFG, disk(8), {"last_error": NOW - timedelta(minutes=5), "last_ok": NOW}, True),
])
def test_when_a_refresh_is_due(cfg, on_disk, kw, due):
    assert geoip.refresh_due(cfg, on_disk, NOW, **kw)[0] is due


# ------------------------------------------------------------- words and states
def test_text_on_the_page_names_no_place_and_no_key():
    said = servicehealth.safe_text(
        "POST https://u:pw@db.acme.example/x?token=abc to ops@acme.example "
        f"failed: api_key={KEY}")
    for leak in ("acme.example", "pw", "abc", KEY):
        assert leak not in said


def test_a_quiet_service_is_not_a_fault():
    from app.models import ServiceHealth
    row = ServiceHealth(service="smtp", last_ok_at=datetime.now(UTC) - timedelta(days=40),
                        ok_count=1, error_count=0)
    out = servicehealth.describe(row)
    assert out["state"] == "ok" and "40 days" in out["note"]


def test_failures_are_named_without_quoting_them():
    assert healthchecks.reason_of("dial tcp 192.0.2.4:443: connection refused") == (
        "the target did not answer")
    assert healthchecks.reason_of("exit status 2") == "the tool exited with an error"
    out = healthchecks.task_failures(
        [("nmap", 5, 20, 2, 15)], [("nmap", "192.0.2.4: exit status 2", True)] * 15)
    assert out["state"] == "attention" and "192.0.2.4" not in json.dumps(out)
    # Work closed because a person stopped the Ghost is not a failure rate.
    calm = healthchecks.task_failures(
        [("nmap", 5, 20, 2, 15)], [("nmap", "closed: g1 is disabled", True)] * 15)
    assert calm["state"] == "ok"


def test_a_full_disk_is_said(monkeypatch):
    from types import SimpleNamespace
    for free, state in ((50, "ok"), (8, "attention"), (1, "failing")):
        monkeypatch.setattr(healthchecks.shutil, "disk_usage",
                            lambda _p, f=free: SimpleNamespace(total=100, free=f))
        assert healthchecks.disk()["state"] == state


def test_the_verdict_lists_only_what_needs_a_person():
    v = healthchecks.verdict([
        ("Core", "Disk", {"state": "attention", "note": "full", "fix": "free some"}),
        ("AI", "x", {"state": "failing", "note": "down"}),
        ("Cloud", "c", {"state": "off", "note": "none"}),
        ("Core", "db", {"state": "ok"}), ("Core", "s", {"state": "unused"})])
    assert (v["state"], v["failing"], v["attention"]) == ("failing", 1, 1)
    assert [i["title"] for i in v["items"]] == ["x", "Disk"]
    assert healthchecks.verdict([])["state"] == "ok"


def test_judging_a_connection():
    from app.models import ServiceHealth
    ok = ServiceHealth(last_ok_at=NOW - timedelta(minutes=5))
    up, down = (aihealth.Check(NOW, True, 20.0),
                aihealth.Check(NOW, False, error="could not connect"))
    assert aihealth.judge(None, {}, None, NOW)[0] == "unused"
    assert aihealth.judge(ok, {}, up, NOW)[0] == "ok"
    assert aihealth.judge(ok, {}, down, NOW)[0] == "failing"
    # Used successfully since the check: the use is the better witness.
    since = ServiceHealth(last_ok_at=NOW + timedelta(seconds=30))
    assert aihealth.judge(since, {}, down, NOW)[0] == "ok"
    bad = ServiceHealth(last_error_at=NOW - timedelta(minutes=1),
                        last_ok_at=NOW - timedelta(hours=1),
                        last_error="credentials rejected (401)")
    state, why, fix = aihealth.judge(bad, {}, up, NOW)
    assert state == "failing" and "401" in why and "key" in fix
    flaky = {"errors_1h": 5, "requests_1h": 10}
    assert aihealth.judge(ok, flaky, up, NOW)[0] == "attention"


async def test_the_check_reads_no_body_and_follows_no_redirect(monkeypatch):
    seen = []

    def answer(req):
        seen.append(req)
        return httpx.Response(302, headers={"location": "http://192.0.2.9/"})
    real = httpx.AsyncClient
    monkeypatch.setattr(aihealth.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(answer), **kw))
    c = aihealth.Connection("x", "local", "http://llm.acme.example:8000/v1", KEY)
    out = await aihealth.check(c)
    assert out.reachable and len(seen) == 1
    assert seen[0].method == "GET" and str(seen[0].url).endswith("/v1/models")
    assert c.endpoint == "llm.acme.example:8000"


# ------------------------------------------------------------ with a database
if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import fleetsweep
from app.agent import providers
from app.db import DATABASE_URL, engine, get_session
from app.main import app
from app.models import (
    Agent,
    AgentTask,
    Base,
    CloudAccount,
    Group,
    HealthSample,
    LlmCall,
    Project,
    ProjectACL,
    ServiceHealth,
    User,
)
from app.routers import agents as fleet
from app.security import SITE_ADMIN_GROUP, create_access_token


@pytest.fixture
async def db(monkeypatch):
    schema = "health_test_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))

    async def override():
        async with make() as s:
            yield s
    monkeypatch.setitem(app.dependency_overrides, get_session, override)
    monkeypatch.setattr("app.db.SessionLocal", make)
    monkeypatch.setattr(fleetsweep, "SessionLocal", make)
    healthchecks._cache.clear()
    # The machine running the tests may well have a full disk.
    monkeypatch.setattr(healthchecks, "disk", lambda: {"state": "ok"})
    aihealth.worker.checks, aihealth.worker.over_budget = {}, []
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        yield make
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


@pytest.fixture
async def site(db):
    async with db() as s:
        pr = Project(code="ACME", name="Acme")
        admin = User(username="root", groups=[Group(name=SITE_ADMIN_GROUP)])
        s.add_all([pr, admin])
        await s.flush()
        s.add(ProjectACL(project_id=pr.id, user_id=admin.id, role="admin"))
        await s.commit()
        pid = pr.id
    async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test",
            headers={"Authorization": f"Bearer {create_access_token(admin)}"}) as c:
        yield c, db, pid


def ghost(pid, name, *, seen=timedelta(0), status="online", version="1.0.0"):
    return Agent(project_id=pid, name=name, callback_key_hash=uuid4().hex, status=status,
                 version=version, last_seen=datetime.now(UTC) - seen)


def held(pid, aid, status="running", ago=timedelta(hours=5), kind="nmap", **kw):
    at = datetime.now(UTC) - ago
    return AgentTask(project_id=pid, agent_id=aid, kind=kind, status=status,
                     args=kw.pop("args", "{}"), created_at=at,
                     claimed_at=None if status == "queued" else at,
                     started_at=at if status == "running" else None, **kw)


async def test_the_sweep_settles_work_of_disabled_ghosts(site):
    _, db, pid = site
    async with db() as s:
        off, on = ghost(pid, "off", status="disabled"), ghost(pid, "on")
        s.add_all([off, on])
        await s.flush()
        rows = [held(pid, off.id), held(pid, off.id, "claimed"),
                held(pid, off.id, "queued"), held(pid, on.id)]
        s.add_all(rows)
        await s.commit()
        ids = [r.id for r in rows]
    assert await fleetsweep.sweep() == {"closed": 2, "requeued": 0}
    async with db() as s:
        got = [await s.get(AgentTask, i) for i in ids]
        assert [t.status for t in got] == ["failed", "failed", "queued", "running"]
        # Nothing asked for a second run, and a person's queued task is theirs.
        assert got[0].error.startswith("closed: ") and got[2].agent_id is not None
    assert await fleetsweep.sweep() == {"closed": 0, "requeued": 0}


async def test_the_sweep_reaches_a_project_where_no_ghost_beats(site):
    _, db, pid = site
    async with db() as s:
        lost = ghost(pid, "lost", seen=timedelta(hours=3))
        s.add(lost)
        await s.flush()
        t = held(pid, lost.id, kind="httpx")
        s.add(t)
        await s.commit()
    fleet._reaped_at.pop(pid, None)
    assert (await fleetsweep.sweep())["requeued"] == 1
    async with db() as s:
        t = await s.get(AgentTask, t.id)
        assert t.status == "queued" and t.agent_id is None


async def test_a_terminated_ghost_gives_its_work_back_except_a_replay(site):
    _, db, pid = site
    async with db() as s:
        a = ghost(pid, "gone", status="disabled")
        s.add(a)
        await s.flush()
        scan, replay = held(pid, a.id), held(pid, a.id, kind="replay")
        s.add_all([scan, replay])
        await s.flush()
        out = await fleet.release_held(s, a, "it was scaled away", requeue=True)
        await s.commit()
        assert out == {"requeued": 1, "closed": 1}
        assert scan.status == "queued" and scan.agent_id is None
        assert replay.status == "failed"


async def test_queued_work_nobody_will_take_is_shown_and_can_be_unpinned(site):
    c, db, pid = site
    async with db() as s:
        off, on = ghost(pid, "off", status="disabled"), ghost(pid, "on")
        s.add_all([off, on])
        await s.flush()
        pinned = held(pid, off.id, "queued", args=json.dumps({"addressed_to": "off"}))
        shell = held(pid, off.id, "queued", kind="shell")
        done = held(pid, on.id, "running")
        s.add_all([pinned, shell, done])
        await s.commit()
    h = (await c.get("/api/health/site")).json()
    w = h["waiting_work"]
    assert w["count"] == 2 and w["state"] == "attention"
    assert {t["task_id"]: t["can_unpin"] for t in w["tasks"]} == {
        pinned.id: True, shell.id: False}
    assert any(i["title"] == "Waiting work" and i["fix"] for i in h["verdict"]["items"])
    q = {"project": "ACME"}
    assert (await c.post(f"/api/ghosts/tasks/{shell.id}/unpin", params=q)).status_code == 409
    assert (await c.post(f"/api/ghosts/tasks/{done.id}/unpin", params=q)).status_code == 409
    r = await c.post(f"/api/ghosts/tasks/{pinned.id}/unpin", params=q)
    assert r.status_code == 200 and r.json()["unpinned"] is True
    async with db() as s:
        t = await s.get(AgentTask, pinned.id)
        assert t.agent_id is None and "addressed_to" not in t.args


async def test_a_project_without_ghosts_does_not_make_the_fleet_look_ill(site):
    c, db, pid = site
    async with db() as s:
        other = Project(code="QUIET", name="No Ghosts on purpose")
        s.add_all([other, ghost(pid, "on")])
        await s.flush()
        s.add(held(other.id, None, "queued", ago=timedelta(days=4)))
        await s.commit()
    h = (await c.get("/api/health/site")).json()
    assert h["ghosts"]["state"] == "ok"
    assert h["waiting_work"]["tasks"][0]["reason"] == "the project has no Ghost switched on"
    assert h["waiting_work"]["tasks"][0]["can_unpin"] is False


async def test_only_ghosts_heard_from_in_a_day_count(site):
    c, db, pid = site
    async with db() as s:
        s.add_all([ghost(pid, "a"), ghost(pid, "b")])
        s.add_all([ghost(pid, f"old{i}", seen=timedelta(days=9), status="disabled",
                         version=f"0.{i}.0" if i % 2 else None) for i in range(400)])
        s.add(ghost(pid, "quiet", seen=timedelta(hours=30), version="0.2.0"))
        # Switched off this morning: seen today, and no reason to act.
        s.add(ghost(pid, "retired", seen=timedelta(hours=3), status="disabled",
                    version="0.9.0"))
        await s.commit()
    r = await c.get("/api/health/site")
    g = r.json()["ghosts"]
    assert sorted(x["name"] for x in g["ghosts"]) == ["a", "b"]
    assert g["not_listed"] == {"disabled": 401, "silent_over_a_day": 1,
                               "never_connected": 0}
    v = g["versions"]
    assert {x["version"]: x["count"] for x in v["versions"]} == {"1.0.0": 2, "0.9.0": 1}
    assert v["unreported"] == 0 and v["state"] == "ok"
    brief = await c.get("/api/health/site", params={"brief": True})
    assert len(r.content) < 60_000 and len(brief.content) < 20_000
    assert "series" not in brief.json() and "ghosts" not in brief.json()["ghosts"]

    async with db() as s:
        s.add(ghost(pid, "behind", version="0.9.0"))
        await s.commit()
    h = (await c.get("/api/health/site")).json()
    assert h["ghosts"]["versions"]["state"] == "attention"
    assert any(i["title"] == "Versions" for i in h["verdict"]["items"])


async def test_an_empty_install_has_nothing_wrong_with_it(site):
    c, *_ = site
    h = (await c.get("/api/health/site")).json()
    # The suite runs no lifespan, so every loop is simply not started.
    assert h["verdict"]["items"] == [], h["verdict"]
    assert h["slack"]["state"] == h["smtp"]["state"] == h["maxmind"]["state"] == "off"
    assert h["ai"]["state"] == h["cloud_loop"]["state"] == "off"
    assert h["ghosts"]["state"] == "unused"
    assert "idle" not in {b.get("state") for b in h.values() if isinstance(b, dict)}
    assert set(h["workers"]) == {x.key for x in workers.LOOPS}


async def test_ai_health_comes_from_real_calls_and_holds_no_secret(site, monkeypatch):
    c, db, pid = site
    real = httpx.AsyncClient
    status = {"code": 200}

    def answer(_req):
        if status["code"] != 200:
            return httpx.Response(status["code"], json={"error": f"bad key {KEY} for PROMPT"})
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": "hi"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}})
    monkeypatch.setattr(providers.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(answer), **kw))
    base = "http://llm.acme.example:8000/v1"
    async with db() as s:
        pr = await s.get(Project, pid)
        pr.agent_provider, pr.agent_local_base_url = "local", base
        pr.agent_local_token, pr.agent_model = KEY, "model-a"
        s.add(LlmCall(project_id=pid, provider="local", model="model-a", kind="chat",
                      total_tokens=5, prompt_tokens=3, completion_tokens=2, turns=1))
        await s.commit()

    async def ask():
        return await providers.openai_chat(
            KEY, "model-a", "sys", [{"role": "user", "content": "PROMPT"}], [], None, 1,
            base_url=base)

    def conn(body):
        [x] = [x for x in body["ai"]["connections"] if x["used_by"] == ["ACME"]]
        return x
    first = conn((await c.get("/api/health/site")).json())
    assert first["state"] == "unused" and first["models"] == ["model-a"]
    await ask()
    good = conn((await c.get("/api/health/site")).json())
    assert good["state"] == "ok" and good["latency_ms"] is not None
    assert (good["calls_24h"], good["tokens_1h"], good["errors_1h"]) == (1, 5, 0)
    status["code"] = 401
    with pytest.raises(Exception):               # noqa: B017
        await ask()
    r = await c.get("/api/health/site")
    bad = conn(r.json())
    assert bad["state"] == "failing" and bad["last_error"] == "credentials rejected (401)"
    assert KEY not in r.text and "PROMPT" not in r.text and base not in r.text
    assert any(i["area"] == "AI" for i in r.json()["verdict"]["items"])


async def test_slack_is_judged_by_the_last_day_not_by_its_lifetime(site):
    c, db, _ = site
    from app.models import Setting
    now = datetime.now(UTC)
    async with db() as s:
        s.add_all([Setting(key="slack.bot_token", value="xoxb-fixture"),
                   Setting(key="slack.enabled", value="1"),
                   ServiceHealth(service="slack", last_ok_at=now, ok_count=10,
                                 error_count=900, last_error="channel_not_found",
                                 last_error_at=now - timedelta(days=9))])
        await s.commit()
    s1 = (await c.get("/api/health/site")).json()["slack"]
    assert s1["state"] == "ok" and s1["errors_24h"] == 0
    async with db() as s:
        s.add_all([HealthSample(service="slack", at=now - timedelta(minutes=9),
                                ok=0, errors=1) for _ in range(5)])
        await s.commit()
    s2 = (await c.get("/api/health/site")).json()["slack"]
    assert s2["state"] == "attention" and s2["errors_1h"] == 5


async def test_a_stale_cloud_loop_matters_only_with_an_account(site):
    import asyncio
    c, db, pid = site
    task = workers.spawn("cloud", asyncio.sleep(60))
    workers._reports["cloud"] = {"at": datetime.now(UTC) - timedelta(hours=2),
                                 "last": "pass finished", "error": None}
    try:
        h = (await c.get("/api/health/site")).json()
        assert h["cloud_loop"]["state"] == "off"
        assert not [i for i in h["verdict"]["items"] if i["area"] == "Cloud"]
        async with db() as s:
            s.add(CloudAccount(project_id=pid))
            await s.commit()
        h = (await c.get("/api/health/site")).json()
        assert h["cloud_loop"]["state"] == "failing"
        assert [i["title"] for i in h["verdict"]["items"]] == ["Cloud management"]
    finally:
        task.cancel()
        workers._tasks.pop("cloud"), workers._reports.pop("cloud")


async def test_the_scheduled_download_records_its_outcome(site, monkeypatch, tmp_path):
    _, db, _ = site
    from app.models import Setting
    monkeypatch.setattr(geoip, "DB_DIR", tmp_path)
    async with db() as s:
        s.add_all([Setting(key=k, value="1" if v is True else v) for k, v in CFG.items()])
        await s.commit()
    real, calls = httpx.AsyncClient, []

    def answer(req):
        calls.append(req)
        return httpx.Response(401)
    monkeypatch.setattr(geoip.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(answer), **kw))
    worked, said = await geoip.auto_refresh()
    assert worked is False and "City" in said and calls
    n = len(calls)
    # A restart: nothing remembered in memory, and still no second try.
    assert (await geoip.auto_refresh())[0] is None and len(calls) == n
    async with db() as s:
        row = await s.scalar(select(ServiceHealth).where(ServiceHealth.service == "maxmind"))
        assert row.last_error_at is not None


def test_the_new_text_uses_the_agreed_states():
    for name in ("healthchecks.py", "aihealth.py", "workers.py", "routers/health.py"):
        assert not re.search(r"""["']idle["']""", (APP / name).read_text()), name
