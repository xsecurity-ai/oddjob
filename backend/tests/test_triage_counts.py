"""Dismissed findings stop counting (#12).

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_triage_counts.py`.
"""
import json
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app.db import DATABASE_URL, engine, get_session
from app.main import app
from app.models import Agent, Base, Project, ProjectACL, Target, User, Vuln, WebAsset
from app.routers.scans import _assets
from app.security import create_access_token
from app.triagecounts import filters_mention_triage


@pytest.fixture
async def setup(monkeypatch):
    schema = "triage_test_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"},
    })
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))

    async def session_override():
        async with make_session() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, session_override)
    monkeypatch.setattr("app.db.SessionLocal", make_session)
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as session:
            project = Project(code="TRIAGE", name="Triage counts")
            user = User(username="counter")
            session.add_all([project, user])
            await session.flush()
            session.add(ProjectACL(project_id=project.id, user_id=user.id, role="user"))
            busy = Target(project_id=project.id, host="busy.example")
            dismissed = Target(project_id=project.id, host="dismissed.example")
            session.add_all([busy, dismissed])
            await session.flush()
            # busy: 2 TP, 1 needs_investigating, 1 more untouched (default),
            # 3 false positive, 1 verified benign -> TP 2 / NI 2, total 4.
            rows = [("TP crit", "critical", "true_positive"),
                    ("TP high", "high", "true_positive"),
                    ("NI", "medium", "needs_investigating"),
                    ("Untouched", "low", None),
                    ("FP crit", "critical", "false_positive"),
                    ("FP high", "high", "false_positive"),
                    ("FP low", "low", "false_positive"),
                    ("Benign", "high", "verified_benign")]
            for title, sev, triage in rows:
                v = Vuln(target_id=busy.id, title=title, severity=sev)
                if triage:
                    v.triage = triage
                session.add(v)
            # dismissed: its only finding, a critical, is a false positive.
            only = Vuln(target_id=dismissed.id, title="Shared title", severity="critical",
                        triage="false_positive")
            # One of two "Shared title" findings dismissed as benign.
            shared_live = Vuln(target_id=busy.id, title="Shared title", severity="critical")
            session.add_all([only, shared_live])
            await session.commit()
            ids = {"only": only.id}

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                               headers={"Authorization": f"Bearer {create_access_token(user)}"}) as client:
            yield client, make_session, ids
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def _targets(client):
    r = await client.get("/api/targets", params={"project": "TRIAGE"})
    assert r.status_code == 200, r.text
    body = r.json()
    items = body["items"] if isinstance(body, dict) else body
    return {t["host"]: t for t in items}


async def test_targets_page_counts_leave_out_dismissed_findings(setup):
    client, make_session, ids = setup
    t = await _targets(client)
    # busy: 4 live of 8 + the live shared critical = 5; crit = TP crit + shared = 2; high = 1.
    assert (t["busy.example"]["total_vulns"], t["busy.example"]["total_criticals"],
            t["busy.example"]["total_highs"]) == (5, 2, 1)
    assert (t["dismissed.example"]["total_vulns"],
            t["dismissed.example"]["total_criticals"]) == (0, 0)

    # Setting it back to true positive restores the counts; benign removes them again.
    async with make_session() as session:
        v = await session.get(Vuln, ids["only"])
        v.triage = "true_positive"
        await session.commit()
    t = await _targets(client)
    assert (t["dismissed.example"]["total_vulns"], t["dismissed.example"]["total_criticals"]) == (1, 1)
    async with make_session() as session:
        v = await session.get(Vuln, ids["only"])
        v.triage = "verified_benign"
        await session.commit()
    t = await _targets(client)
    assert t["dismissed.example"]["total_criticals"] == 0


async def test_rollups_hide_dismissed_unless_triage_is_filtered(setup):
    client, _, _ = setup
    r = await client.get("/api/vulns/by-target", params={"project": "TRIAGE"})
    assert r.status_code == 200, r.text
    rows = {row["host"]: row for row in r.json()["items"]}
    assert "dismissed.example" not in rows
    busy = rows["busy.example"]
    assert busy["triage_fp"] == 0
    assert (busy["triage_tp"], busy["triage_untriaged"]) == (2, 3)
    assert busy["total"] == busy["triage_tp"] + busy["triage_untriaged"] == 5

    r = await client.get("/api/vulns/by-title", params={"project": "TRIAGE"})
    titles = {(row["title"], row["severity"]): row for row in r.json()["items"]}
    assert titles[("Shared title", "critical")]["total"] == 1
    assert not any(k[0].startswith("FP") or k[0] == "Benign" for k in titles)

    # An explicit triage filter is a deliberate ask to see them.
    fp = json.dumps([{"field": "triage", "op": "equals", "value": "false_positive"}])
    r = await client.get("/api/vulns/by-target", params={"project": "TRIAGE", "filters": fp})
    rows = {row["host"]: row for row in r.json()["items"]}
    assert rows["dismissed.example"]["triage_fp"] == 1
    assert rows["busy.example"]["triage_fp"] == 3


async def test_empty_triage_filter_keeps_dismissed_hidden(setup):
    client, _, _ = setup
    empty = json.dumps([{"field": "triage", "op": "equals", "value": ""}])
    for path in ("/api/vulns/by-target", "/api/vulns/by-title"):
        r = await client.get(path, params={"project": "TRIAGE", "filters": empty})
        assert sum(row["triage_fp"] for row in r.json()["items"]) == 0, path
    # Value-free operators are real conditions.
    for op in ("isEmpty", "isNotEmpty"):
        assert filters_mention_triage(json.dumps([{"field": "triage", "op": op}]))


@pytest.mark.parametrize(("group", "queued"), [
    ({"host": "busy.example"}, 5),
    ({"title": "Shared title", "severity": "critical"}, 1),
    # An explicit triage filter reaches the dismissed ones, as the row does.
    ({"host": "busy.example", "filters": json.dumps(
        [{"field": "triage", "op": "equals", "value": "false_positive"}])}, 3),
    ({"host": "busy.example", "q": "TP"}, 2),
])
async def test_proof_request_covers_what_the_rollup_counted(setup, monkeypatch, group, queued):
    client, make_session, _ = setup

    async def configured():
        return True
    monkeypatch.setattr("app.agent.pocworker._configured", configured)
    async with make_session() as session:
        project = (await session.execute(select(Project))).scalar_one()
        session.add(Agent(project_id=project.id, name="ghost", status="online",
                          callback_key_hash="0" * 64,
                          tools=json.dumps({"script_sandbox": "1"})))
        await session.commit()
    r = await client.post("/api/vulns/poc/request", params={"project": "TRIAGE"}, json=group)
    assert r.status_code == 200, r.text
    assert r.json()["requested"] == queued


async def test_asset_import_recovers_a_library_named_by_its_path(setup):
    _, make_session, _ = setup
    seen = [SimpleNamespace(url=f"https://busy.example{path}", name=name, version="5.3.1",
                            page=None, kind="stylesheet", sha256=None, bytes=None,
                            content_type=None, status_code=None, body=None)
            for name, path in (("all", "/fontawesome-5.3.1/css/all.css"),
                               (None, "/fontawesome/5.3.1/css/v4.css"),
                               ("main", "/css/main.css"))]
    async with make_session() as session:
        project = (await session.execute(select(Project))).scalar_one()
        await _assets(session, project, SimpleNamespace(assets=seen), None)
        names = {a.url.rsplit("/", 1)[1]: a.name
                 for a in (await session.execute(select(WebAsset))).scalars()}
    assert names == {"all.css": "fontawesome", "v4.css": "fontawesome", "main.css": None}


async def test_project_total_leaves_out_dismissed(setup):
    client, _, _ = setup
    r = await client.get("/api/projects/TRIAGE")
    assert r.status_code == 200, r.text
    assert r.json()["total_vulns"] == 5
