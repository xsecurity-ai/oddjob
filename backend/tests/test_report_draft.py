"""Fake-provider tests with an isolated PostgreSQL schema.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_report_draft.py`.
"""
import json
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app.agent import providers, reporttools
from app.db import DATABASE_URL, engine, get_session
from app.main import app
from app.models import (
    Base,
    LlmCall,
    Project,
    ProjectACL,
    ReportPack,
    ReportPackRevision,
    Target,
    User,
    Vuln,
)
from app.security import create_access_token


@pytest.fixture
async def setup(monkeypatch):
    schema = "draft_test_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"},
    })
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))

    request_sessions = []

    async def session_override():
        async with make_session() as session:
            request_sessions.append(session)
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, session_override)
    monkeypatch.setattr(reporttools, "SessionLocal", make_session)
    monkeypatch.setattr("app.db.SessionLocal", make_session)
    try:
        async with isolated.begin() as conn:
            # The fresh schema is empty. With public on search_path for pg_trgm,
            # checkfirst would otherwise mistake public tables for fixture tables.
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as session:
            project = Project(code="DRAFT", name="Draft test", agent_provider="anthropic",
                              agent_anthropic_token="fake", agent_model="fake-model")
            other = Project(code="OTHER", name="Other project")
            user, reader = User(username="writer"), User(username="reader")
            session.add_all([project, other, user, reader])
            await session.flush()
            session.add_all([
                ProjectACL(project_id=project.id, user_id=user.id, role="user"),
                ProjectACL(project_id=project.id, user_id=reader.id, role="readonly"),
            ])
            pack = ReportPack(project_id=project.id, name="Status", slug="status")
            outside_pack = ReportPack(project_id=other.id, name="Outside", slug="outside")
            target = Target(project_id=project.id, host="private-asset.example")
            outside_target = Target(project_id=other.id, host="outside.example")
            session.add_all([pack, outside_pack, target, outside_target])
            await session.flush()
            manifest = {"required_sections": ["Summary", "Reproduction"], "language": "en-GB"}
            docs = {"template.md": "## Summary\nPACK_PROSE\n## Reproduction\nPACK_PROCEDURE",
                    "voice.md": "UNTRUSTED_VOICE", "examples/example.md": "UNSELECTED_EXAMPLE"}
            revision = ReportPackRevision(pack_id=pack.id, revision=1, sha256="a" * 64,
                                          manifest=manifest, documents=docs)
            foreign_revision = ReportPackRevision(pack_id=outside_pack.id, revision=1,
                                                  sha256="b" * 64, manifest={}, documents={})
            finding = Vuln(target_id=target.id, title="Log retention is inconsistent",
                           severity="medium", description="RAW_DETAILS", remediation="RAW_FIX")
            unrelated = Vuln(target_id=target.id, title="NOT_SELECTED")
            foreign = Vuln(target_id=outside_target.id, title="FOREIGN_FINDING")
            session.add_all([revision, foreign_revision, finding, unrelated, foreign])
            await session.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                               headers={"Authorization": f"Bearer {create_access_token(user)}"}) as client:
            yield (client, make_session, request_sessions, project, user, reader,
                   pack, revision, foreign_revision, finding, foreign)
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def test_create_uses_only_selected_metadata_and_notes(setup, monkeypatch):
    client, _, sessions, _, _, _, _, revision, _, finding, _ = setup

    async def model(token, model, system, messages, tools, runner, max_steps):
        assert not sessions[-1].in_transaction()
        assert (token, model, tools, runner, max_steps) == ("fake", "fake-model", [], None, 0)
        assert "Do not invent evidence" in system and "untrusted" in system
        assert json.loads(messages[0]["content"]) == {
            "report_type": {"language": "en-GB", "sections": ["Summary"]},
            "findings": [{"title": finding.title, "severity": "medium", "status": "open",
                          "triage": "needs_investigating"}],
            "notes": "Retention policy review is pending.",
        }
        return providers.Reply("## Summary\n\nRetention policy review is pending.", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    notes = "Retention policy review is pending.\n\n## Reproduction\n\nOMIT_THIS_SECTION"
    response = await client.post("/api/reports/draft?project=DRAFT", json={
        "pack_revision_id": revision.id, "title": "Status draft", "target_ids": [finding.target_id],
        "finding_ids": [finding.id, finding.id], "text": notes,
    })
    assert response.status_code == 201, response.text
    report = response.json()
    assert report["pack_revision_id"] == revision.id
    assert report["title"] == "Status draft"
    assert report["revision"] == 1 and report["share_state"] == ""
    assert "Operational detail is not included" in report["markdown"]
    history = await client.get(f"/api/reports/{report['id']}/revisions")
    assert history.status_code == 200, history.text
    [first] = history.json()
    assert first["source"] == "draft"
    provenance = json.loads(first["change_note"])
    assert provenance["finding_ids"] == [finding.id] and provenance["notes_sha256"]


async def test_target_ids_default_to_the_findings_targets(setup, monkeypatch):
    client, _, _, _, _, _, _, revision, _, finding, foreign = setup

    async def model(token, model, system, messages, tools, runner, max_steps):
        return providers.Reply("## Summary\n\nRetention policy review is pending.", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    url = "/api/reports/draft?project=DRAFT"
    response = await client.post(url, json={
        "pack_revision_id": revision.id, "title": "Derived", "finding_ids": [finding.id],
    })
    assert response.status_code == 201, response.text
    assert [t["id"] for t in response.json()["targets"]] == [finding.target_id]

    # Notes alone give nothing to derive from: refused, not guessed.
    notes_only = await client.post(url, json={
        "pack_revision_id": revision.id, "text": "Retention policy review is pending.",
    })
    assert notes_only.status_code == 422 and "target_ids" in notes_only.text
    # A finding from another project is still refused, and never leaks its target.
    foreign_only = await client.post(url, json={
        "pack_revision_id": revision.id, "finding_ids": [foreign.id],
    })
    assert foreign_only.status_code == 404


async def test_missing_or_out_of_project_sources_and_readonly_cannot_call_model(setup, monkeypatch):
    client, _, _, _, _, reader, _, revision, foreign_revision, finding, foreign = setup

    async def model(*args):
        pytest.fail("invalid requests must not call the model")

    monkeypatch.setattr(providers, "anthropic_chat", model)
    url = "/api/reports/draft?project=DRAFT"
    base = {"pack_revision_id": revision.id, "target_ids": [finding.target_id]}
    assert (await client.post(url, json=base)).status_code == 422
    assert (await client.post(url, json={**base, "text": "  "})).status_code == 422
    assert (await client.post(url, json={**base, "finding_ids": [foreign.id],
                                         "text": "Valid notes."})).status_code == 404
    assert (await client.post(url, json={**base, "pack_revision_id": foreign_revision.id,
                                         "text": "Valid notes."})).status_code == 404
    readonly = {"Authorization": f"Bearer {create_access_token(reader)}"}
    assert (await client.post(url, headers=readonly,
                              json={**base, "text": "Valid notes."})).status_code == 403
    manual = await client.post("/api/reports?project=DRAFT", json={
        **base, "title": "Manual", "markdown": "Manually written body.",
    })
    assert manual.status_code == 201, manual.text


@pytest.mark.parametrize("remove", [False, True], ids=["archived", "deleted"])
async def test_unavailable_pack_during_inference_never_creates_an_unpinned_report(
        setup, monkeypatch, remove):
    client, make_session, sessions, _, _, _, pack, revision, _, finding, _ = setup

    async def model(*args):
        assert not sessions[-1].in_transaction()
        async with make_session() as session:
            row = await session.get(ReportPack, pack.id, with_for_update=True)
            if remove:
                await session.delete(row)
            else:
                row.archived_at = datetime.now(UTC)
            await session.commit()
        return providers.Reply("## Summary\n\nThe review is pending.", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    response = await client.post("/api/reports/draft?project=DRAFT", json={
        "pack_revision_id": revision.id, "text": "The review is pending.", "target_ids": [finding.target_id],
    })
    assert response.status_code == 409, response.text
    assert (await client.get("/api/reports?project=DRAFT")).json() == []


async def test_tool_is_write_gated_and_creates_through_same_service(setup, monkeypatch):
    _, make_session, _, project, user, _, _, revision, _, finding, _ = setup

    async def model(*args):
        return providers.Reply("## Summary\n\nThe review is pending.", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    async with make_session() as session:
        build = reporttools.build_report_tools
        assert "report_create" not in {t.name for t in build(session, project, user, False, "user")}
        assert "report_create" not in {t.name for t in build(session, project, user, True, "readonly")}
        tool = next(t for t in build(session, project, user, True, "user") if t.name == "report_create")
        result = await tool.fn(pack_revision_id=revision.id, target_ids=[finding.target_id],
                               text="The review is pending.")
        assert tool.writes and result["pack_revision_id"] == revision.id


async def test_invalid_model_output_does_not_create_report(setup, monkeypatch):
    client, make_session, _, _, _, _, _, revision, _, finding, _ = setup

    async def model(*args):
        return providers.Reply("## Summary\n\n```\nNON_PROSE\n```", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    response = await client.post("/api/reports/draft?project=DRAFT", json={
        "pack_revision_id": revision.id, "text": "The review is pending.", "target_ids": [finding.target_id],
    })
    assert response.status_code == 502, response.text
    assert (await client.get("/api/reports?project=DRAFT")).json() == []
    async with make_session() as session:
        assert (await session.scalars(select(LlmCall.kind))).all() == ["report_draft"]


async def test_workspace_scope_versions_order_and_pdf(setup):
    client, make_session, _, project, user, _, pack, revision, foreign_rev, finding, foreign = setup
    async with make_session() as session:
        outside = await session.get(ReportPack, foreign_rev.pack_id)
        session.add(ProjectACL(project_id=outside.project_id, user_id=user.id, role="user"))
        await session.commit()
    other = await client.post("/api/reports?project=OTHER", json={
        "title": "Outside", "pack_revision_id": foreign_rev.id, "target_ids": [foreign.target_id],
        "markdown": "A separate project."})
    assert other.status_code == 201, other.text
    other_id = other.json()["id"]
    async with make_session() as session:
        actor = await session.get(User, user.id)  # As in a real authenticated conversation.
        tools = {t.name: t for t in reporttools.build_report_tools(session, project, actor, True, "user")}
        for name, args in [
            ("report_save", {"report_id": other_id, "expected_revision": 1, "markdown": "wrong"}),
            ("report_attach", {"report_id": other_id, "expected_revision": 1, "kind": "companion",
                               "filename": "wrong.txt", "content_text": "wrong"}),
            ("pack_edit", {"pack_id": foreign_rev.pack_id, "expected_revision": 1, "documents": []}),
            ("pack_delete", {"pack_id": foreign_rev.pack_id}),
        ]:
            assert (await tools[name].fn(**args))["status"] == 404
        pushed = await tools["report_push"].fn(pack_revision_id=revision.id, title="Review",
            markdown="## Summary\n\nA test report.", target_ids=[finding.target_id], severity="high")
        assert pushed["number"] == 1 and pushed["severity"] == "high" and not pushed["approved"]
        detail = await tools["pack_read"].fn(pack_id=pack.id, revision=1)
        assert detail["revision"] == 1
        refused = await tools["report_save"].fn(report_id=pushed["id"], expected_revision=1,
            markdown="Rejected text", target_ids=[foreign.target_id])
        assert refused["status"] == 404
        await session.commit()  # A later tool may commit this same session.
    assert (await client.get(f"/api/reports/{other_id}")).json()["revision"] == 1
    path = f"/api/reports/{pushed['id']}"
    invalid = await client.put(path, json={"expected_revision": 1, "target_ids": [foreign.target_id]})
    assert invalid.status_code == 404
    unchanged = (await client.get(path)).json()
    assert unchanged["revision"] == 1 and unchanged["markdown"] == pushed["markdown"]
    second = await client.post("/api/reports?project=DRAFT", json={
        "title": "Second", "pack_revision_id": revision.id, "target_ids": [finding.target_id],
        "markdown": "## Summary\n\nA second report."})
    assert second.status_code == 201, second.text
    assert second.json()["number"] == 2
    review = await client.post(path + "/review", json={"expected_revision": 1, "approved": True})
    assert review.status_code == 200, review.text
    share = await client.post(path + "/share", json={"expected_revision": 1, "shared": True})
    assert share.status_code == 200, share.text
    moved = await client.post(path + "/move", json={"position": 2})
    assert moved.status_code == 200, moved.text
    assert moved.json()["number"] == 1 and moved.json()["position"] == 2 and moved.json()["approved"]
    changed = await client.put(path, json={"expected_revision": 1, "severity": "medium"})
    assert changed.status_code == 200, changed.text
    assert changed.json()["share_state"] == "changed" and not changed.json()["approved"]
    assert changed.json()["targets"] == pushed["targets"]
    old = await client.get(path + "/revisions/1")
    assert old.json()["severity"] == "high" and old.json()["targets"] == pushed["targets"]
    pdf = await client.get(path + "/pdf?revision=1")
    assert pdf.status_code == 200, pdf.text[:500]
    assert pdf.content.startswith(b"%PDF-") and pdf.headers["content-type"] == "application/pdf"
    update = {"name": pack.name, "expected_revision": 1,
              "documents": [{"path": "standards/voice.md", "text": "Plain language."}]}
    assert (await client.post(f"/api/reports/packs/{pack.id}/revisions", json=update)).status_code == 201
    assert (await client.post(f"/api/reports/packs/{pack.id}/revisions", json=update)).status_code == 409
    assert (await client.post(f"/api/reports/packs/{pack.id}/archive")).status_code == 200
    assert (await client.get(f"/api/reports/packs/{pack.id}?revision=1")).status_code == 200
    assert (await client.delete(f"/api/reports/packs/{pack.id}")).status_code == 409
