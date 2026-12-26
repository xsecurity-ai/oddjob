"""Library versions (#53), final URLs (#58) and the software cleanup (#13)."""
import asyncio
import json
import os
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import assetfetch, assetscan, assetversions, assetwork, software, softwareclean
from app.db import DATABASE_URL, engine
from app.models import (
    Base,
    KnownSoftware,
    Project,
    ProjectScope,
    SoftwareCleanup,
    Target,
    Vuln,
    WebAddress,
    WebAsset,
    WebAssetFile,
)
from app.routers.scans import _assets
from app.weburl import exchange_key, url_key

HOST = "app.acme.example"
PAGE = f"https://{HOST}/"


@asynccontextmanager
async def database():
    schema = "accuracy_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        make = async_sessionmaker(isolated, expire_on_commit=False)
        async with make() as s:
            pr = Project(code="ACC", name="Accuracy")
            s.add(pr)
            await s.flush()
            t = Target(project_id=pr.id, host=HOST)
            s.add_all([t, ProjectScope(project_id=pr.id, kind="fqdn", value=HOST,
                                       included=True)])
            await s.commit()
            yield s, pr, t, make
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await asyncio.sleep(0)


def seen(path, name, version, body=None):
    return SimpleNamespace(url=PAGE + path, name=name, version=version, page=PAGE,
                           kind="script", sha256="0" * 64 if body else None,
                           bytes=len(body) if body else None, content_type=None,
                           status_code=200 if body else None, body=body)


def page_running(t, *tech):
    return WebAddress(target_id=t.id, url=PAGE, url_hash=url_key(PAGE), method="GET",
                      exchange_hash=exchange_key("GET", PAGE, None, None),
                      tech=json.dumps(tech))


# ---------------------------------------------------------------- banners
@pytest.mark.parametrize("name,body,want", [
    ("jquery.prettyPhoto", "/* ----\n Class: prettyPhoto\n Version: 3.1.6\n---- */", "3.1.6"),
    ("jquery", "/*! jQuery v3.6.0 | (c) OpenJS Foundation */\n!function(){}", "3.6.0"),
    ("jquery-ui", "/*! jQuery UI - v1.12.1 - 2016-09-14 */", "1.12.1"),
    ("jquery.validate", "/*!\n * jQuery Validation Plugin v1.19.5\n */", None),
    ("bootstrap.min.js", "/*!\n  * Bootstrap v5.3.2 (https://getbootstrap.com/)\n */", "5.3.2"),
    ("moment", "//! moment.js\n//! version : 2.29.4\n", "2.29.4"),
    ("slick", "'use strict';\n/* slick.js\n * @version 1.8.1 */", "1.8.1"),
    # About something else, or not in the banner at all.
    ("accordion", "/*! jQuery v3.6.0 */", None),
    ("accordion", "/* accordion\n * requires jQuery v3.6.0 */", None),
    ("slick", "/* Requires slick 1.6.0 */", None),
    ("slick", "var slick='1.8.1' /* slick 1.8.1 */", None),
    ("jquery", "/* jQuery v3.6.0 */ /* jQuery v1.12.4 */", None),
    ("jquery", "", None),
])
def test_header_version(name, body, want):
    assert assetversions.header_version(name, body) == want


def test_header_version_is_linear():
    for evil in ("/*" * 5000, "/* slick" + "- " * 5000, "//" + "version " * 4000):
        assert assetversions.header_version("slick", evil) is None


def test_platform_version():
    url = PAGE + "vendor/jquery.prettyPhoto.js?v=11.4.14"
    says = assetversions.is_platforms
    assert says("jquery.prettyPhoto", url, "11.4.14", ["Drupal:11.4.14"])
    assert not says("jquery.prettyPhoto", url, "11.4.14", ["Drupal:11", "Nginx"])
    assert not says("jquery", PAGE + "jquery.js?v=3.6.0", "3.6.0", ["jQuery:3.6.0"])


async def test_platform_version_is_not_the_librarys():
    async with database() as (s, pr, t, _make):
        s.add(page_running(t, "Drupal:11.4.14", "PHP"))
        await s.flush()
        await _assets(s, pr, SimpleNamespace(assets=[
            seen("a/jquery.prettyPhoto.js?v=11.4.14", "jquery.prettyPhoto", "11.4.14"),
            seen("b/slick-1.8.1.js?v=11.4.14", "slick", "1.8.1")]), None)
        got = dict((await s.execute(select(WebAsset.name, WebAsset.version))).all())
        assert got == {"jquery.prettyPhoto": "", "slick": "1.8.1"}
        # The file comes later, and says what it is.
        await _assets(s, pr, SimpleNamespace(assets=[
            seen("a/jquery.prettyPhoto.js?v=11.4.14", "jquery.prettyPhoto", "11.4.14",
                 "/* Class: prettyPhoto\n Version: 3.1.6 */")]), None)
        a = (await s.execute(select(WebAsset).where(
            WebAsset.name == "jquery.prettyPhoto"))).scalar_one()
        assert (a.version, a.version_source) == ("3.1.6", "header")
        # ... and no later sighting of the URL changes it.
        await _assets(s, pr, SimpleNamespace(assets=[
            seen("a/jquery.prettyPhoto.js?v=11.4.14", "jquery.prettyPhoto", "11.4.14"),
            seen("c/other.js?v=11.4.14", "other", "11.4.14")]), None)
        await s.refresh(a)
        assert (a.version, a.version_source) == ("3.1.6", "header")
        await software.import_inventory(s, pr.id)
        doc = await software.parse_dossier(await s.scalar(select(
            KnownSoftware.document).where(KnownSoftware.name == "jquery.prettyPhoto")))
        assert [d.version for d in doc.deployments] == ["3.1.6"]


async def test_stored_rows_are_judged_again(monkeypatch):
    """Rows from before, and a platform found after the crawl."""
    asked = []

    async def leads(_s, name, version, **_kw):
        asked.append((name, version))
        return {"cves": []}

    monkeypatch.setattr("app.vulnfeed.leads_for_service", leads)
    async with database() as (s, pr, t, _make):
        rows = {n: WebAsset(project_id=pr.id, url=PAGE + u, host=HOST, name=n, version=v,
                            first_page=PAGE, body=b, version_source=src)
                for n, u, v, b, src in (
                    ("jquery", "jquery.js?v=11.4.14", "11.4.14", None, None),
                    ("slick", "slick.js?v=11.4.14", "11.4.14", "/* slick v1.8.1 */", None),
                    ("popper", "popper.js?v=11.4.14", "11.4.14", None, "person"),
                    ("moment", "moment.js?v=2.29.4", "2.29.4", "no banner", None))}
        s.add_all(rows.values())
        await s.flush()
        await software.import_inventory(s, pr.id)
        s.add(page_running(t, "Drupal:11.4.14"))
        await s.flush()
        await assetwork.library_leads(s, pr.id)
        for r in rows.values():
            await s.refresh(r)
        assert {n: (r.version, r.version_source) for n, r in rows.items()} == {
            "jquery": ("", None), "slick": ("1.8.1", "header"),
            "popper": ("11.4.14", "person"), "moment": ("2.29.4", "url")}
        assert sorted(asked) == [("moment", "2.29.4"), ("popper", "11.4.14"),
                                 ("slick", "1.8.1")]
        doc = await software.parse_dossier(await s.scalar(select(
            KnownSoftware.document).where(KnownSoftware.name == "jquery")))
        assert [d.version for d in doc.deployments] == ["Unknown"]


# -------------------------------------------------------------- final URL
async def test_a_redirected_file_is_located_where_it_was_served(monkeypatch):
    asked = PAGE + "js/latest.js"
    served = PAGE + "js/app-2.1.0.js"
    body = "var a = 1;\nvar b = 2;\n"

    def answer(request):
        if str(request.url) == asked:
            return httpx.Response(302, headers={"location": served})
        return httpx.Response(200, text=body, headers={"content-type": "text/javascript"})

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(
        transport=httpx.MockTransport(answer),
        **{k: v for k, v in kw.items() if k in ("follow_redirects", "timeout", "headers")}))
    async with database() as (s, pr, t, _make):
        # As it was stored before: read, scanned, filed under the address asked for.
        a = WebAsset(project_id=pr.id, url=asked, host=HOST, target_id=t.id,
                     first_page=PAGE, fetched_at=datetime.now(UTC), sha256="0" * 64, body=body)
        s.add(a)
        await s.flush()
        f = WebAssetFile(asset_id=a.id, project_id=pr.id, origin="raw", path="latest.js",
                         body=body, bytes=len(body), scanned_at=datetime.now(UTC),
                         sha256=assetfetch.digest(body)[0])
        s.add(f)
        await s.flush()
        hit = assetscan.Finding(path="latest.js", scanner="opengrep",
                                rule="test.rule", line=2, title="test.rule in latest.js", severity="low",
                                detail="", fingerprint="f" * 64)
        assert await assetwork._file_vuln(s, t.id, hit, a.url, a.id)
        await s.commit()
        # ... and, as some old rows are, with a description that moved on alone.
        v = (await s.execute(select(Vuln))).scalar_one()
        v.file_path = None
        v.description = f"A sink\n\n{PAGE}other.js\n\nFile: other.js:2"
        await s.commit()

        assert await assetwork.recheck_locations(s, pr.id, 10) == {"queued": 1, "left": 0}
        await assetwork.fetch_project(s, pr.id, user_agent="test", limit=5)
        await s.refresh(a)
        assert (a.url, a.final_url) == (asked, served)
        files = (await s.execute(select(WebAssetFile))).scalars().all()
        assert [(x.id, x.path, x.scanned_at) for x in files] == [(f.id, "app-2.1.0.js", None)]

        hit = replace(hit, path="app-2.1.0.js", title="test.rule in app-2.1.0.js")
        await assetwork._file_vuln(s, t.id, hit, assetwork.served_from(a), a.id)
        await s.commit()
        v = (await s.execute(select(Vuln))).scalar_one()
        await s.refresh(v)
        assert "app-2.1.0.js" in v.title and served in v.description
        assert "latest.js" not in v.title + v.description
        # Known now, redirect or not: nothing is asked for twice.
        assert await assetwork.recheck_locations(s, pr.id, 10) == {"queued": 0, "left": 0}


async def test_fetch_without_a_redirect_keeps_the_url():
    def answer(_request):
        return httpx.Response(200, text="var a = 1;")

    url = PAGE + "js/app.js?x=%7e"
    async with httpx.AsyncClient(transport=httpx.MockTransport(answer),
                                 follow_redirects=True) as client:
        got = await assetfetch.fetch(client, url, user_agent="test")
    assert got.final_url == url and got.files[0][1] == "app.js"


# ---------------------------------------------------------------- cleanup
async def _junk(s, pr):
    """What earlier versions stored, beside what has to survive."""
    names = {"9f86d081884c7d65": "9f86d081884c7d65.js", "jquery": "jquery.js",
             "all": "x/all.css"}
    s.add_all([WebAsset(project_id=pr.id, url=PAGE + u, host=HOST, name=n)
               for n, u in names.items()])
    await s.flush()
    now = datetime.now(UTC)
    for name, url, source, touch in (
            ("accordion", "accordion.js", "Web asset 999999", False),   # the asset is gone
            ("carousel", "carousel.js", "Web asset 999998", True),      # a person's now
            ("jquery", "jquery.js", "Web asset 999997", False)):
        doc = software.Dossier(name=name)
        detail = (f"Library inferred from asset: {name}\nReported version: unknown")
        software.add_observation(doc, PAGE + url, "", source, now, detail)
        if touch:
            doc.summary = "Read by hand"
            doc.deployments[0].basis = "Seen in the page by hand"
        _d, document = await software.revalidate(doc)
        s.add(KnownSoftware(project_id=pr.id, name=name,
                            name_key=software.name_key(name),
                            document=document))
    await s.commit()


async def _stored(s):
    s.expunge_all()
    names = sorted(x for x in (await s.execute(select(WebAsset.name))).scalars() if x)
    return names, sorted((await s.execute(select(KnownSoftware.name))).scalars())


async def test_cleanup_previews_removes_exports_and_restores(monkeypatch):
    async with database() as (s, pr, _t, make):
        monkeypatch.setattr("app.db.SessionLocal", make)
        await _junk(s, pr)
        before = await _stored(s)
        p = await softwareclean.preview(s, pr.id)
        assert p["now"] == {"asset_names": 3, "software": 3, "deployments": 3}
        assert p["would_remove"] == {"asset_names": 1, "software": 1, "deployments": 1}
        assert p["samples"]["software"][0]["name"] == "accordion"
        assert p["samples"]["asset_names"][0]["name"] == "9f86d081884c7d65"
        assert await _stored(s) == before and not (
            await s.execute(select(SoftwareCleanup))).first(), "a preview writes nothing"

        # Out of time after the first step, then continued.
        first = await softwareclean.clean(s, pr.id, by="admin", seconds=-1)
        assert not first["done"] and first["deployments"] == 1
        rest = await softwareclean.clean(s, pr.id, by="admin", run=first["run"])
        assert rest["done"] and rest["asset_names"] == 1
        assert await _stored(s) == (["all", "jquery"], ["carousel", "jquery"])
        assert (await softwareclean.preview(s, pr.id))["would_remove"] == {
            "asset_names": 0, "software": 0, "deployments": 0}

        lines = [json.loads(x) async for x in softwareclean.export(first["run"])]
        assert [x["kind"] for x in lines] == ["software", "names"]
        assert lines[0]["removed"]["name"] == "accordion"
        listed = await softwareclean.runs(s, pr.id)
        assert (listed[0]["asset_names"], listed[0]["deployments"],
                listed[0]["restored"]) == (1, 1, False)

        assert await softwareclean.restore(s, first["run"]) == {
            "asset_names": 1, "deployments": 1}
        assert await _stored(s) == before
        # What was put back on purpose is not taken away again.
        assert await software.prune_false_products(s, pr.id) == 0
        assert (await softwareclean.preview(s, pr.id))["would_remove"]["deployments"] == 0
        assert (await softwareclean.runs(s, pr.id))[0]["restored"]
        assert await softwareclean.restore(s, first["run"]) == {
            "asset_names": 0, "deployments": 0}


async def test_restore_keeps_what_was_recorded_since():
    async with database() as (s, pr, _t, _make):
        await _junk(s, pr)
        run = (await softwareclean.clean(s, pr.id, by="admin"))["run"]
        await s.execute(update(WebAsset).where(WebAsset.name.is_(None)).values(name="slick"))
        await s.commit()
        assert (await softwareclean.restore(s, run))["asset_names"] == 0
        assert "slick" in (await _stored(s))[0]


async def test_the_automatic_prune_keeps_a_copy():
    async with database() as (s, pr, _t, _make):
        s.add(WebAsset(id=999999, project_id=pr.id, url=PAGE + "accordion.js", host=HOST,
                       name="accordion"))
        await _junk(s, pr)
        assert await software.prune_false_products(s, pr.id) == 1
        kept = (await s.execute(select(SoftwareCleanup))).scalar_one()
        assert kept.created_by == "Oddjob" and kept.count == 1
