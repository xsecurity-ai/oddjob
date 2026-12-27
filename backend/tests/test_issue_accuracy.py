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
from fastapi import HTTPException
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import (
    assetfetch,
    assetscan,
    assetversions,
    assetwork,
    software,
    softwareclean,
    softwarenorm,
)
from app.db import DATABASE_URL, engine
from app.models import (
    Base,
    KnownSoftware,
    Project,
    ProjectScope,
    Service,
    SoftwareCleanup,
    Target,
    Vuln,
    WebAddress,
    WebAsset,
    WebAssetFile,
)
from app.routers import software as software_routes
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
@pytest.fixture(autouse=True)
def _nothing_read_yet():
    """Every test's schema starts its ids at 1 again."""
    software._nothing.clear()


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


# ------------------------------------------ lists and scanner labels
@pytest.mark.parametrize("label,product", [
    ("AspNet Version Disclosure", "ASP.NET"), ("aspgeneric", "ASP.NET"),
    ("AspNetMvc Version", "ASP.NET MVC"), ("aspnetmvc version disclosure", "ASP.NET MVC"),
    ("nginxgeneric", "nginx"), ("apachegeneric", "Apache HTTP Server"),
    ("BeyondTrust Remote Support Version", "BeyondTrust Remote Support"),
    ("WordPress Passive Detection - Plugins & Themes", "WordPress"),
    ("Drupal Version Detect", "Drupal"),
    # Names, not labels.
    ("Apache Subversion", None), ("Generic", None), ("Version", None), ("aspnet", None),
    ("Acme Intrusion Detection", None), ("Acme Passive", "Acme"), ("nginx", None),
])
def test_a_scanner_label_is_read_as_the_product_it_means(label, product):
    assert softwarenorm.real_name(label) == (product or label)


def test_web_labels_are_read_by_product_and_quoted_as_evidence():
    got, = software.web_row_observations(
        1, PAGE, json.dumps(["AspNet Version Disclosure:4.0.30319"]), "nuclei",
        datetime.now(UTC), None)
    assert (got.name, got.version) == ("ASP.NET", "4.0.30319")
    assert "AspNet Version Disclosure" in got.detail


async def _stale(s, pr):
    """Software that services said once, and say no more."""
    now = datetime.now(UTC)

    def said(product, version="unknown"):
        return (f"Stored service product: {product}\nReported version: {version}"
                "\nDetection method: probed")

    async def store(name, *deps, touch=None):
        doc = software.Dossier(name=name)
        for n, (endpoint, version, detail) in enumerate(deps):
            software.add_observation(doc, endpoint, version, f"Service {90000 + n}", now, detail)
        if touch:
            touch(doc)
        _d, document = await software.revalidate(doc)
        s.add(KnownSoftware(project_id=pr.id, name=name, document=document,
                            name_key=software.name_key(name)))

    def worked_on(doc):
        doc.deployments[0].reasoning = "Read by hand"

    lst, label = "adfs, ms-httpapi", "AspNet Version Disclosure"
    await store(lst, (f"{HOST}:443/tcp", None, said(lst)), (f"{HOST}:444/tcp", None, said(lst)),
                touch=worked_on)
    await store("bigip, hugo", (f"{HOST}:443/tcp", None, said("bigip, hugo")))
    await store("Acme Server, Inc", (f"{HOST}:443/tcp", None, said("Acme Server, Inc")))
    await store(label, *((f"{HOST}:{p}/tcp", "4.0", said(label, "4.0")) for p in (1, 2, 3)),
                touch=worked_on)
    await store("ASP.NET", (f"{HOST}:2/tcp", "4.8", said("ASP.NET", "4.8")))
    await store("nginxgeneric", (f"{HOST}:80/tcp", None, said("nginxgeneric")))
    await s.commit()


async def _docs(s):
    s.expunge_all()
    return {r.name: await software.parse_dossier(r.document) for r in
            (await s.execute(select(KnownSoftware))).scalars()}


async def test_stale_lists_go_and_labels_move_only_when_asked():
    async with database() as (s, pr, _t, _make):
        await _stale(s, pr)
        before = {n: d.model_dump_json() for n, d in (await _docs(s)).items()}
        # By itself an import removes none of them.
        assert await software.prune_false_products(s, pr.id) == 0
        p = await softwareclean.preview(s, pr.id)
        assert p["now"]["deployments"] == 9
        assert p["would_remove"] == {"asset_names": 0, "software": 1, "deployments": 2}
        assert p["would_move"] == {"software": 1, "deployments": 3}
        assert {x["name"]: x["moves_to"] for x in p["samples"]["software"]} == {
            "adfs, ms-httpapi": None, "bigip, hugo": None,
            "AspNet Version Disclosure": "ASP.NET", "nginxgeneric": "nginx"}
        assert {n: d.model_dump_json() for n, d in (await _docs(s)).items()} == before

        out = await softwareclean.clean(s, pr.id, by="admin")
        assert (out["deployments"], out["moved"], out["software"], out["done"]) == (5, 2, 2, True)
        docs = await _docs(s)
        assert set(docs) == {"adfs, ms-httpapi", "Acme Server, Inc", "ASP.NET", "nginx",
                             "AspNet Version Disclosure"}
        # What a person worked on stays where it is.
        assert [d.endpoint for d in docs["adfs, ms-httpapi"].deployments] == [f"{HOST}:443/tcp"]
        assert [d.endpoint for d in docs["AspNet Version Disclosure"].deployments] == [
            f"{HOST}:1/tcp"]
        # Port 2 was there already and keeps what it said; 3 came with its evidence.
        asp = docs["ASP.NET"]
        assert [(d.endpoint, d.version) for d in asp.deployments] == [
            (f"{HOST}:2/tcp", "4.8"), (f"{HOST}:3/tcp", "4.0")]
        assert "AspNet Version Disclosure" in asp.evidence[-1].detail
        assert asp.evidence[-1].claim.startswith("Reported ASP.NET; version 4.0.")
        assert software._pristine(asp.evidence[-1], "ASP.NET")
        again = await softwareclean.preview(s, pr.id)
        assert again["would_remove"]["deployments"] == again["would_move"]["deployments"] == 0

        assert (await softwareclean.restore(s, out["run"]))["deployments"] == 5
        docs = await _docs(s)
        assert set(docs) == set(before)
        assert {n: {d.endpoint for d in doc.deployments} for n, doc in docs.items()} == {
            n: {d["endpoint"] for d in json.loads(x)["deployments"]} for n, x in before.items()}
        assert (await softwareclean.preview(s, pr.id))["would_move"]["deployments"] == 0


async def test_a_product_stays_when_its_service_reads_differently_now():
    """What a later scan calls a service says nothing about what an earlier one
    found there, unless it is the same name."""
    async with database() as (s, pr, t, _make):
        s.add_all([Service(target_id=t.id, port=80, product="nginxgeneric, ms-httpapi"),
                   Service(target_id=t.id, port=81, product="0"),
                   Service(target_id=t.id, port=443, product="bigip, hugo")])
        await s.flush()
        ids = dict((await s.execute(select(Service.port, Service.id))).tuples().all())
        for name, port in (("nginx", 80), ("Acme Portal", 81), ("Netlify", 443),
                           ("bigip, hugo", 443), ("0", 81)):
            doc = software.Dossier(name=name)
            software.add_observation(
                doc, f"{HOST}:{port}/tcp", None, f"Service {ids[port]}", datetime.now(UTC),
                f"Stored service product: {name}\nReported version: unknown")
            _d, document = await software.revalidate(doc)
            s.add(KnownSoftware(project_id=pr.id, name=name, document=document,
                                name_key=software.name_key(name)))
        await s.commit()
        p = await softwareclean.preview(s, pr.id)
        assert {x["name"] for x in p["samples"]["software"]} == {"bigip, hugo", "0"}
        # An import removes the same two by itself, and no more.
        assert await software.prune_false_products(s, pr.id) == 2
        assert set(await _docs(s)) == {"nginx", "Acme Portal", "Netlify"}


async def test_a_label_stays_when_its_product_has_no_room(monkeypatch):
    async with database() as (s, pr, _t, _make):
        await _stale(s, pr)
        monkeypatch.setattr(software, "_OBSERVATION_LIST_CAP", 1)
        out = await softwareclean.clean(s, pr.id, by="admin")
        # Port 2 is known there and goes; port 3 has nowhere to go.
        assert (out["moved"], out["no_room"]) == (1, 1)
        docs = await _docs(s)
        assert [d.endpoint for d in docs["AspNet Version Disclosure"].deployments] == [
            f"{HOST}:1/tcp", f"{HOST}:3/tcp"]
        assert len(docs["ASP.NET"].deployments) == 1


async def test_what_has_nothing_to_remove_is_read_once(monkeypatch):
    async with database() as (s, pr, _t, _make):
        await _junk(s, pr)
        await softwareclean.clean(s, pr.id, by="admin")
        read = []
        real = software._judge
        monkeypatch.setattr(software, "_judge", lambda *a: read.append(a[0]) or real(*a))
        software._nothing.clear()
        first = await softwareclean.preview(s, pr.id)
        n = len(read)
        assert await softwareclean.preview(s, pr.id) == first and n and len(read) == n
        # A new revision is read again.
        await s.execute(update(KnownSoftware).values(revision=KnownSoftware.revision + 1))
        await s.commit()
        del read[:]
        await softwareclean.preview(s, pr.id)
        assert len(read) == n


def test_one_cleanup_at_a_time():
    with (softwareclean.alone("preview"),
          pytest.raises(softwareclean.Busy, match="preview is running"),
          softwareclean.alone("cleanup")):
        pass
    with softwareclean.alone("cleanup"):
        pass
    with (softwareclean.alone("preview"), pytest.raises(HTTPException) as refused,
          software_routes._alone("cleanup")):
        pass
    assert refused.value.status_code == 409
