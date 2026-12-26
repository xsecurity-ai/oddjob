"""Two files with the same opengrep hit are two findings, and stay the same two."""
import asyncio
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import assetfetch, assetscan, assetwork, fileidentity, holding
from app.db import DATABASE_URL, engine
from app.fileidentity import file_key, page_key
from app.models import Base, Poc, Project, ProjectScope, Target, Vuln, WebAsset, WebAssetFile

HOST = "app.acme.example"
JS = f"https://{HOST}/js/"
HIT = '{"results": [{"check_id": "x.rule", "start": {"line": 1}, "path": "p"}]}'


@pytest.mark.parametrize("a,b", [
    ("main.a1b2c3d4.js", "main.99887766.js"),
    ("index-BkD3f9Qa.js", "index-DxKqWzPb.js"),
    ("app.js?v=1", "app.js?v=2"),
    ("app-2.1.0.min.js", "app-2.2.0.min.js"),
    ("3f2a9c1b/app.js", "0011aabb/app.js"),
    ("12.a1b2c3d4.chunk.js", "12.00000000.chunk.js"),
])
def test_a_release_does_not_change_the_file(a, b):
    assert file_key(JS + a) == file_key(JS + b)


@pytest.mark.parametrize("a,b", [
    ("main.a1b2c3d4.js", "login.a1b2c3d4.js"),
    ("chunk-a1b2c3d4.js", "chunk-99887766.js"),       # nothing else tells them apart
    ("a1b2c3d4.js", "99887766.js"),
    ("load.php?f=a.js", "load.php?f=b.js"),
    ("accountSettings.js", "accountHistory.js"),
    ("app-bootstrap4.js", "app-bootstrap5.js"),
    ("app-k8sconfig.js", "app-k8srouter.js"),
    ("a/app.js", "b/app.js"),
])
def test_different_files_stay_different(a, b):
    assert file_key(JS + a) != file_key(JS + b)


def test_sources_and_pages():
    a, b = JS + "main.a1b2c3d4.js", JS + "admin.99887766.js"
    assert file_key(a, "source", "src/util.ts") == file_key(b, "source", "src/util.ts")
    assert file_key(a, "source", "src/util.ts") != file_key(a, "source", "src/login.ts")
    assert file_key(a, "beautified", "main.pretty.js") == file_key(a, "raw", "main.js")
    assert page_key(f"https://{HOST}/item/7?x=1") == page_key(f"http://{HOST}/item/8")
    assert page_key(f"https://{HOST}/a") != page_key(f"https://{HOST}/b")


@asynccontextmanager
async def database(monkeypatch):
    schema = "fileid_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with async_sessionmaker(isolated, expire_on_commit=False)() as s:
            pr = Project(code="FID", name="File identity")
            s.add(pr)
            await s.flush()
            t = Target(project_id=pr.id, host=HOST)
            s.add_all([t, ProjectScope(project_id=pr.id, kind="fqdn", value=HOST,
                                       included=True)])
            await s.commit()

            async def scan_batch(items):
                """opengrep: one hit per file, `rule` on line 1."""
                return {i: [assetwork._reseat(assetscan.parse_opengrep(HIT, "")[0], path)]
                        for i, path, _b in items}, True

            monkeypatch.setattr(assetwork, "scan_batch", scan_batch)
            monkeypatch.setattr(assetscan, "available", lambda: {"opengrep": True})
            yield SimpleNamespace(s=s, pr=pr, t=t)
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await asyncio.sleep(0)


async def add(db, name, body=None):
    body = body or f"eval({name!r})"
    a = WebAsset(project_id=db.pr.id, url=JS + name, host=HOST, target_id=db.t.id,
                 first_page=f"https://{HOST}/", fetched_at=datetime.now(UTC))
    db.s.add(a)
    await db.s.flush()
    f = WebAssetFile(asset_id=a.id, project_id=db.pr.id, origin="raw",
                     path=name.partition("?")[0], body=body, bytes=len(body),
                     sha256=assetfetch.digest(body)[0])
    db.s.add(f)
    await db.s.commit()
    return a, f


async def rescan(db, *files):
    for f in files:
        f.scanned_at = None
    await db.s.commit()
    return (await assetwork.scan_project(db.s, db.pr.id)).findings


async def rows(db):
    return (await db.s.execute(select(Vuln).order_by(Vuln.id)
                               .execution_options(populate_existing=True, **holding.SEE))).scalars().all()


async def old_finding(db, asset, f):
    """As 0.18.0 stored it: no file in the id."""
    hit = assetwork._reseat(assetscan.parse_opengrep(HIT, "")[0], f.path)
    await assetwork._file_vuln(db.s, db.t.id, hit, asset.url, asset.id)
    v = (await rows(db))[-1]
    v.triage, v.triage_note = "true_positive", "Checked by hand"
    db.s.add(Poc(target_id=db.t.id, vuln_id=v.id, title="Proof"))
    await db.s.commit()
    return v.id


async def test_two_files_are_two_findings_however_often_they_are_read(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        b, fb = await add(db, "b.js")
        assert await rescan(db) == 2
        assert [(v.asset_id, v.file_path) for v in await rows(db)] == [
            (a.id, "a.js"), (b.id, "b.js")]
        assert await rescan(db, fa, fb) == 0
        # The next release, by hashless name, and a copy under another name.
        _c, _fc = await add(db, "a.js?v=2", "eval('new release')")
        _d, _fd = await add(db, "copy-of-b.js", fb.body)
        assert await rescan(db) == 0
        assert len(await rows(db)) == 2


async def test_an_old_finding_goes_to_the_file_it_describes(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        b, fb = await add(db, "b.js")
        vid = await old_finding(db, b, fb)
        # The other file is read first, and does not take it.
        assert await rescan(db, fa) == 1
        kept, new = await rows(db)
        assert (kept.id, kept.asset_id, kept.triage, kept.triage_note) == (
            vid, b.id, "true_positive", "Checked by hand")
        assert (new.asset_id, new.triage) == (a.id, "needs_investigating")
        assert (await db.s.scalar(select(Poc.vuln_id))) == vid
        assert await rescan(db, fa, fb) == 0
        assert [v.id for v in await rows(db)] == [vid, new.id]
        assert all(v.external_id.count(":") == 2 for v in await rows(db))


async def test_an_old_finding_that_only_says_it_in_words(monkeypatch):
    """From before `file_path` and `asset_id` were columns."""
    async with database(monkeypatch) as db:
        _a, fa = await add(db, "a.js")
        b, fb = await add(db, "b.js")
        vid = await old_finding(db, b, fb)
        v = await db.s.get(Vuln, vid)
        v.file_path = v.asset_id = None
        assert await rescan(db, fa, fb) == 1
        v = (await rows(db))[0]
        assert (v.id, v.asset_id) == (vid, b.id)


async def test_an_old_finding_whose_file_is_gone_goes_to_the_first(monkeypatch):
    async with database(monkeypatch) as db:
        b, fb = await add(db, "b.js")
        vid = await old_finding(db, b, fb)
        await db.s.delete(b)
        await db.s.commit()
        await add(db, "a.js")
        assert await rescan(db) == 0
        assert [v.id for v in await rows(db)] == [vid]


async def test_the_number_of_new_findings_is_bounded(monkeypatch):
    monkeypatch.setattr(fileidentity, "FILES_PER_HIT", 3)
    async with database(monkeypatch) as db:
        files = [await add(db, f"part{chr(97 + i)}.js") for i in range(8)]
        vid = await old_finding(db, *files[5])
        await rescan(db, *(f for _a, f in files))
        got = await rows(db)
        assert len(got) == 4 and got[0].id == vid and got[0].triage == "true_positive"
        assert await rescan(db, *(f for _a, f in files)) == 0
        assert len(await rows(db)) == 4

    monkeypatch.setattr(fileidentity, "EXTRA_PER_TARGET", 1)
    async with database(monkeypatch) as db:
        files = [await add(db, f"part{chr(97 + i)}.js") for i in range(5)]
        await rescan(db)
        await rescan(db, *(f for _a, f in files))
        assert len(await rows(db)) == 3             # one, one extra, one shared
        # Nor one at a time, whichever file the shared one describes by now.
        for _a, f in files[::-1] + files:
            assert await rescan(db, f) == 0
        assert len(await rows(db)) == 3


async def test_a_suppressed_finding_is_not_filed_again(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        vid = await old_finding(db, a, fa)
        v = await db.s.get(Vuln, vid)
        v.validation_state = holding.FALSE_POSITIVE
        assert await rescan(db, fa) == 0
        _c, _fc = await add(db, "copy.js", fa.body)
        assert await rescan(db, fa) == 0
        got, = await rows(db)
        assert (got.id, got.validation_state) == (vid, holding.FALSE_POSITIVE)
        assert got.external_id.count(":") == 2


async def test_pages(monkeypatch):
    async with database(monkeypatch) as db:
        hit = assetscan.parse_opengrep(HIT, "")[0]
        for path, new in (("/item/1", True), ("/item/2?q=x", False), ("/about", True),
                          ("/item/1", False)):
            url = f"https://{HOST}{path}"
            assert await assetwork._file_vuln(
                db.s, db.t.id, assetwork._reseat(hit, url), url,
                key=page_key(url)) is new, path


async def test_a_credential_is_one_finding_in_two_files(monkeypatch):
    raw = '{"DetectorName": "Example", "Raw": "%s", "SourceMetadata": {"Data": ' \
          '{"Filesystem": {"file": "/tmp/%s", "line": 3}}}}'
    one, two = (assetscan.parse_trufflehog(raw % ("placeholder", p))[0] for p in "ab")
    assert one.fingerprint == two.fingerprint
    # Without the value, not the temporary path either, but which file it was.
    one, two = (assetscan.parse_trufflehog(raw % ("", p))[0] for p in "ab")
    assert one.fingerprint == two.fingerprint
    async with database(monkeypatch) as db:
        for name, new in (("a.js", True), ("b.js", True), ("a.js", False)):
            assert await assetwork._file_vuln(
                db.s, db.t.id, assetwork._reseat(one, name), JS + name,
                key=file_key(JS + name)) is new
