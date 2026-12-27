"""The same rule on the same line of two files: one finding or two, and it stays so."""
import asyncio
import json
import os
import re
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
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

            async def run(argv, _stdin, **_kw):
                """opengrep: `rule` on every line that has `eval(...)`."""
                got = []
                for name in sorted(os.listdir(argv[-1])):
                    with open(os.path.join(argv[-1], name), "rb") as fh:
                        body = fh.read()
                    got += [{"check_id": "x.rule", "path": name,
                             "start": {"line": body[:m.start()].count(b"\n") + 1,
                                       "offset": m.start()},
                             "end": {"offset": m.end()},
                             "extra": {"message": "Dynamic code"}}
                            for m in re.finditer(rb"eval\([^)]*\)", body)]
                return 0, json.dumps({"results": got}), ""

            monkeypatch.setattr(assetscan, "_run", run)
            monkeypatch.setattr(assetscan, "rules_for", lambda _p: ["x"])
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
    f.scanned_at = datetime.now(UTC)
    await assetwork._file_vuln(db.s, db.t.id, hit, asset.url, asset.id)
    v = (await rows(db))[-1]
    v.triage, v.triage_note = "true_positive", "Checked by hand"
    db.s.add(Poc(target_id=db.t.id, vuln_id=v.id, title="Proof"))
    await db.s.commit()
    return v.id


def also(v):
    return re.findall(r"^- (\S+)", v.description, re.M)


async def test_different_code_is_two_findings_however_often_it_is_read(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        b, fb = await add(db, "b.js")
        assert await rescan(db) == 2
        assert [(v.asset_id, v.file_path) for v in await rows(db)] == [
            (a.id, "a.js"), (b.id, "b.js")]
        assert await rescan(db, fa, fb) == 0
        # The next release, other code in the same file.
        await add(db, "a.js?v=2", "eval('new release')")
        assert await rescan(db) == 0
        assert [also(v) for v in await rows(db)] == [[], []]


async def test_the_same_code_is_one_finding_that_lists_its_files(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js", "eval('lib', x)")
        _b, fb = await add(db, "b.js", 'eval( "lib",x );')
        _c, fc = await add(db, "c.js", "eval('lib', x); eval('own')")
        assert await rescan(db) == 1
        for files in ((), (fb,), (fc, fa), (fa, fb, fc)):
            assert await rescan(db, *files) == 0
            v, = await rows(db)
            # The evidence stays with the first and does not follow the latest.
            assert (v.asset_id, v.file_path, v.title) == (a.id, "a.js", "x.rule in a.js")
            assert also(v) == ["b.js", "c.js"] and "different code" not in v.description
            assert v.description.startswith("Dynamic code\n\nAlso in:\n")
            assert v.description.endswith(f"\n\n{JS}a.js\n\nFile: a.js:1")
        # Fixed in one, then in the one that the evidence was about.
        fb.body = fa.body = "ok()"
        assert await rescan(db, fb, fc) == 0
        assert also((await rows(db))[0]) == ["c.js"]
        assert await rescan(db, fa, fc) == 0
        v, = await rows(db)
        assert (v.file_path, v.title, also(v)) == ("c.js", "x.rule in c.js", [])


async def test_one_line_of_a_bundle_is_one_finding(monkeypatch):
    async with database(monkeypatch) as db:
        await add(db, "a.js", "eval('1');eval('2');eval('3')")
        await add(db, "b.js", "eval('4');eval('3')")
        assert await rescan(db) == 1
        assert also((await rows(db))[0]) == ["b.js"]


async def test_an_old_finding_keeps_its_row_and_its_file(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        b, fb = await add(db, "b.js", "eval('lib')")
        _c, fc = await add(db, "c.js", "eval( 'lib' )")
        vid = await old_finding(db, b, fb)
        shared = (await rows(db))[0].external_id
        await db.s.execute(text("DELETE FROM finding_files"))
        # Its own file is not read: the others are compared with what we hold of it.
        assert await rescan(db, fa, fc) == 1
        kept, new = await rows(db)
        assert (kept.id, kept.asset_id, kept.triage, kept.triage_note, kept.external_id) == (
            vid, b.id, "true_positive", "Checked by hand", shared)
        assert also(kept) == ["c.js"]
        assert (new.asset_id, new.triage) == (a.id, "needs_investigating")
        assert (await db.s.scalar(select(Poc.vuln_id))) == vid
        assert await rescan(db, fa, fb, fc) == 0
        assert [v.id for v in await rows(db)] == [vid, new.id]


async def test_an_old_finding_that_only_says_it_in_words(monkeypatch):
    """From before `file_path` and `asset_id` were columns."""
    async with database(monkeypatch) as db:
        _a, fa = await add(db, "a.js")
        b, fb = await add(db, "b.js")
        vid = await old_finding(db, b, fb)
        await db.s.execute(text("DELETE FROM finding_files"))
        v = await db.s.get(Vuln, vid)
        v.file_path = v.asset_id = None
        assert await rescan(db, fa) == 1
        assert await rescan(db, fb) == 0
        v = (await rows(db))[0]
        assert (v.id, v.asset_id) == (vid, b.id)


async def test_an_old_finding_whose_file_is_gone_goes_to_the_next(monkeypatch):
    async with database(monkeypatch) as db:
        b, fb = await add(db, "b.js")
        vid = await old_finding(db, b, fb)
        await db.s.delete(b)
        await db.s.commit()
        await add(db, "a.js")
        assert await rescan(db) == 0
        v, = await rows(db)
        assert (v.id, v.file_path) == (vid, "a.js")


async def test_the_number_of_new_findings_is_bounded(monkeypatch):
    async with database(monkeypatch) as db:
        files = [await add(db, f"part{c}.js") for c in "abcdefgh"]
        vid = await old_finding(db, *files[5])
        await db.s.execute(text("DELETE FROM finding_files"))
        assert await rescan(db, *(f for _a, f in files)) == 3
        for _a, f in [*files[::-1], *files]:
            assert await rescan(db, f) == 0
        got = await rows(db)
        assert len(got) == 4 and got[0].id == vid
        # None is lost: those without a finding of their own are listed apart.
        assert "Also in, where the rule matched different code:" in got[0].description
        assert sorted([v.file_path for v in got] + also(got[0])) == [f.path for _a, f in files]


@pytest.mark.parametrize("limit", ["MORE_PER_DAY", "MORE_PER_TARGET"])
async def test_the_limits_for_a_target(monkeypatch, limit):
    monkeypatch.setattr(fileidentity, limit, 2)
    async with database(monkeypatch) as db:
        # Three lines, each with other code in each of three files: six more.
        for c in "abc":
            await add(db, f"part{c}.js", "\n".join(f"eval('{c}{n}')" for n in range(3)))
        assert await rescan(db) == 3 + 2
        for v in await rows(db):
            v.first_seen_at = datetime.now(UTC) - timedelta(days=2)
        await add(db, "partd.js", "eval('d')")
        assert await rescan(db) == (1 if limit == "MORE_PER_DAY" else 0)


async def test_no_room_does_not_hide_a_file_on_a_dismissed_finding(monkeypatch):
    monkeypatch.setattr(fileidentity, "MORE_PER_HIT", 1)
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        await add(db, "b.js")
        assert await rescan(db) == 2
        (await rows(db))[0].triage = "false_positive"
        await add(db, "c.js")
        assert await rescan(db) == 0
        assert [also(v) for v in await rows(db)] == [[], ["c.js"]]


async def test_a_suppressed_finding_is_not_filed_again(monkeypatch):
    async with database(monkeypatch) as db:
        a, fa = await add(db, "a.js")
        await rescan(db)
        v, = await rows(db)
        v.validation_state = holding.FALSE_POSITIVE
        await add(db, "copy.js", fa.body)
        assert await rescan(db, fa) == 0
        got, = await rows(db)
        assert (got.id, got.validation_state) == (v.id, holding.FALSE_POSITIVE)


async def test_a_long_list_is_cut_and_the_place_is_not(monkeypatch):
    monkeypatch.setattr(fileidentity, "FILES_KEPT", 60)
    async with database(monkeypatch) as db:
        for n in range(70):
            await add(db, f"{'long' * 10}{n}/app.js", "eval('lib')")
        while (await assetwork.scan_project(db.s, db.pr.id)).scanned:
            pass
        v, = await rows(db)
        assert re.search(r"^- and \d+ more$", v.description, re.M)
        assert "\n\nFile: " in v.description and len(v.description) < 4000
        assert await db.s.scalar(text("SELECT count(*) FROM finding_files")) == 60


async def test_new_findings_wait_in_the_paced_queues(monkeypatch):
    monkeypatch.setattr(holding, "model_ready", lambda *_a: True)
    async with database(monkeypatch) as db:
        for c in "abc":
            await add(db, f"{c}.js")
        assert await rescan(db) == 3
        # Marked for the worker that takes one at a time; nothing is started.
        assert all(v.ai_triage_queued_at and not v.ai_triage_attempts for v in await rows(db))
        assert not await db.s.scalar(text("SELECT count(*) FROM agent_tasks"))


async def test_without_a_file_the_id_is_the_scanners(monkeypatch):
    """A repository's findings have ids of their own (app/repos/scans.py)."""
    async with database(monkeypatch) as db:
        hit = assetscan.parse_opengrep(HIT, "")[0]
        v, new = await assetwork.file_finding(
            db.s, db.t.id, assetwork._reseat(hit, "src/a.ts"), "https://git.acme.example/a")
        assert new and v.external_id == f"opengrep:{hit.fingerprint}"
        assert not await db.s.scalar(text("SELECT count(*) FROM finding_files"))


async def test_pages(monkeypatch):
    async with database(monkeypatch) as db:
        hit = assetscan.parse_opengrep(HIT, "")[0]
        for path, code, new in (("/item/1", "a", True), ("/item/2?q=x", "b", False),
                                ("/about", "c", True), ("/help", "c", False),
                                ("/item/1", "a", False)):
            url = f"https://{HOST}{path}"
            assert await assetwork._file_vuln(
                db.s, db.t.id, replace(assetwork._reseat(hit, url), matched=(code,)), url,
                key=page_key(url)) is new, path
        assert also((await rows(db))[1]) == [f"https://{HOST}/help"]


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
