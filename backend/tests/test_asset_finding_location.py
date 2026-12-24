"""Title, URL, file and line of an asset finding name the same file (#58)."""
import asyncio
import os
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import assetscan, assetwork
from app.db import DATABASE_URL, engine
from app.models import Base, Project, Target, Vuln, WebAsset, WebAssetFile


def _seen(path, line):
    return assetscan.Finding(
        scanner="detect-secrets", rule="Box", title=f"Box in {path}",
        severity="high", path=path, line=line, detail="x", fingerprint="fixture-58")


async def test_a_later_sighting_moves_every_part_of_the_location():
    schema = "loc_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make() as s:
            pr = Project(code="LOC", name="Loc")
            s.add(pr)
            await s.flush()
            tg = Target(project_id=pr.id, host="app.acme.example")
            s.add(tg)
            await s.flush()
            url = "https://app.acme.example/"
            await assetwork._file_vuln(s, tg.id, _seen("a.js", 3), url + "a.js")
            v = (await s.execute(select(Vuln))).scalar_one()
            v.file_path = None                    # a row from before the column
            await assetwork._file_vuln(s, tg.id, _seen("b.js", 9), url + "b.js")
            assert (v.title, v.file_path, v.line_number) == ("Box in b.js", "b.js", 9)
            assert f"{url}b.js\n\nFile: b.js:9" in v.description
            odd = "src/log in handler.js"
            await assetwork._file_vuln(s, tg.id, _seen(odd, 2), url + "h.js")
            assert v.title == f"Box in {odd}"
            long = "m/" + "x" * 1200 + ".js"
            await assetwork._file_vuln(s, tg.id, assetwork._reseat(_seen("t", 4), long), url)
            assert v.title == f"Box in {long}"[:1000]
            # Already diverged before this change: the title's file is held.
            asset = WebAsset(project_id=pr.id, url=url + "a.js", host=tg.host,
                             name="a")
            s.add(asset)
            await s.flush()
            s.add(WebAssetFile(asset_id=asset.id, project_id=pr.id, origin="served",
                               path="a.js", body="x", sha256="0" * 64, bytes=1))
            v.title, v.file_path = "Box in a.js", None
            await s.flush()
            await assetwork._file_vuln(s, tg.id, _seen(odd, 2), url + "h.js")
            assert v.title == f"Box in {odd}"
            # The same, where the path is longer than the title can hold.
            s.add(WebAssetFile(asset_id=asset.id, project_id=pr.id, origin="served",
                               path=long, body="x", sha256="1" * 64, bytes=1))
            v.title, v.file_path = f"Box in {long}"[:1000], None
            await s.flush()
            await assetwork._file_vuln(s, tg.id, _seen(odd, 2), url + "h.js")
            assert v.title == f"Box in {odd}"
            v.title = f"Box in {odd} (test credential)"
            await assetwork._file_vuln(s, tg.id, _seen("c.js", 1), url + "c.js")
            assert v.title.endswith("(test credential)") and v.file_path == "c.js"
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await asyncio.sleep(0)
