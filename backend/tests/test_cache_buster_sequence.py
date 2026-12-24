"""An unversioned row remembers that its query version was rejected (#53)."""
import asyncio
import os
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import software
from app.db import DATABASE_URL, engine
from app.models import Base, KnownSoftware, Project, WebAsset
from app.routers.scans import _assets

PAGE = "https://www.acme.example/"


def _asset(name, version):
    return SimpleNamespace(url=f"{PAGE}{name}.js?v=9.9", name=name, version=version,
                           page=PAGE, kind="script", sha256=None, bytes=None,
                           content_type=None, status_code=None, body=None)


async def test_full_then_partial_crawl():
    schema = "buster_" + uuid4().hex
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
            pr = Project(code="BUST", name="Bust")
            s.add(pr)
            await s.flush()
            doc = software.Dossier(name="alpha")
            software.add_observation(doc, f"{PAGE}alpha.js?v=9.9", "9.9", "Web asset 1",
                                     datetime.now(UTC), "seen")
            _d, document = await software.revalidate(doc)
            s.add(KnownSoftware(project_id=pr.id, name="alpha", name_key="alpha",
                                document=document))
            await s.flush()
            for crawl in ([_asset("alpha", None)],
                          [_asset("alpha", "9.9"), _asset("beta", "9.9")],
                          [_asset("alpha", "9.9")]):
                await _assets(s, pr, SimpleNamespace(assets=crawl), None)
            got = dict((await s.execute(select(WebAsset.name, WebAsset.version))).all())
            assert got == {"alpha": "", "beta": ""}
            stored = await software.parse_dossier(
                await s.scalar(select(KnownSoftware.document)))
            assert [d.version for d in stored.deployments] == ["Unknown"]
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await asyncio.sleep(0)
