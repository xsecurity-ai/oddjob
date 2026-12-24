"""Two lookup results for one name, at once, store each record once."""
import asyncio
import json
import os
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import dnsrecords
from app.db import DATABASE_URL, engine
from app.models import Base, DnsRecord, Project, Target

OUTPUT = json.dumps([{"query": "a.acme.example", "a": ["192.0.2.1", "192.0.2.2"]}])


async def test_concurrent_store():
    schema = "dnsrace_" + uuid4().hex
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
            pr = Project(code="DNS", name="Dns")
            s.add(pr)
            await s.flush()
            s.add(Target(project_id=pr.id, host="a.acme.example"))
            await s.commit()
        async with make() as one, make() as two:
            assert await dnsrecords.store(one, pr.id, OUTPUT) == 2
            other = asyncio.create_task(dnsrecords.store(two, pr.id, OUTPUT))
            await asyncio.sleep(0.3)             # blocked on the first one's rows
            await one.commit()
            assert await other == 2
            await two.commit()
        async with make() as s:
            assert await s.scalar(select(func.count()).select_from(DnsRecord)) == 2
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
