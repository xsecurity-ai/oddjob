"""Two lookup results for one name, at once, store each record once."""
import asyncio
import json
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import dnsrecords
from app.db import DATABASE_URL, engine
from app.models import Base, DnsRecord, Project, Target

HOSTS = ("a.acme.example", "b.acme.example")
OUTPUT = json.dumps([{"query": h, "a": ["192.0.2.1"]} for h in HOSTS])
# The same answer with the hosts the other way round: must not deadlock.
REVERSED = json.dumps([{"query": h, "a": ["192.0.2.1"]} for h in reversed(HOSTS)])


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
            s.add_all([Target(project_id=pr.id, host=h) for h in HOSTS])
            await s.commit()
        async with make() as one, make() as two:
            assert await dnsrecords.store(one, pr.id, OUTPUT) == 2
            other = asyncio.create_task(dnsrecords.store(two, pr.id, REVERSED))
            await asyncio.sleep(0.3)             # blocked on the first one's rows
            await one.commit()
            assert await other == 2
            await two.commit()
        async with make() as s:
            tid = await s.scalar(select(Target.id).where(Target.host == HOSTS[0]))
            twice = [{"type": "A", "value": "192.0.2.9", "ttl": t} for t in (300, None)]
            await dnsrecords.store(s, pr.id, json.dumps(
                [{"query": HOSTS[0], "records": twice}]))
            assert await s.scalar(select(DnsRecord.ttl).where(
                DnsRecord.target_id == tid, DnsRecord.value == "192.0.2.9")) == 300
        async with make() as s:
            assert await s.scalar(select(func.count()).select_from(DnsRecord)) == 2
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))


async def test_one_global_write_order(monkeypatch):
    written = []
    real = dnsrecords.insert

    class Recorder:
        def __init__(self, model):
            self.stmt = real(model)

        def values(self, rows):
            written.append([(r["target_id"], r["value"]) for r in rows])
            return self.stmt.values(rows)

    class Session:
        def __init__(self):
            self.ids = iter((2, 1))              # hosts arrive high id first

        async def execute(self, stmt):
            if getattr(stmt, "is_select", False):
                tid = next(self.ids)
                return SimpleNamespace(scalars=lambda: SimpleNamespace(first=lambda: tid))

    monkeypatch.setattr(dnsrecords, "insert", Recorder)
    await dnsrecords.store(Session(), 1, REVERSED)
    assert written == [[(1, "192.0.2.1"), (2, "192.0.2.1")]]
