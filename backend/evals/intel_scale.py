"""Opt-in production-module search benchmark on a runner-created test DB.

    cd backend && ODDJOB_INTEL_BENCHMARK=1 .venv/bin/python runtests.py inteltest

The integration suite calls this after its functional checks. Do not use real
engagement data. The synthetic pages are written directly, because the measured
operation is search, not editorial transactions or revision creation.
"""
from __future__ import annotations

import json
import os
import statistics
import time
from urllib.parse import urlsplit

from sqlalchemy import event, insert, select, text


async def measure() -> dict:
    url = os.environ.get("ODDJOB_DATABASE_URL", "")
    if not urlsplit(url).path.startswith("/oddjob_test_") or not os.environ.get("ODDJOB_TEST_BASE"):
        raise RuntimeError("intel benchmark requires a runner-created test database")
    from app import intel
    from app.db import SessionLocal, engine
    from app.models import IntelFile, Project, Target, User

    corpus_size = 100_000
    hosts = 1_000
    result = {"files": corpus_size, "targets": hosts, "queries": {}}
    async with SessionLocal() as session:
        project = await session.scalar(select(Project).where(Project.code == "IACME"))
        user = await session.scalar(select(User).where(User.username == "writer"))
        targets = [Target(project_id=project.id, host=f"scale-{n:04}.acme.example")
                   for n in range(hosts)]
        session.add_all(targets)
        await session.flush()
        for start in range(0, corpus_size, 2_000):
            batch = []
            for n in range(start, min(start + 2_000, corpus_size)):
                topic = n // hosts
                marker = " /sso/scale-callback CVE-2026-99999" if n % 7919 == 0 else ""
                body = (f"# Surface {n}\nAuthenticated route and inventory observation {n}.\n"
                        f"Node {n % hosts} reported topic {topic}.{marker}\n"
                        "No privilege-boundary replay was performed.\n" * 3)
                batch.append({"target_id": targets[n % hosts].id, "path": f"surface/{topic}.md",
                              "body": body, "revision": 1, "updated_by": "benchmark",
                              "source": "ui"})
            await session.execute(insert(IntelFile), batch)
        await session.commit()
        await session.execute(text("ANALYZE intel_files"))
        await session.execute(text("ANALYZE targets"))
        await session.commit()
        ctx = await intel.access(session, user, project=project)
        for label, params in (
            ("rare_literal", {"pattern": "/sso/scale-callback", "files_only": True}),
            ("rare_context", {"pattern": "CVE-2026-99999", "context": 1}),
            ("common_first_page", {"pattern": "inventory observation", "files_only": True}),
        ):
            statements = []

            def capture(_conn, _cursor, statement, parameters, _context, _executemany,
                        captured=statements):
                if "intel_files" in statement and statement.lstrip().upper().startswith("SELECT"):
                    captured.append((statement, parameters))

            event.listen(engine.sync_engine, "before_cursor_execute", capture)
            try:
                warm = await intel.grep(session, ctx, **params)
            finally:
                event.remove(engine.sync_engine, "before_cursor_execute", capture)
            durations = []
            for _ in range(12):
                start = time.perf_counter()
                await intel.grep(session, ctx, **params)
                durations.append((time.perf_counter() - start) * 1000)
            plans = []
            for statement, parameters in statements[:3]:
                conn = await session.connection()
                rows = await conn.exec_driver_sql("EXPLAIN (ANALYZE, BUFFERS) " + statement,
                                                  parameters)
                plans.append("\n".join(str(row[0]) for row in rows))
            result["queries"][label] = {
                "p50_ms": round(statistics.median(durations), 2),
                "p95_ms": round(statistics.quantiles(durations, n=20, method="inclusive")[18], 2),
                "items": len(warm["items"]), "bytes": len(json.dumps(warm).encode()),
                "plans": plans,
            }
    return result
