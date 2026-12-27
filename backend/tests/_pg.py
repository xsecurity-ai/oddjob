"""Postgres plumbing shared by runtests.py and the suites. Not a suite.

The suites run against the same engine production does, so a suite that
needs to reach into its database does it here rather than through a
driver of its own:

    from _pg import connect
    with connect() as con:
        con.execute("UPDATE ... WHERE id = %s", (1,))

`connect()` opens the database the runner created for this suite --
ODDJOB_DATABASE_URL, which runtests.py sets to a database it has just
CREATEd and nothing else.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit, urlunsplit

import psycopg


def sync_url(url: str | None = None) -> str:
    """A libpq URL (`postgresql://`) for any of the forms the app accepts."""
    url = url or os.environ["ODDJOB_DATABASE_URL"]
    return re.sub(r"^postgres(ql)?(\+\w+)?://", "postgresql://", url)


def sa_url(url: str | None = None) -> str:
    """The same database as a synchronous SQLAlchemy URL (psycopg 3)."""
    return "postgresql+psycopg://" + sync_url(url).split("://", 1)[1]


def connect(url: str | None = None, autocommit: bool = True) -> psycopg.Connection:
    """A connection to the suite's database.

    Autocommit by default: a suite poking a row in so the server can
    see it wants that row visible at once, not when a `with` block it
    forgot about finally closes.
    """
    return psycopg.connect(sync_url(url), autocommit=autocommit)


def with_database(admin_url: str, name: str) -> str:
    """`admin_url`, pointing at database `name` instead."""
    p = urlsplit(sync_url(admin_url))
    return urlunsplit((p.scheme, p.netloc, "/" + name, p.query, ""))


_NAME = re.compile(r"^oddjob_test_[a-z0-9_]+$")


def create_database(admin_url: str, name: str, template: str | None = None) -> str:
    """CREATE DATABASE `name` on the admin server -> its URL.

    With `template`, a copy of that test database instead of an empty one.

    CREATE, never CREATE-if-missing: it fails if the name is taken, so
    the URL this returns always names a database made a moment ago. That, and the fixed prefix, is what keeps a suite off any
    database it did not make.
    """
    for n in (name, template or name):
        if not _NAME.match(n):
            raise ValueError(f"refusing to create {name!r} from {template!r}: "
                             f"test databases are named oddjob_test_*")
    with psycopg.connect(sync_url(admin_url), autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{name}"'
                  + (f' TEMPLATE "{template}"' if template else ""))
    return with_database(admin_url, name)


def drop_database(admin_url: str, name: str) -> None:
    """DROP a test database, and only a test database."""
    if not _NAME.match(name):
        raise ValueError(f"refusing to drop {name!r}: not a test database")
    with psycopg.connect(sync_url(admin_url), autocommit=True) as c:
        # FORCE: a server that did not shut down cleanly can still hold
        # a connection, and a leftover database is how the next run's
        # CREATE fails.
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


async def emptied_engine():
    """An async engine on the suite's database with every table emptied.

    For a suite that asserts on exact rows and ids without a server's
    help: what an in-memory database used to give it, on the real
    schema `alembic upgrade head` built. RESTART IDENTITY, so the first
    row in each table is id 1 again.
    """
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.models import Base
    eng = create_async_engine(
        "postgresql+asyncpg://" + sync_url().split("://", 1)[1])
    names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    async with eng.begin() as c:
        await c.exec_driver_sql(f"TRUNCATE {names} RESTART IDENTITY CASCADE")
    return eng
