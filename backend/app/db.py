"""Async engine and session plumbing. PostgreSQL only.

SQLite was supported until the data outgrew it: one writer at a time,
VARCHAR lengths ignored, NUL bytes stored in text, naive timestamps. All
of those differences were bugs waiting for the first real deployment, so
there is now one engine and the tests run on it too.
"""
from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

from alembic.util import CommandError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .models import Base

#: Shown, verbatim, when there is no usable database URL. One message, and
#: it says how to get a database rather than only that there is none.
_HOW = (
    "Oddjob needs PostgreSQL. Start the one in the compose file and point\n"
    "ODDJOB_DATABASE_URL at it:\n"
    "\n"
    "  cp .env.example .env          # set POSTGRES_PASSWORD\n"
    "  docker compose up -d db       # listens on 127.0.0.1:5433\n"
    "  export ODDJOB_DATABASE_URL=postgresql://oddjob:<password>@127.0.0.1:5433/oddjob\n"
)


def _resolve(raw: str) -> str:
    """-> the async SQLAlchemy URL, or exit with the reason.

    SystemExit rather than an exception: this is a configuration error at
    startup, and a forty-line traceback around one sentence is how the
    sentence gets missed.
    """
    url = (raw or "").strip()
    if not url:
        raise SystemExit("ODDJOB_DATABASE_URL is not set.\n\n" + _HOW)
    # Accept the plain forms people paste and route them to the async driver.
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            url = "postgresql+asyncpg://" + url[len(prefix):]
            break
    if not url.startswith("postgresql+"):
        scheme = url.split("://", 1)[0] if "://" in url else url[:20]
        raise SystemExit(
            f"ODDJOB_DATABASE_URL is a {scheme!r} URL; only PostgreSQL is "
            f"supported (SQLite support was removed).\n\n" + _HOW)
    return url


# It has to come from the ENVIRONMENT and not from Site Config, and the
# reason is structural: the settings table lives in the database, so a
# connection string stored there could not be read until after the
# connection it describes is already open. Site Config can hold, mask,
# test and migrate to a DSN — but the switch itself is a startup decision.
DATABASE_URL = _resolve(os.environ.get("ODDJOB_DATABASE_URL", ""))


#: Safe to print or serve: the password is never in it.
def display_url() -> str:
    from .dsn import mask
    return mask(DATABASE_URL)


def _idle_in_tx_timeout_ms() -> int:
    """`idle_in_transaction_session_timeout` for the app's connections, in ms.

    ODDJOB_IDLE_IN_TX_TIMEOUT_S, default 300; 0 (or a negative number)
    turns it off. Anything that does not parse is the default, not an
    error: a typo here should not stop the server starting.
    """
    raw = os.environ.get("ODDJOB_IDLE_IN_TX_TIMEOUT_S", "").strip()
    try:
        secs = float(raw) if raw else 300.0
    except ValueError:
        secs = 300.0
    return max(0, int(secs * 1000))


def connect_args() -> dict:
    """asyncpg connect arguments for every connection the app opens.

    The guard rail for one bug class, which has now shipped four times
    (#490 a subprocess, #494 websockets, #503 an import, #510 the SSE
    stream): a request or worker opens a transaction -- often just by
    reading, since the session autobegins -- and then awaits something
    slow while still holding it. The connection sits `idle in
    transaction`, which pins the database's xmin horizon (autovacuum
    reclaims nothing ANYWHERE while it is open), holds AccessShare locks
    that make the next image's `alembic upgrade head` queue behind a
    browser tab, and keeps one pooled connection out of the pool.

    Nothing about that is visible from the app. With this set, Postgres
    ends such a session after the timeout and the leak becomes an error
    in the log ("terminating connection due to idle-in-transaction
    timeout") instead of a slow bloat nobody can attribute. pre_ping
    replaces the dead connection on its next checkout.

    Legitimate long transactions are not affected: a migration or a bulk
    import is ACTIVE while it works, and the clock only runs while the
    session is idle between statements. Migrations run from the CLI
    (the image's entrypoint) build their own engine in alembic/env.py and
    do not get this setting at all.
    """
    ms = _idle_in_tx_timeout_ms()
    if not ms:
        return {}
    return {"server_settings": {"idle_in_transaction_session_timeout": str(ms)}}


if os.environ.get("ODDJOB_DB_NULLPOOL") == "1":
    # For a process that calls asyncio.run() more than once -- the test
    # suites that drive `app` in-process, a one-off script. An asyncpg
    # connection belongs to the event loop that opened it, so a pooled
    # one handed to the next loop fails with "attached to a different
    # loop". The server never sets this.
    from sqlalchemy.pool import NullPool
    engine = create_async_engine(DATABASE_URL, echo=False, future=True,
                                 poolclass=NullPool, connect_args=connect_args())
else:
    # pre_ping because a customer's database sits behind a network that
    # will silently drop an idle connection and hand back a dead socket.
    engine = create_async_engine(
        DATABASE_URL, echo=False, future=True,
        pool_size=int(os.environ.get("ODDJOB_POOL_SIZE", "10")),
        max_overflow=int(os.environ.get("ODDJOB_POOL_OVERFLOW", "20")),
        pool_pre_ping=True, pool_recycle=1800,
        connect_args=connect_args())

SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


def _check_drift(sync_conn) -> None:
    """Refuse to start on a database older than the models.

    create_all() adds MISSING TABLES but never alters an existing one, so a
    new column on an existing model leaves the file silently stale and every
    request that touches it returns 500. There is no migration tool here yet,
    so the honest behaviour is to fail at startup and say exactly what is
    wrong, rather than serve a half-broken API.
    """
    from sqlalchemy import inspect
    insp = inspect(sync_conn)
    drift: list[str] = []
    for name, table in Base.metadata.tables.items():
        if not insp.has_table(name):
            continue                      # create_all handles this case
        have = {c["name"] for c in insp.get_columns(name)}
        missing = sorted(set(table.columns.keys()) - have)
        if missing:
            drift.append(f"  {name}: missing {', '.join(missing)}")
    if drift:
        raise RuntimeError(
            "the database schema is older than the models:\n"
            + "\n".join(drift)
            + "\n\nA model was changed without a migration. Generate one:\n"
              "  uv run alembic revision --autogenerate -m 'what changed'\n"
              "  uv run alembic upgrade head"
        )


# --------------------------------------------------------------- alembic
def _alembic_config():
    from alembic.config import Config
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("script_location",
                        str(Path(__file__).resolve().parents[1] / "alembic"))
    cfg.set_main_option("sqlalchemy.url", DATABASE_URL.replace("%", "%%"))
    return cfg


def _head() -> str:
    from alembic.script import ScriptDirectory
    return ScriptDirectory.from_config(_alembic_config()).get_current_head()


def _revision(sync_conn) -> str | None:
    """The database's revision; None when it is empty."""
    from alembic.runtime.migration import MigrationContext
    check_revision(sync_conn)
    return MigrationContext.configure(sync_conn).get_current_revision()


class DatabaseRefused(CommandError):
    """The database is at a revision these migrations cannot start from.

    A CommandError, so that the alembic CLI prints the sentence and nothing
    else.
    """


def check_revision(sync_conn) -> None:
    """Raise DatabaseRefused unless the migrations here can upgrade this
    database. Reads only.

    The baseline migration replaced the ones before it, so a database at one
    of those has no path to head. Alembic's own answer is "Can't locate
    revision", which says neither what is wrong nor what to do.
    """
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory
    from sqlalchemy import inspect
    script = ScriptDirectory.from_config(_alembic_config())
    at = set(MigrationContext.configure(sync_conn).get_current_heads())
    if not at:
        if inspect(sync_conn).has_table("targets"):
            raise DatabaseRefused(
                "The database has Oddjob's tables but no recorded revision, so "
                "it is too old for this version of Oddjob: restore a backup "
                "with an older image.")
        return
    unknown = at - {r.revision for r in script.walk_revisions()}
    if not unknown:
        return
    rev = ", ".join(sorted(unknown))
    replaced = set((Path(script.dir) / "squashed.txt").read_text().split())
    if unknown & replaced:
        raise DatabaseRefused(
            f"The database is at revision {rev}, which is too old for this "
            f"version of Oddjob: restore a backup with an older image.")
    raise DatabaseRefused(
        f"The database is at revision {rev}, which this version of Oddjob does "
        f"not know: it was probably written by a newer version, so use that "
        f"image or a newer one.")


def _upgrade(sync_conn) -> None:
    from alembic import command
    cfg = _alembic_config()
    cfg.attributes["connection"] = sync_conn
    command.upgrade(cfg, "head")


AUTO_MIGRATE = os.environ.get("ODDJOB_AUTO_MIGRATE", "1") not in ("0", "false", "no")


async def init_db() -> None:
    head = _head()

    async with engine.connect() as conn:
        rev = await conn.run_sync(_revision)

    if rev != head:
        # `rev is None` here means brand new: build it from the migrations
        # so the schema and its history agree from the first run.
        if rev is not None and not AUTO_MIGRATE:
            raise RuntimeError(
                f"the database is at revision {rev}, the code expects "
                f"{head}. Run `uv run alembic upgrade head`, or set "
                f"ODDJOB_AUTO_MIGRATE=1 to apply it at startup.")
        # connect(), not begin(): Alembic must own the transaction. A
        # migration that builds an index CONCURRENTLY leaves it through
        # autocommit_block(), which asserts when the transaction was
        # opened by somebody else.
        async with engine.connect() as conn:
            await conn.run_sync(_upgrade)
        if rev is not None:
            print(f"migrated {rev[:12]} -> {head[:12]}")

    # Belt and braces: catches a model edited without a migration
    # generated for it, which Alembic cannot know about.
    async with engine.connect() as conn:
        await conn.run_sync(_check_drift)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


async def release(session: AsyncSession, *, discard: bool = False,
                  reload=None) -> None:
    """End `session`'s transaction before a long await -- a model call.

    A request that reads, then awaits a model for tens of seconds, then
    writes, otherwise holds one transaction across the whole round-trip:
    the connection sits `idle in transaction`, the xmin horizon is pinned
    so vacuum reclaims nothing on any table, and since #512 Postgres kills
    the backend at `idle_in_transaction_session_timeout`, so a slow model
    that DID answer fails on the next statement (#522, #524). The session
    stays usable afterwards: its next statement begins a fresh, short
    transaction.

    `discard=False` commits whatever the transaction holds -- the choice
    for a caller that would have committed it at the end anyway (the web
    chat commits its turn and everything before it). Because the session
    factory sets `expire_on_commit=False`, a commit leaves every loaded
    object usable with no lazy load afterwards.

    `discard=True` rolls back instead -- for a handler that never commits
    its own session, so anything left pending (a tool that failed partway)
    must not become durable here (the Slack handler). A failed commit
    also ends in a rollback: a transaction a tool's error left aborted
    cannot be committed, and must not poison every later statement.

    A rollback EXPIRES every loaded object, which would turn the caller's
    next attribute read into a lazy load -- an error under asyncio. So
    after one, `reload` (an async callable) re-reads whatever the caller
    keeps using, and that read is then committed too, so nothing is left
    open behind it.
    """
    if not session.in_transaction():
        return
    if not discard:
        try:
            await session.commit()
            return
        except Exception:                                   # noqa: BLE001
            import logging
            logging.getLogger(__name__).warning(
                "commit before a model call failed; rolling back",
                exc_info=True)
    await session.rollback()
    if reload is not None:
        await reload()
        await session.commit()
