"""Alembic environment.

**The URL comes from the app, not from alembic.ini.** `app.db` already
reads ODDJOB_DATABASE_URL, refuses anything that is not Postgres, and
turns a pasted `postgresql://` into the async driver. Duplicating that
logic in a second place is how the migration runner ends up pointed at a
different database than the application.

Some old revisions still carry `if sqlite:` branches. They are dead
(nothing can connect to SQLite any more) and are left in place rather
than edited, because production has already run those revisions and a
migration is history, not code to tidy.
"""
from __future__ import annotations

import asyncio
import os
import sys
from logging.config import fileConfig
from pathlib import Path

from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db import DATABASE_URL  # noqa: E402
from app.models import Base  # noqa: E402

config = context.config
if config.config_file_name is not None and not os.environ.get("ODDJOB_QUIET_ALEMBIC"):
    # Keep the loggers that exist already: at startup those are uvicorn's,
    # and disabling them hid the traceback of a migration that failed.
    fileConfig(config.config_file_name, disable_existing_loggers=False)

config.set_main_option("sqlalchemy.url", DATABASE_URL.replace("%", "%%"))

target_metadata = Base.metadata


#: Indexes that exist in the DATABASE but cannot exist in the model.
#:
#: `gin_trgm_ops` is a Postgres operator class. SQLAlchemy can express
#: it -- `postgresql_using="gin"`, `postgresql_ops=...` -- but an
#: index in the metadata would also need the pg_trgm extension, which
#: only the migration creates. Not declaring them makes autogenerate
#: want to DROP them, which is how this was discovered.
#:
#: So they are owned by migration `e7a3f92c81d4` alone and excluded
#: from comparison here. The cost of that is real and worth stating:
#: nothing will tell you if one is dropped by hand. (They were kept out
#: of the models originally because the tests ran on SQLite; moving
#: them into the models now that they do not is possible, and is a
#: separate change.)
_MIGRATION_ONLY_INDEXES = {
    "ix_cve_records_products_trgm",
    "ix_cve_records_cpes_trgm",
    "ix_exploits_cves_trgm",
    "ix_exploits_title_trgm",
    # The report-packs scope uniqueness is an EXPRESSION index --
    # `(COALESCE(project_id, 0), slug)` -- which a plain UNIQUE cannot
    # express because NULL <> NULL. Alembic cannot reflect an expression
    # back into something comparable, so it would report the index as
    # missing on every check. The migration creates it; this keeps the
    # comparison honest about everything else.
    "uq_report_packs_scope_slug",
}


def _include_object(obj, name, type_, reflected, compare_to):
    """Keep dialect-only objects out of autogenerate's comparison."""
    return not (type_ == "index" and name in _MIGRATION_ONLY_INDEXES)


def _configure(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=_same_default,
        include_object=_include_object,
    )


def _same_default(context, inspected_column, metadata_column,
                  inspected_default, metadata_default,
                  rendered_metadata_default):
    """Whether two server defaults really differ.

    A reflected default can come back wrapped in parentheses or quotes
    that the model does not write: `('')` for `''`, `(0)` for `0`. With
    `compare_server_default=True` that cosmetic difference reads as a
    change, and autogenerate proposes an `alter_column` that does
    nothing. (Written for SQLite, which did this to every default; kept
    because it only ever narrows a false positive.)

    Returning None falls through to Alembic's own comparison, so a
    genuine default change is still caught.
    """
    def norm(v):
        if v is None:
            return None
        t = str(getattr(v, "arg", v)).strip()
        while t.startswith("(") and t.endswith(")"):
            t = t[1:-1].strip()
        if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
            t = t[1:-1]
        return t

    if norm(inspected_default) == norm(rendered_metadata_default or metadata_default):
        return False
    return None


def run_migrations_offline() -> None:
    context.configure(
        url=DATABASE_URL,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    _configure(connection)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    # The app's startup hands us a live connection through
    # config.attributes. Use it rather than opening a second one: we are
    # inside a running event loop, so creating another engine here would
    # fail on asyncio.run(). It must not be in a transaction yet, or
    # autocommit_block() fails; see init_db().
    existing = config.attributes.get("connection")
    if existing is not None:
        do_run_migrations(existing)
        return
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
