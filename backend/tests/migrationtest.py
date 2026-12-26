"""The migrations must build exactly what the models describe.

This exists because of a real failure: a column added to the database
out-of-band was invisible to `alembic revision --autogenerate`, which
diffs against whatever database it is pointed at. The resulting migration
worked on the machine it was authored on and produced a schema missing a
column everywhere else — precisely the failure Alembic was adopted to
prevent.

So: build a database from nothing but the migrations, and compare it to
the models. No server, no fixtures, no dev database.

It needs ODDJOB_TEST_PG, an admin URL to create its scratch databases on;
runtests.py provides one.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from _pg import connect, create_database, drop_database, sa_url
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect

#: The backend root: where alembic.ini is, and what every subprocess
#: here has to run from. This file used to live there; it does not any
#: more, and "cwd=the directory I am in" quietly became the wrong
#: answer — alembic reported "No 'script_location' key".
BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
from app.models import Base  # noqa: E402

ok = fail = 0

ADMIN = os.environ.get("ODDJOB_TEST_PG", "").strip()
if not ADMIN:
    raise SystemExit("migrationtest needs ODDJOB_TEST_PG (an admin URL to "
                     "create scratch databases on); run it via runtests.py")


@contextlib.contextmanager
def scratch(tag: str):
    """A new, empty database for one section -> (url, env for alembic)."""
    name = f"oddjob_test_mig_{tag}_{os.getpid()}"
    drop_database(ADMIN, name)
    url = create_database(ADMIN, name)
    try:
        yield url, {**os.environ, "ODDJOB_DATABASE_URL": url,
                    "ODDJOB_QUIET_ALEMBIC": "1"}
    finally:
        drop_database(ADMIN, name)


def check(label, cond, extra=""):
    global ok, fail
    if cond: ok += 1; print(f"  PASS  {label} {extra}")
    else: fail += 1; print(f"  FAIL  {label} {extra}")


def alembic(env, *args):
    return subprocess.run([sys.executable, "-m", "alembic", *args],
                          cwd=BACKEND, env=env, capture_output=True, text=True,
                          timeout=300)


with scratch("fromscratch") as (url, env):

    print("== a database built from the migrations alone ==")
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       cwd=BACKEND, env=env,
                       capture_output=True, text=True, timeout=300)
    check("upgrade head succeeds", r.returncode == 0,
          (r.stderr or r.stdout)[-300:] if r.returncode else "")
    if r.returncode != 0:
        print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
        raise SystemExit(1)

    engine = create_engine(sa_url(url))
    insp = inspect(engine)
    have_tables = set(insp.get_table_names()) - {"alembic_version"}
    want_tables = set(Base.metadata.tables)

    check("every table exists", want_tables <= have_tables,
          f"missing {sorted(want_tables - have_tables)}" if want_tables - have_tables else "")
    extra_tables = have_tables - want_tables
    check("no tables the models do not define", not extra_tables,
          f"extra {sorted(extra_tables)}" if extra_tables else "")

    missing_cols, extra_cols, nullability = [], [], []
    for name, table in Base.metadata.tables.items():
        if name not in have_tables:
            continue
        live = {c["name"]: c for c in insp.get_columns(name)}
        for col in table.columns:
            if col.name not in live:
                missing_cols.append(f"{name}.{col.name}")
                continue
            # A column the model says is required but the schema lets be
            # null will fail on insert, not on startup — the worst kind.
            if not col.nullable and live[col.name]["nullable"] and not col.primary_key:
                nullability.append(f"{name}.{col.name}")
        for c in live:
            if c not in table.columns:
                extra_cols.append(f"{name}.{c}")

    check("every column exists", not missing_cols,
          ", ".join(missing_cols) if missing_cols else "")
    check("no columns the models dropped", not extra_cols,
          ", ".join(extra_cols) if extra_cols else "")
    check("NOT NULL matches the models", not nullability,
          ", ".join(nullability) if nullability else "")

    print("\n== the app agrees ==")
    r = subprocess.run(
        [sys.executable, "-c",
         "import asyncio; from app.db import init_db; asyncio.run(init_db())"],
        cwd=BACKEND, env=env, capture_output=True, text=True,
        timeout=300)
    check("the startup drift check passes against it", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")

    # `alembic check` compares the models against the schema the
    # migrations actually build. The startup check above does not catch
    # a differently-NAMED index, which is how a migration creating
    # ix_cve_modified shipped against models declaring index=True
    # (ix_cve_records_modified): every suite passed locally and CI
    # failed, which is the feedback loop backwards.
    print("\n== the models and the migrations agree ==")
    r = subprocess.run([sys.executable, "-m", "alembic", "check"],
                       cwd=BACKEND, env=env,
                       capture_output=True, text=True, timeout=300)
    check("alembic check finds no undeclared drift", r.returncode == 0,
          ((r.stdout or "") + (r.stderr or ""))[-400:] if r.returncode else "")

    print("\n== one line of migrations, from the baseline ==")
    scripts = ScriptDirectory.from_config(Config(str(BACKEND / "alembic.ini")))
    check("one head", len(scripts.get_heads()) == 1, str(scripts.get_heads()))
    BASE = scripts.get_base()
    HEAD = scripts.get_current_head()
    if HEAD != BASE:
        print("\n== downgrading the newest migration is reversible ==")
        # A merge has no unique relative downgrade. Roll back both branches so
        # the round trip still exercises their schema changes.
        target = BASE if scripts.get_revision("head").is_merge_point else "-1"
        r = alembic(env, "downgrade", target)
        check(f"downgrade {target} succeeds", r.returncode == 0, r.stderr[-300:])
        r = alembic(env, "upgrade", "head")
        check("and upgrading again succeeds", r.returncode == 0, r.stderr[-300:])
    r = alembic(env, "downgrade", "base")
    with connect(url) as con:
        kept = con.execute("SELECT to_regclass('targets')").fetchone()[0]
    check("the baseline refuses to be undone, and drops nothing",
          r.returncode != 0 and "drop the database" in r.stdout + r.stderr
          and kept == "targets", (r.stdout + r.stderr)[-300:])

    engine.dispose()


# ================================ the app's own path, from nothing
# Everything above lets the alembic CLI build the schema and only then asks
# the app. A first start does not: the app migrates the empty database
# itself, on a connection it hands to Alembic. That connection was already
# in a transaction, so the first CONCURRENTLY index stopped every fresh
# install, with every suite green. So: the documented command, on nothing.
def start_app(env):
    """Run uvicorn until it serves or exits -> (served, exit code, output)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryFile("w+") as log:
        p = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--host", "127.0.0.1", "--port", str(port)],
            cwd=BACKEND, stdout=log, stderr=subprocess.STDOUT, text=True,
            env={k: v for k, v in env.items() if k != "ODDJOB_QUIET_ALEMBIC"})
        served = False
        deadline = time.monotonic() + 240
        try:
            while p.poll() is None and time.monotonic() < deadline:
                # The socket opens only once the lifespan startup is done.
                with contextlib.suppress(OSError):
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    served = True
                    break
                time.sleep(0.25)
        finally:
            p.terminate()
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        log.seek(0)
        return served, p.returncode, log.read()


def snapshot(url):
    """Revision, and every index with its identity and validity."""
    with connect(url) as c:
        return (c.execute("SELECT version_num FROM alembic_version").fetchall(),
                c.execute("SELECT c.relname, c.oid, i.indisvalid FROM pg_index i "
                          "JOIN pg_class c ON c.oid = i.indexrelid "
                          "JOIN pg_namespace n ON n.oid = c.relnamespace "
                          "WHERE n.nspname = 'public' ORDER BY 1").fetchall())


with scratch("firststart") as (url, env):
    print("\n== first start on an empty database, through the app ==")
    head = ScriptDirectory.from_config(
        Config(str(BACKEND / "alembic.ini"))).get_current_head()
    served, rc, out = start_app(env)
    check("uvicorn comes up on a database with nothing in it", served,
          f"exit {rc}: {out[-600:]}" if not served else "")
    if served:
        first = snapshot(url)
        check("it is at head", first[0] == [(head,)], str(first[0]))
        check("no index was left invalid", all(v for *_, v in first[1]),
              str([n for n, _, v in first[1] if not v]))
        check("the app's logging survives the migrations",
              "Application startup complete" in out, out[-300:])
        r = subprocess.run([sys.executable, "-m", "alembic", "check"],
                           cwd=BACKEND, env=env,
                           capture_output=True, text=True, timeout=300)
        check("and the schema is the one the models describe",
              r.returncode == 0, ((r.stdout or "") + (r.stderr or ""))[-400:]
              if r.returncode else "")

        print("\n== starting again on a migrated database ==")
        served, rc, out = start_app(env)
        check("it comes up", served, out[-400:] if not served else "")
        check("without running a migration", "Running upgrade" not in out)
        check("and nothing was rebuilt", snapshot(url) == first)

# ============================================ migrations after the baseline
# Two written here, so this holds however many the repository has: one adds a
# required column to a table with rows, and one builds an index CONCURRENTLY,
# which only works while Alembic owns the transaction.
_NEXT = """
from alembic import op
import sqlalchemy as sa
revision, down_revision = {rev!r}, {down!r}
branch_labels = depends_on = None
def upgrade():
    {up}
def downgrade():
    {down_sql}
"""

with scratch("nextmigration") as (url, env), tempfile.TemporaryDirectory() as extra:
    print("\n== a populated database, upgraded by the app past the baseline ==")
    r = alembic(env, "upgrade", "head")
    check("it starts at head", r.returncode == 0, r.stderr[-300:])
    with connect(url) as con:
        con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                    "created_at,updated_at) VALUES ('ACME','Acme','active',"
                    "'site',now(),now())")
    Path(extra, "t1.py").write_text(_NEXT.format(
        rev="test00000001", down=HEAD,
        up="op.add_column('projects', sa.Column('zz_test', sa.Integer(), "
           "nullable=False, server_default='7'))",
        down_sql="op.drop_column('projects', 'zz_test')"))
    Path(extra, "t2.py").write_text(_NEXT.format(
        rev="test00000002", down="test00000001",
        up="with op.get_context().autocommit_block():\n"
           "        op.create_index('ix_zz_test', 'projects', ['zz_test'], "
           "postgresql_concurrently=True)",
        down_sql="op.drop_index('ix_zz_test')"))
    init = [sys.executable, "-c", f"""
import asyncio, os
import app.db as db
plain = db._alembic_config
def with_extra():
    cfg = plain()
    cfg.set_main_option("path_separator", "os")
    cfg.set_main_option("version_locations", os.pathsep.join(
        [{str(BACKEND / "alembic/versions")!r}, {extra!r}]))
    return cfg
db._alembic_config = with_extra
asyncio.run(db.init_db())
"""]

    def start(**more):
        return subprocess.run(init, cwd=BACKEND, capture_output=True, text=True,
                              timeout=300, env={**env, **more})

    r = start(ODDJOB_AUTO_MIGRATE="0")
    check("ODDJOB_AUTO_MIGRATE=0 refuses, and changes nothing",
          r.returncode != 0 and "ODDJOB_AUTO_MIGRATE=1" in r.stderr
          and snapshot(url)[0] == [(HEAD,)], r.stderr[-300:])
    r = start()
    check("the upgrade succeeds", r.returncode == 0, r.stderr[-600:])
    if r.returncode == 0:
        rev, indexes = snapshot(url)
        check("it reaches the new head", rev == [("test00000002",)], str(rev))
        check("the CONCURRENTLY index is there and valid",
              [v for n, _, v in indexes if n == "ix_zz_test"] == [True])
        with connect(url) as con:
            rows = con.execute("SELECT code, zz_test FROM projects").fetchall()
        check("and the row is kept, with the new column filled",
              rows == [("ACME", 7)], str(rows))


# ============================================= databases it cannot upgrade
# Every way in has to say so in one sentence and leave the database alone.
def everything(url):
    """The revision, plus every table, index and sequence with its identity."""
    with connect(url) as c:
        rev = (c.execute("SELECT version_num FROM alembic_version").fetchall()
               if c.execute("SELECT to_regclass('alembic_version')").fetchone()[0]
               else None)
        return rev, c.execute(
            "SELECT oid, relfilenode, relname FROM pg_class WHERE "
            "relnamespace = 'public'::regnamespace ORDER BY 1").fetchall()


with scratch("tooold") as (url, env):
    replaced = [ln for ln in (BACKEND / "alembic/squashed.txt").read_text().splitlines()
                if ln and not ln.startswith("#")]
    with connect(url) as con:
        con.execute("CREATE TABLE alembic_version (version_num varchar(32) PRIMARY KEY)")
        con.execute("CREATE TABLE targets (id serial PRIMARY KEY)")
    entrypoint = BACKEND.parent / "docker/entrypoint.py"
    ways = {"alembic": ["-m", "alembic", "upgrade", "head"],
            "the image": [str(entrypoint)],
            "the app": ["-m", "uvicorn", "app.main:app", "--port", "0"]}
    for what, rev, says in (
            ("at a revision the baseline replaced", replaced[0],
             f"revision {replaced[0]}, which is too old for this version of "
             "Oddjob: restore a backup with an older image."),
            ("at a revision from a newer version", "ffffffffffff",
             "which this version of Oddjob does not know"),
            ("with tables and no revision", None,
             "too old for this version of Oddjob: restore a backup")):
        print(f"\n== a database {what} ==")
        with connect(url) as con:
            con.execute("DELETE FROM alembic_version")
            if rev:
                con.execute("INSERT INTO alembic_version VALUES (%s)", (rev,))
        before = everything(url)
        for name, args in ways.items():
            r = subprocess.run([sys.executable, *args], cwd=BACKEND, text=True,
                               capture_output=True, timeout=120,
                               env={**env, "PYTHONPATH": str(BACKEND)})
            out = r.stdout + r.stderr
            check(f"{name} refuses it in one sentence",
                  r.returncode != 0 and says in out and "Traceback" not in out,
                  f"exit {r.returncode}: {out[-500:]}")
        check("and nothing changed", everything(url) == before)


# ========================================== comparing a live database
print("\n== scripts/compare_schema.py ==")
sys.path.insert(0, str(BACKEND.parent / "scripts"))
from compare_schema import as_written, baseline_file, compare  # noqa: E402

sql = baseline_file().read_text()
check("the baseline does not differ from itself", compare(sql, sql) == ([], []))


def changed(old, new):
    assert sql.count(old) >= 1, old
    return compare(sql.replace(old, new, 1), sql)


real, _ = changed("CREATE TABLE public.projects (\n",
                  "CREATE TABLE public.projects (\n    by_hand text,\n")
check("a column added by hand is listed",
      real == ["only in the live database: column projects.by_hand: text"], str(real))
real, _ = changed("CREATE UNIQUE INDEX ix_groups_name", "CREATE INDEX ix_groups_name")
check("so is an index that lost UNIQUE",
      len(real) == 1 and "different: index ix_groups_name" in real[0], str(real))
real, _ = compare(sql + "\nCREATE POLICY p ON public.targets;\n", sql)
check("and a kind of object it does not know", len(real) == 1 and "POLICY" in real[0], str(real))
real, _ = compare(sql + "\nALTER TABLE public.targets OWNER TO someone;\n"
                  "GRANT ALL ON TABLE public.targets TO someone;\n", sql)
check("ownership and grants are not differences", real == [], str(real))
made = "(((kind)::text = ANY ((ARRAY['a'::character varying, 'b'::character varying])::text[])))"
restored = ("(((kind)::text = ANY (ARRAY[('a'::character varying)::text, "
            "('b'::character varying)::text])))")
check("a list printed the way a restore prints it is the same list",
      as_written(made) == as_written(restored) == "((kind IN ('a', 'b')))",
      as_written(made) + " / " + as_written(restored))


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
raise SystemExit(1 if fail else 0)
