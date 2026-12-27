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
from datetime import UTC, datetime
from pathlib import Path

from _pg import connect, create_database, drop_database, sa_url
from alembic.config import Config
from alembic.script import ScriptDirectory
from psycopg.errors import CheckViolation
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

    print("\n== downgrading the newest migration is reversible ==")
    scripts = ScriptDirectory.from_config(Config(str(BACKEND / "alembic.ini")))
    head = scripts.get_revision("head")
    # A merge has no unique relative downgrade. Roll back both branches so
    # the round trip still exercises their schema changes.
    target = "base" if head.is_merge_point else "-1"
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", target],
                       cwd=BACKEND, env=env,
                       capture_output=True, text=True, timeout=300)
    check(f"downgrade {target} succeeds", r.returncode == 0,
          (r.stderr or r.stdout)[-300:] if r.returncode else "")
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       cwd=BACKEND, env=env,
                       capture_output=True, text=True, timeout=300)
    check("and upgrading again succeeds", r.returncode == 0,
          (r.stderr or r.stdout)[-300:] if r.returncode else "")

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

with scratch("upgradestart") as (url, env):
    print("\n== an older database, upgraded by the app ==")
    OLD = "77d33509be64"          # the last one before a CONCURRENTLY index
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", OLD],
                   cwd=BACKEND, env=env, capture_output=True, text=True,
                   timeout=300)
    with connect(url) as con:
        con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                    "created_at,updated_at) VALUES ('ACME','Acme','active',"
                    "'site','2026-01-01','2026-01-01')")
    init = [sys.executable, "-c",
            "import asyncio; from app.db import init_db; asyncio.run(init_db())"]
    r = subprocess.run(init, cwd=BACKEND, capture_output=True, text=True,
                       timeout=300, env={**env, "ODDJOB_AUTO_MIGRATE": "0"})
    check("ODDJOB_AUTO_MIGRATE=0 still refuses, and changes nothing",
          r.returncode != 0 and "ODDJOB_AUTO_MIGRATE=1" in r.stderr
          and snapshot(url)[0] == [(OLD,)], r.stderr[-300:])
    r = subprocess.run(init, cwd=BACKEND, env=env, capture_output=True,
                       text=True, timeout=300)
    check("the upgrade succeeds", r.returncode == 0, r.stderr[-400:])
    with connect(url) as con:
        rows = con.execute("SELECT code FROM projects").fetchall()
    check("it reaches head and keeps its rows",
          snapshot(url)[0] == [(head,)] and rows == [("ACME",)], str(rows))


# ====================================== data carried across, with data
# The checks above prove the SHAPE the migrations build. This one
# proves the one that moves rows: `targets.ip_address` out of a column
# and into a table, over a database that already has content.
#
# Three things have to be true and none of them is structural:
#
#   * `host` is normalised first, and where normalising makes two rows
#     collide they are MERGED — children reparented, loser deleted —
#     rather than the migration dying on a unique constraint half-way
#     through, which would leave a database at neither revision.
#   * the collision is reported. An operator whose rows were combined
#     is entitled to know which, and what moved.
#   * a value that is not an address is named and dropped, not stored.
with scratch("withdata") as (url, env):
    BEFORE = "a81c5e4f2d60"       # the revision that still has the column
    # The migration under test, NAMED rather than reached with `head`
    # and left with `-1`. Those two mean "whatever is newest" and
    # "whatever that was", so this section quietly became about a
    # different migration the moment another one landed on top of it --
    # which is how adding an unrelated column to `projects` made it
    # fail.
    UNDER = "c41b7e9a2d08"        # addresses move out to their own table

    print("\n== the address migration, over a populated database ==")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", BEFORE],
                   cwd=BACKEND, env=env, capture_output=True, text=True,
                   timeout=300)
    con = connect(url)
    con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                "created_at,updated_at) VALUES ('ACME','Acme','active',"
                "'site','2026-01-01','2026-01-01')")
    pid = con.execute("SELECT id FROM projects").fetchone()[0]
    for host, ip in (("Web01.Acme.Example", "203.0.113.9"),
                     ("web01.acme.example", "203.0.113.10"),
                     ("api.acme.example", "203.0.113.9"),
                     ("mail.acme.example.", " 2001:0DB8:0000::1 "),
                     ("junk.acme.example", "unknown")):
        con.execute("INSERT INTO targets (project_id,host,ip_address,kind,"
                    "hacked,created_at,updated_at) VALUES (%s,%s,%s,'host',false,"
                    "'2026-01-01','2026-01-01')", (pid, host, ip))
    loser = con.execute(
        "SELECT id FROM targets WHERE host='web01.acme.example'").fetchone()[0]
    con.execute("INSERT INTO vulns (target_id,title,severity,status,"
                "remediation_attempts,created_at,updated_at) VALUES "
                "(%s,'RCE on the loser','high','open',0,'2026-01-01',"
                "'2026-01-01')", (loser,))
    con.close()


    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", UNDER],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    out = (r.stdout or "") + (r.stderr or "")
    check("the upgrade completes against existing rows", r.returncode == 0,
          out[-400:] if r.returncode else "")

    con = connect(url)
    hosts = sorted(h for (h,) in con.execute("SELECT host FROM targets"))
    check("every host is lowercase with no trailing dot",
          hosts == ["api.acme.example", "junk.acme.example",
                    "mail.acme.example", "web01.acme.example"], str(hosts))
    check("the case collision became one row, not an IntegrityError",
          hosts.count("web01.acme.example") == 1, str(hosts))
    check("and it is reported, naming both sides and what moved",
          "host collision on 'web01.acme.example'" in out
          and "moved 1 vulns" in out, out[-600:])

    moved = con.execute(
        "SELECT t.host FROM vulns v JOIN targets t ON t.id = v.target_id"
    ).fetchone()
    check("the loser's finding followed the survivor",
          moved == ("web01.acme.example",), str(moved))

    def addrs(host):
        return sorted(a for (a,) in con.execute(
            "SELECT a.address FROM target_addresses a "
            "JOIN target_address_links l ON l.address_id = a.id "
            "JOIN targets t ON t.id = l.target_id WHERE t.host = %s", (host,)))

    check("the survivor answers at BOTH addresses, its own and the loser's",
          addrs("web01.acme.example") == ["203.0.113.10", "203.0.113.9"],
          str(addrs("web01.acme.example")))
    check("the v6 address is stored in its canonical form",
          addrs("mail.acme.example") == ["2001:db8::1"],
          str(addrs("mail.acme.example")))
    # One address row for the project, two links: this is the whole
    # point of the join, and the shared-hosting case it exists for.
    shared = con.execute(
        "SELECT COUNT(*) FROM target_addresses WHERE address='203.0.113.9'"
    ).fetchone()[0]
    check("a shared address is ONE row with two targets on it",
          shared == 1 and addrs("api.acme.example") == ["203.0.113.9"],
          f"{shared} row(s); api has {addrs('api.acme.example')}")
    check("a value that was never an address is dropped and named",
          addrs("junk.acme.example") == []
          and "is not an IP literal" in out, out[-400:])
    con.close()

    # And what the downgrade cannot restore, said out loud rather than
    # discovered later. `web01` has two addresses and the column holds
    # one; the other is gone, and the migration says so.
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", BEFORE],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    back = (r.stdout or "") + (r.stderr or "")
    check("downgrading a populated database succeeds", r.returncode == 0,
          back[-300:] if r.returncode else "")
    check("and admits what it discarded rather than keeping the first "
          "quietly", "DISCARDED 1 address" in back, back[-400:])
    con = connect(url)
    kept = dict(con.execute("SELECT host, ip_address FROM targets"))
    check("the column comes back holding the earliest-observed address — "
          "the one the UI was showing",
          kept["web01.acme.example"] == "203.0.113.9", str(kept))
    con.close()

with scratch("servicescope") as (url, env):
    print("\n== ee08e4dd591e: a session keeps the service it was started for ==")

    def alembic(*to):
        r = subprocess.run([sys.executable, "-m", "alembic", *to], cwd=BACKEND, env=env,
                           capture_output=True, text=True, timeout=300)
        check(" ".join(to), r.returncode == 0,
              (r.stdout + r.stderr)[-600:] if r.returncode else "")

    alembic("upgrade", "240c1df85bc0")
    con = connect(url)
    on = "'2026-01-01','2026-01-01'"
    con.execute("INSERT INTO projects (code,name,status,slack_delivery,created_at,"
                f"updated_at) VALUES ('ACME','Acme','active','site',{on})")
    con.execute("INSERT INTO targets (project_id,host,kind,hacked,created_at,updated_at) "
                f"SELECT id,'a.acme.example','host',false,{on} FROM projects")
    con.execute("INSERT INTO services (target_id,port,protocol,state,created_at,updated_at) "
                f"SELECT id,443,'tcp','open',{on} FROM targets")

    def begun(kind, status, service, subject=None, gen=None):
        t = con.execute("INSERT INTO agent_sessions (project_id,title,created_at,updated_at) "
                        f"SELECT id,'t',{on} FROM projects RETURNING id").fetchone()[0]
        mid = con.execute(
            "INSERT INTO agent_missions (project_id,session_id,goal,kind,status,target_id,"
            "service_id,scan_gen,max_turns,max_tokens,deadline,next_run_at,created_at,"
            f"updated_at) SELECT p.id,%s,'g',%s,%s,t.id,{service},%s,1,1,now(),now(),{on} "
            "FROM projects p, targets t RETURNING id", (t, kind, status, gen)).fetchone()[0]
        if subject:
            con.execute("INSERT INTO approvals (project_id,session_id,tool_name,subject,"
                        "subject_key,status,created_at,updated_at) SELECT id,%s,"
                        f"'start_agentic_session',%s,%s,'approved',{on} FROM projects",
                        (t, subject, str(t)))
        return mid

    named = ('start_agentic_session {"scan_generation": 1, "service": '
             '"port 443/tcp (https)", "target": "a.acme.example"}')
    has = begun("session", "waiting", "(SELECT id FROM services)", named, 1)
    lost = begun("session", "running", "NULL", named, 1)
    con.close()
    alembic("upgrade", "ee08e4dd591e")
    con = connect(url)
    read = ("SELECT service_port, service_protocol, status FROM agent_missions WHERE id=%s")
    check("one with its service keeps its port", con.execute(read, (has,)).fetchone()
          == (443, "tcp", "waiting"), str(con.execute(read, (has,)).fetchone()))
    check("one that had lost it is not left open on the whole host",
          con.execute(read, (lost,)).fetchone() == (443, "tcp", "stopped"),
          str(con.execute(read, (lost,)).fetchone()))
    wide = begun("session", "running", "NULL", gen=1)
    first = begun("mission", "running", "NULL")
    second = begun("mission", "waiting", "NULL")
    con.execute("DELETE FROM services")       # `has` stays beside `wide`
    con.close()
    alembic("downgrade", "240c1df85bc0")
    con = connect(url)
    now = dict(con.execute("SELECT id, status FROM agent_missions"))
    check("downgrading ends what the older version would widen or not allow",
          (now[has], now[wide], now[first], now[second])
          == ("stopped", "running", "running", "stopped"), str(now))
    con.close()

print("\n== c5a2d83f61e4: the origin parser against the origin writer ==")
# The migration recovers an asset URL by parsing descriptions that
# `assetwork.origin_block` wrote. Two places agreeing about a format
# is a coupling, and an untested coupling is one that breaks the
# next time somebody rewords the sentence around it. So the parser
# is run against what the writer actually produces, not against a
# string typed out here that could drift from both.
import importlib.util  # noqa: E402

from app.assetwork import origin_block  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "_mig_origin",
    BACKEND / "alembic/versions/c5a2d83f61e4_finding_secret_origin.py")
_mig = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mig)

for _label, _url, _path, _line in [
    ("with a line number", "https://acme.example/static/app.js",
     "src/auth/session.ts", 118),
    ("without one", "https://acme.example/static/app.js",
     "src/auth/session.ts", None),
    # A colon in the path must not be read as the line number, and a
    # path ending in digits must not have them eaten as one.
    ("with a colon in the path", "https://acme.example/b.js",
     "webpack://app/src:gen/x.ts", 4),
    ("ending in digits, no line", "https://acme.example/b.js",
     "src/v2", None),
]:
    _desc = f"Detector: Base64. Some prose.\n\n{origin_block(_url, _path, _line)}"
    _m = _mig._ORIGIN.search(_desc)
    check(f"the migration parses what the writer emits, {_label}",
          _m is not None
          and _m.group("url") == _url
          and _m.group("path") == _path
          and (int(_m.group("line")) if _m.group("line") else None) == _line,
          "" if _m is None else str(_m.groupdict()))

# The detail is free text and can quote a URL of its own. The origin
# is the LAST block, and picking the first URL in the field would
# record whatever the scanner happened to echo back.
_decoy = (
    "Detector: Base64. Seen at https://decoy.example/not-it\n\n"
    "File: decoy/not-it.ts\n\n"
    + origin_block("https://acme.example/real.js", "src/real.ts", 7))
_m = _mig._ORIGIN.search(_decoy)
check("a URL quoted inside the detail is not mistaken for the origin",
      _m is not None and _m.group("url") == "https://acme.example/real.js"
      and _m.group("path") == "src/real.ts",
      "" if _m is None else str(_m.groupdict()))

# A description with no origin block leaves the columns NULL. The
# three-outcomes rule: not recorded is not the same as no URL.
check("a description with no origin block does not match",
      _mig._ORIGIN.search("Detector: Base64. Nothing else here.") is None)

# ================================ cloud_accounts.ghost_insecure, populated
# NOT NULL on a table that already has rows: the server default is what
# lets it land, and every existing account has to come out VERIFYING --
# a column that defaulted the other way would silently turn TLS
# verification off on every operator's next provision.
with scratch("ghostinsecure") as (url, env):
    print("\n== cloud_accounts.ghost_insecure, over an existing account ==")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "b3e8d51f0a27"],
                   cwd=BACKEND, env=env, capture_output=True, text=True,
                   timeout=300)
    con = connect(url)
    con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                "created_at,updated_at) VALUES ('ACME','Acme','active',"
                "'site','2026-01-01','2026-01-01')")
    pid = con.execute("SELECT id FROM projects").fetchone()[0]
    con.execute("INSERT INTO cloud_accounts (project_id,provider,region,"
                "instance_type,ghost_image,max_instances,rotate_minutes,"
                "created_at,updated_at) VALUES (%s,'aws','us-east-1','t3.small',"
                "'example/ghost:test',10,10,'2026-01-01','2026-01-01')", (pid,))
    con.close()
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "f2c9a4d81e36"],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("the upgrade completes over an existing account", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")
    con = connect(url)
    got = con.execute("SELECT ghost_insecure FROM cloud_accounts").fetchall()
    con.close()
    check("...which keeps verifying TLS (ghost_insecure false)",
          got == [(False,)], str(got))
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "b3e8d51f0a27"],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("and it downgrades cleanly with the row in place", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")

# ================================ cloud_accounts: the site scope
# project_id goes nullable over existing (project) rows, which stay
# exactly what they were; one site row is allowed and a second refused;
# the downgrade drops the site row rather than failing NOT NULL on it.
with scratch("cloudsite") as (url, env):
    print("\n== cloud_accounts site scope, over an existing account ==")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "c4e7a92d1b58"],
                   cwd=BACKEND, env=env, capture_output=True, text=True,
                   timeout=300)
    con = connect(url)
    con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                "created_at,updated_at) VALUES ('ACME','Acme','active',"
                "'site','2026-01-01','2026-01-01')")
    pid = con.execute("SELECT id FROM projects").fetchone()[0]
    con.execute("INSERT INTO cloud_accounts (project_id,provider,region,"
                "instance_type,ghost_image,max_instances,rotate_minutes,"
                "created_at,updated_at) VALUES (%s,'aws','us-east-1','t3.small',"
                "'example/ghost:test',10,10,'2026-01-01','2026-01-01')", (pid,))
    con.close()
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "d7a3e15c9b40"],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("the upgrade completes over an existing account", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")
    con = connect(url)
    check("...which stays a project account",
          con.execute("SELECT project_id FROM cloud_accounts").fetchall() == [(pid,)])
    site_sql = ("INSERT INTO cloud_accounts (project_id,provider,region,"
                "instance_type,ghost_image,max_instances,rotate_minutes,"
                "created_at,updated_at) VALUES (NULL,'aws','us-east-1','t3.small',"
                "'example/ghost:test',10,10,'2026-01-01','2026-01-01')")
    con.execute(site_sql)
    check("a site account (no project) can be stored",
          con.execute("SELECT count(*) FROM cloud_accounts WHERE project_id IS NULL"
                      ).fetchone()[0] == 1)
    try:
        con.execute(site_sql)
        dup = None
    except Exception as e:  # noqa: BLE001
        dup = e
    check("...but only one", dup is not None, repr(dup)[:120])
    con.close()
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "c4e7a92d1b58"],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("it downgrades with a site row in place", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")
    con = connect(url)
    check("...dropping the site row and keeping the project one",
          con.execute("SELECT project_id FROM cloud_accounts").fetchall() == [(pid,)])
    con.close()

# ============================= priority bands and the hand-placed order
# The first reorder endpoint moved tasks by doing arithmetic on
# `priority` -- 101 for "top" of an interactive task, -1 for "bottom"
# of a normal one. `2d330316ee3b` puts each such row back in a band and
# keeps the arranged order as `queue_pos`. Named, for the reason the
# address section above names its revision.
with scratch("taskbands") as (url, env):
    BEFORE, UNDER = "c4f9a2d7e1b6", "2d330316ee3b"
    print("\n== priority bands, over a queue the old reorder had touched ==")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", BEFORE],
                   cwd=BACKEND, env=env, capture_output=True, text=True,
                   timeout=300)
    con = connect(url)
    con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                "created_at,updated_at) VALUES ('ACME','Acme','active',"
                "'site','2026-01-01','2026-01-01')")
    pid = con.execute("SELECT id FROM projects").fetchone()[0]
    ids = {}
    for name, prio, status in (("plain", 0, "queued"),
                               ("interactive", 100, "queued"),
                               ("topped", 1, "queued"),
                               ("bottomed", -1, "queued"),
                               ("top-interactive", 101, "queued"),
                               ("launched", 1000, "queued"),
                               ("done-topped", 3, "done")):
        ids[name] = con.execute(
            "INSERT INTO agent_tasks (project_id,kind,status,priority,"
            "attempts,created_at,updated_at) VALUES (%s,'nmap',%s,%s,0,"
            "'2026-01-01','2026-01-01') RETURNING id",
            (pid, status, prio)).fetchone()[0]
    con.close()
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", UNDER],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("the upgrade completes against existing tasks", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")
    con = connect(url)
    got = {n: tuple(con.execute(
        "SELECT priority, queue_pos FROM agent_tasks WHERE id=%s",
        (i,)).fetchone()) for n, i in ids.items()}
    con.close()
    check("rows already on a band are untouched",
          got["plain"] == (0, None) and got["interactive"] == (100, None),
          str(got))
    check("an old 'top' becomes its band, pinned ahead",
          got["topped"] == (0, -1) and got["top-interactive"] == (100, -1),
          str(got))
    check("an old 'bottom' becomes its band, pinned behind",
          got["bottomed"] == (0, 1), str(got))
    check("a launched task keeps PRIORITY_LAUNCH, above every band",
          got["launched"] == (1000, None), str(got))
    check("a finished task is normalised but given no place in a queue",
          got["done-topped"] == (0, None), str(got))

# ================================================ the Leads feature, removed
# `f5f5f988cb15` drops `leads` and `projects.leads_auto_accept` over a
# project that had leads, and cancels any lead re-run still queued: a
# Ghost without the lead code would run it as a FULL sweep. An ordinary
# queued gobuster/amass task must be left alone. The downgrade restores
# the schema only -- the rows are gone, and that is intended.
with scratch("dropleads") as (url, env):
    BEFORE, UNDER = "9eb84518483f", "f5f5f988cb15"
    print("\n== the Leads feature removed, over a project that used it ==")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", BEFORE],
                   cwd=BACKEND, env=env, capture_output=True, text=True,
                   timeout=300)
    con = connect(url)
    con.execute("INSERT INTO projects (code,name,status,slack_delivery,"
                "leads_auto_accept,created_at,updated_at) VALUES ('ACME',"
                "'Acme','active','site',true,'2026-01-01','2026-01-01')")
    pid = con.execute("SELECT id FROM projects").fetchone()[0]
    con.execute("INSERT INTO leads (project_id,kind,value,source,status,"
                "created_at,updated_at) VALUES (%s,'path_word','api/v2',"
                "'operator','accepted','2026-01-01','2026-01-01')", (pid,))
    tids = {}
    for name, kind, status, args in (
            ("lead-gobuster", "gobuster", "queued",
             '{"targets": ["https://www.acme.example/"], '
             '"lead_words": ["api/v2"], "lead_words_only": true}'),
            ("lead-amass", "amass", "queued",
             '{"domain": "acme.example", "brute_words": ["staging"], '
             '"brute_only": true, "mode": "passive"}'),
            ("plain-gobuster", "gobuster", "queued",
             '{"targets": ["https://www.acme.example/"]}'),
            ("plain-amass", "amass", "queued", '{"domain": "acme.example"}'),
            ("lead-done", "gobuster", "done",
             '{"targets": ["https://a.acme.example/"], '
             '"lead_words": ["x"], "lead_words_only": true}'),
            ("bad-json", "gobuster", "queued", "{not json")):
        tids[name] = con.execute(
            "INSERT INTO agent_tasks (project_id,kind,status,priority,"
            "attempts,args,created_at,updated_at) VALUES (%s,%s,%s,0,0,%s,"
            "'2026-01-01','2026-01-01') RETURNING id",
            (pid, kind, status, args)).fetchone()[0]
    con.close()
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", UNDER],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("the upgrade completes over a project with leads",
          r.returncode == 0, (r.stderr or "")[-300:] if r.returncode else "")
    eng = create_engine(sa_url(url))
    insp = inspect(eng)
    check("the leads table is gone", "leads" not in insp.get_table_names())
    check("...and so is projects.leads_auto_accept",
          "leads_auto_accept" not in
          {c["name"] for c in insp.get_columns("projects")})
    eng.dispose()
    con = connect(url)
    got = {n: con.execute("SELECT status FROM agent_tasks WHERE id=%s",
                          (i,)).fetchone()[0] for n, i in tids.items()}
    check("queued lead re-runs are cancelled",
          got["lead-gobuster"] == "cancelled"
          and got["lead-amass"] == "cancelled", str(got))
    check("ordinary queued tasks, a finished one and a malformed one are not",
          got["plain-gobuster"] == got["plain-amass"] == "queued"
          and got["lead-done"] == "done" and got["bad-json"] == "queued",
          str(got))
    con.close()
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", BEFORE],
                       cwd=BACKEND, env=env, capture_output=True, text=True,
                       timeout=300)
    check("it downgrades cleanly", r.returncode == 0,
          (r.stderr or "")[-300:] if r.returncode else "")
    con = connect(url)
    check("...back to an empty leads table and the switch off",
          con.execute("SELECT count(*) FROM leads").fetchone()[0] == 0
          and con.execute("SELECT leads_auto_accept FROM projects"
                          ).fetchall() == [(False,)])
    con.close()


with scratch("reports") as (url, env):
    print("\n== the report store preserves generated reports and downloads ==")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "e81ad274c3b0"],
                   cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300, check=True)
    artifact = b"%PDF-1.4\n% synthetic archived artifact\n"
    with connect(url) as con:
        pid = con.execute(
            "INSERT INTO projects (code, name, status, slack_delivery, created_at, updated_at) "
            "VALUES ('ACME', 'ACME example', 'active', 'site', NOW(), NOW()) RETURNING id"
        ).fetchone()[0]
        rid = con.execute(
            "INSERT INTO reports (project_id, kind, fmt, title, status, content, created_at, updated_at) "
            "VALUES (%s, 'findings', 'html', 'ACME archive', 'ready', '<p>Example</p>', NOW(), NOW()) "
            "RETURNING id", (pid,)
        ).fetchone()[0]
        con.execute(
            "INSERT INTO report_renders (report_id, fmt, data, bytes, rendered_at) "
            "VALUES (%s, 'pdf', %s, %s, NOW())", (rid, artifact, len(artifact)))
    result = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                            cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300)
    check("upgrade from the upstream head succeeds", result.returncode == 0, result.stderr[-400:])
    if result.returncode == 0:
        with connect(url) as con:
            check("the report remains readable as a legacy row",
                  con.execute("SELECT title, status, revision, content FROM reports WHERE id = %s",
                              (rid,)).fetchone() == ("ACME archive", "ready", 0, "<p>Example</p>"))
            check("the rendered attachment keeps its original bytes",
                  con.execute("SELECT data FROM legacy_report_renders WHERE report_id = %s",
                              (rid,)).fetchone() == (artifact,))


with scratch("intelagents") as (url, env):
    print("\n== reserving the virtual AGENTS.md path preserves stored target intel ==")
    before, under = "b688bc306d9e", "e51a06bd2c38"
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", before], cwd=BACKEND,
                   env=env, capture_output=True, text=True, timeout=300, check=True)
    with connect(url) as con:
        pid = con.execute(
            "INSERT INTO projects (code, name, status, slack_delivery, created_at, updated_at) "
            "VALUES ('ACME', 'ACME example', 'active', 'site', now(), now()) RETURNING id"
        ).fetchone()[0]
        tid = con.execute(
            "INSERT INTO targets (project_id, host, kind, hacked, created_at, updated_at) "
            "VALUES (%s, 'acme.example', 'host', false, now(), now()) RETURNING id", (pid,)
        ).fetchone()[0]
        # A live root head can coexist with old tombstones of that same path.
        # A maximum-length descendant must also get an addressable new path.
        original = [(1, "AGENTS.md", "[[intel-file:3]]", None),
                    (2, "AGENTS.md", "deleted draft", datetime(2026, 1, 2, tzinfo=UTC)),
                    (3, "AGENTS.md/" + "a" * 499 + ".md", "long-path note", None)]
        untouched = [(4, "legacy-AGENTS-1.md/child.md", "occupies a directory", None),
                     (5, "legacy-AGENTS-1-1.md", "occupies a tombstone",
                      datetime(2026, 1, 3, tzinfo=UTC)),
                     (6, "notes/AGENTS.md", "nested file", None),
                     (7, "AGENTS.md.backup.md", "similar filename", None),
                     (8, "agents.md", "lowercase file", None)]
        for fid, path, body, deleted in original + untouched:
            con.execute(
                "INSERT INTO intel_files (id, target_id, path, body, revision, deleted_at, "
                "updated_by, source, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, 1, %s, 'operator', 'web', now(), now())",
                (fid, tid, path, body, deleted))
            con.execute(
                "INSERT INTO intel_revisions (file_id, revision, path, body, operation, actor, "
                "source, reason, created_at) VALUES (%s, 1, %s, %s, %s, 'operator', 'web', '', now())",
                (fid, path, body, "remove" if deleted else "write"))
        con.execute("INSERT INTO intel_links (file_id, kind, ref_id) VALUES (1, 'intel-file', 3)")

        result = subprocess.run([sys.executable, "-m", "alembic", "upgrade", under],
                                cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300)
        check("upgrade succeeds with live and deleted reserved paths", result.returncode == 0,
              result.stderr[-1500:] if result.returncode else "")
        if result.returncode == 0:
            heads = {fid: rest for fid, *rest in con.execute(
                "SELECT id, path, body, revision, deleted_at, target_id FROM intel_files")}
            paths = [heads[fid][0] for fid, *_ in original]
            occupied = {path for _, path, *_ in untouched}
            check("each recovered path is canonical and avoids files, directories and tombstones",
                  len(set(paths)) == len(original)
                  and all(p.isascii() and p.endswith(".md") and "/" not in p and len(p) <= 512
                          and p != "AGENTS.md" and p not in occupied
                          and not any(q.startswith(p + "/") for q in occupied) for p in paths))
            check("the same heads retain their body, target and exact tombstone timestamp",
                  len(heads) == len(original) + len(untouched)
                  and all(heads[fid][1:] == [body, 2, deleted, tid]
                          for fid, _, body, deleted in original))
            check("paths outside the reserved namespace are unchanged",
                  all(heads[fid] == [path, body, 1, deleted, tid]
                      for fid, path, body, deleted in untouched))
            for fid, path, body, _ in original:
                history = con.execute(
                    "SELECT revision, path, body, operation, reason FROM intel_revisions "
                    "WHERE file_id = %s ORDER BY revision", (fid,)).fetchall()
                check(f"file {fid} retains its old snapshot and records the move",
                      len(history) == 2 and history[0][:3] == (1, path, body)
                      and history[1][:4] == (2, heads[fid][0], body, "move")
                      and path in history[1][4])
            check("ID-based references are unchanged", con.execute(
                "SELECT file_id, kind, ref_id FROM intel_links").fetchall() == [(1, "intel-file", 3)])

            for fid, path in ((1, "AGENTS.md"), (2, "AGENTS.md/child.md")):
                try:
                    con.execute("UPDATE intel_files SET path = %s WHERE id = %s", (path, fid))
                except CheckViolation as exc:
                    rejected = exc.diag.constraint_name == "ck_intel_files_root_agents_reserved"
                else:
                    rejected = False
                check(f"the database rejects {path} even outside the app", rejected)


with scratch("sevsource") as (url, env):
    print("\n== severity_source over existing findings (#526) ==")
    before, under = "7f935850f061", "67559589a212"
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", before], cwd=BACKEND,
                   env=env, capture_output=True, text=True, timeout=300, check=True)
    with connect(url) as con:
        pid = con.execute(
            "INSERT INTO projects (code, name, status, slack_delivery, created_at, updated_at) "
            "VALUES ('ACME', 'ACME example', 'active', 'site', now(), now()) RETURNING id"
        ).fetchone()[0]
        tid = con.execute(
            "INSERT INTO targets (project_id, host, kind, hacked, created_at, updated_at) "
            "VALUES (%s, 'www.acme.example', 'host', false, now(), now()) RETURNING id", (pid,)
        ).fetchone()[0]

        def vuln(title, sev):
            return con.execute(
                "INSERT INTO vulns (target_id, title, severity, status, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'open', now(), now()) RETURNING id", (tid, title, sev)
            ).fetchone()[0]
        plain = vuln("untouched scanner finding", "medium")
        kept = vuln("lowered and still low", "low")
        reverted = vuln("lowered, then reverted by a re-import", "medium")
        twice = vuln("set twice, latest wins", "high")
        # The audit shape the severity route wrote before this revision.
        for at, sev, vid, why in (
                ("2026-01-01", "low", kept, "manual repro: 2048-bit group"),
                ("2026-01-01", "low", reverted, None),
                ("2026-01-01", "low", twice, "first look"),
                ("2026-01-02", "high", twice, "second look")):
            detail = f"severity set to {sev} on 1 finding(s): {vid}"
            if why:
                detail += f" -- {why}"
            con.execute("INSERT INTO audit_events (at, source, action, project_code, detail) "
                        "VALUES (%s, 'ui', 'vuln.severity', 'ACME', %s)", (at, detail))

    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", under], cwd=BACKEND,
                       env=env, capture_output=True, text=True, timeout=300)
    check("upgrade over populated vulns succeeds", r.returncode == 0,
          (r.stderr or "")[-600:] if r.returncode else "")
    if r.returncode == 0:
        with connect(url) as con:
            got = {vid: (src, ssev, why) for vid, src, ssev, why in con.execute(
                "SELECT id, severity_source, scanner_severity, severity_reason FROM vulns")}
            check("an untouched finding is scanner-set",
                  got[plain] == ("scanner", None, None), str(got[plain]))
            check("an audited override still in place is operator-set, reason kept",
                  got[kept] == ("operator", None, "manual repro: 2048-bit group"),
                  str(got[kept]))
            check("an override the bug already reverted is NOT labelled operator",
                  got[reverted] == ("scanner", None, None), str(got[reverted]))
            check("the latest audited value is the one matched",
                  got[twice] == ("operator", None, "second look"), str(got[twice]))
            con.execute("INSERT INTO vulns (target_id, title, severity, status, "
                        "created_at, updated_at) VALUES (%s, 'new row', 'info', 'open', "
                        "now(), now())", (tid,))
            check("a row inserted without it defaults to scanner",
                  con.execute("SELECT severity_source FROM vulns WHERE title='new row'"
                              ).fetchone() == ("scanner",))
        r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", before],
                           cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300)
        check("it downgrades cleanly", r.returncode == 0,
              (r.stderr or "")[-300:] if r.returncode else "")
        r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", under],
                           cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300)
        check("and upgrades again", r.returncode == 0,
              (r.stderr or "")[-300:] if r.returncode else "")


with scratch("triagenote") as (url, env):
    print("\n== triage_note backfilled from the timeline (#533) ==")
    before, under = "5e4c7d921a8b", "1cf1e5773a98"
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", before], cwd=BACKEND,
                   env=env, capture_output=True, text=True, timeout=300, check=True)
    with connect(url) as con:
        pid = con.execute(
            "INSERT INTO projects (code, name, status, slack_delivery, created_at, updated_at) "
            "VALUES ('ACME', 'ACME example', 'active', 'site', now(), now()) RETURNING id"
        ).fetchone()[0]
        tid = con.execute(
            "INSERT INTO targets (project_id, host, kind, hacked, created_at, updated_at) "
            "VALUES (%s, 'www.acme.example', 'host', false, now(), now()) RETURNING id", (pid,)
        ).fetchone()[0]

        def vuln(title, triage):
            return con.execute(
                "INSERT INTO vulns (target_id, title, severity, status, triage, "
                "created_at, updated_at) VALUES (%s, %s, 'medium', 'open', %s, now(), now()) "
                "RETURNING id", (tid, title, triage)).fetchone()[0]
        plain = vuln("never triaged", "needs_investigating")
        noted = vuln("marked FP with a reason", "false_positive")
        bare = vuln("marked TP with no reason", "true_positive")
        moved = vuln("triaged, then changed out of band", "true_positive")
        twice = vuln("triaged twice, latest wins", "verified_benign")
        # The timeline shape `_set_triage` wrote before this revision.
        for at, vid, old, new_, why in (
                ("2026-01-01", noted, "needs_investigating", "false_positive",
                 "catch-all 200s"),
                ("2026-01-01", bare, "needs_investigating", "true_positive", None),
                ("2026-01-01", moved, "needs_investigating", "false_positive",
                 "explains the wrong verdict"),
                ("2026-01-01", twice, "needs_investigating", "false_positive", "first"),
                ("2026-01-02", twice, "false_positive", "verified_benign", "second")):
            con.execute(
                "INSERT INTO events (target_id, at, kind, summary, detail, actor, source) "
                "VALUES (%s, %s, 'vuln', %s, %s, 'root', %s)",
                (tid, at, f"some title: triage {old} → {new_}", why, f"vuln:{vid}"))

    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", under], cwd=BACKEND,
                       env=env, capture_output=True, text=True, timeout=300)
    check("upgrade over populated vulns succeeds", r.returncode == 0,
          (r.stderr or "")[-600:] if r.returncode else "")
    if r.returncode == 0:
        with connect(url) as con:
            got = {vid: (note, by, at is not None) for vid, note, by, at in con.execute(
                "SELECT id, triage_note, triage_by, triage_at FROM vulns")}
            check("an untriaged finding stays blank",
                  got[plain] == (None, None, False), str(got[plain]))
            check("a timeline note for the current verdict is copied with who and when",
                  got[noted] == ("catch-all 200s", "root", True), str(got[noted]))
            check("a verdict recorded without a reason gets who and when, no note",
                  got[bare] == (None, "root", True), str(got[bare]))
            check("a note for a verdict the finding no longer has is NOT copied",
                  got[moved] == (None, None, False), str(got[moved]))
            check("the latest entry is the one used",
                  got[twice] == ("second", "root", True), str(got[twice]))
        r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", before],
                           cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300)
        check("it downgrades cleanly", r.returncode == 0,
              (r.stderr or "")[-300:] if r.returncode else "")
        r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", under],
                           cwd=BACKEND, env=env, capture_output=True, text=True, timeout=300)
        check("and upgrades again", r.returncode == 0,
              (r.stderr or "")[-300:] if r.returncode else "")


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
raise SystemExit(1 if fail else 0)
