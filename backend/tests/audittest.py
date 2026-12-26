"""The audit trail: /audit/log, /audit/json, and what must never reach them.

The point of these is not that the lines are formatted nicely. It is
that the trail RECORDS, that only a site admin can read it, and above
all that it does not become a place where credentials are written down.
An audit feature that logs a magic-link token has not added security, it
has moved an account takeover from "intercept an email" to "read a page
every site admin can open".
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import time as _time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

from _pg import connect as _pgconnect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8016")
#: The suite's own database, which runtests.py created for this run.
DB = os.environ.get("ODDJOB_DATABASE_URL", "")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1; print(f"  PASS  {label}")
    else:
        fail += 1; print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None, raw=False):
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            b = x.read()
            if raw:
                return x.status, b.decode("utf-8", "replace")
            return x.status, (json.loads(b) if b else None)
    except urllib.error.HTTPError as e:
        b = e.read()
        if raw:
            return e.code, b.decode("utf-8", "replace")
        try:
            return e.code, json.loads(b)
        except Exception:
            return e.code, b[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]

print("== only a site admin may read it ==")
st, _ = call("/audit/log", raw=True)
check("anonymous cannot read the log", st in (401, 403), f"status={st}")
st, _ = call("/audit/json")
check("anonymous cannot read the json", st in (401, 403), f"status={st}")

call("/api/users", "POST",
     {"username": "plain", "password": "plain-password-123"}, token=admin)
plain = call("/api/auth/login", "POST",
             {"username": "plain", "password": "plain-password-123"})[1]["access_token"]
# raw=True deliberately: this endpoint answers in TEXT, and parsing it
# as JSON would make a weakened gate crash the suite rather than fail
# this check, which is the one thing it is here to catch.
st, body = call("/audit/log", token=plain, raw=True)
check("an ordinary user is refused", st == 403, f"status={st} {str(body)[:80]}")
st, _ = call("/audit/json", token=plain)
check("and refused the json too", st == 403, f"status={st}")

print("\n== every request is recorded, with who and from where ==")
call("/api/projects", "POST",
     {"code": "AUD", "name": "Audited", "codename": "LANTERN"}, token=admin)
st, j = call("/audit/json?limit=500", token=admin)
check("the json reads", st == 200, f"status={st}")
entries = (j or {}).get("entries") or []
reqs = [e for e in entries if e["source"] == "middleware"]
check("requests are recorded", len(reqs) > 0, str(len(reqs)))
check("with a method and a path",
      all(e.get("method") and e.get("path") for e in reqs), str(reqs[:1])[:160])
check("with a status", all(isinstance(e.get("status"), int) for e in reqs),
      str(reqs[:1])[:160])
check("and the caller's address", any(e.get("ip") for e in reqs), str(reqs[:1])[:160])
named = [e for e in reqs if e.get("username") == "root"]
check("an authenticated request names the user", len(named) > 0,
      str([e.get("username") for e in reqs[:6]]))

print("\n== a refused request is recorded too ==")
# The entry most worth having. A middleware inside the gate never sees
# one, which is why this one sits outside it.
call("/api/projects", token=None)
st, j = call("/audit/json?limit=500", token=admin)
denied = [e for e in (j or {}).get("entries", [])
          if e.get("status") in (401, 403)]
check("a 401 lands in the trail", len(denied) > 0,
      str([e.get("status") for e in (j or {}).get("entries", [])[:8]]))

print("\n== credentials never reach the trail ==")
# Magic-link tokens travel in the URL PATH and are bearer credentials.
# Recording the path verbatim would put live account-takeover tokens in
# a table every site admin can read.
# Request entries go through the audit spool: one background writer,
# first in first out. A read straight after a request can beat the
# write, so wait until the log shows `n` redacted magic paths. Because
# the spool is FIFO, anything requested before the n-th of them is
# written too, which keeps the "not in the log" checks below honest
# instead of passing on a log that has not caught up yet.
REDACTED = "/api/auth/magic/<redacted>"


def log_with_redacted(n, timeout=10.0):
    deadline = _time.monotonic() + timeout
    while True:
        _, text = call("/audit/log?limit=1000", token=admin, raw=True)
        text = text or ""
        if text.count(REDACTED) >= n or _time.monotonic() > deadline:
            return text
        _time.sleep(0.1)


_, _before = call("/audit/log?limit=1000", token=admin, raw=True)
seen = (_before or "").count(REDACTED)
SECRET = "MAGICTOKENVALUEdoesnotappear0123456789"
call(f"/api/auth/magic/{SECRET}")
body = log_with_redacted(seen + 1)
check("the magic token is not in the log", SECRET not in body, body[:200])
check("and the path is kept, redacted", REDACTED in body, body[-400:])

QS = "SHOULDNEVERAPPEARqs"
call(f"/api/projects?bogus={QS}", token=admin)
# A second magic request as a marker: once it is in the log, the
# query-string request before it has been written as well.
call("/api/auth/magic/MARKERdoesnotappear9876543210")
body = log_with_redacted(seen + 2)
check("the marker after it was written", body.count(REDACTED) >= seen + 2,
      body[-400:])
check("query strings are never recorded", QS not in body, body[:200])

st, j = call("/audit/json?limit=1000", token=admin)
blob = json.dumps(j)
check("nor does the json carry them", QS not in blob and SECRET not in blob)
check("and no entry carries a request body",
      all("password" not in (e.get("detail") or "").lower()
          for e in (j or {}).get("entries", [])))

print("\n== backend operations are recorded, not just requests ==")
st, j = call("/audit/json?limit=1000&source=ui", token=admin)
acts = {e["action"] for e in (j or {}).get("entries", [])}
check("creating a project is an entry", "project.create" in acts, str(acts))
proj = [e for e in (j or {}).get("entries", []) if e["action"] == "project.create"]
check("naming the engagement it made",
      any(e.get("project") == "AUD" for e in proj), str(proj)[:200])
check("and who made it", any(e.get("username") == "root" for e in proj),
      str(proj)[:200])

call("/api/projects/AUD/acl", "POST", {"username": "plain", "role": "user"},
     token=admin)
st, j = call("/audit/json?limit=1000&action=project.member", token=admin)
mem = (j or {}).get("entries") or []
check("adding a team member is an entry", len(mem) > 0, str(j)[:160])
check("naming who was added and as what",
      any("plain" in (e.get("detail") or "") for e in mem), str(mem)[:200])

call("/api/projects/AUD/slack", "PUT", {"channel": "eng-lantern"}, token=admin)
st, j = call("/audit/json?limit=1000&action=project.slack", token=admin)
check("changing the slack destination is an entry",
      len((j or {}).get("entries") or []) > 0, str(j)[:160])

print("\n== filters ==")
st, j = call("/audit/json?limit=5", token=admin)
check("limit is honoured", len((j or {}).get("entries", [])) <= 5,
      str(len((j or {}).get("entries", []))))
st, j = call("/audit/json?source=middleware&limit=50", token=admin)
check("source filters", all(e["source"] == "middleware"
                            for e in (j or {}).get("entries", [])))
st, j = call("/audit/json?action=project&limit=50", token=admin)
check("action is a prefix match",
      all(e["action"].startswith("project") for e in (j or {}).get("entries", [])),
      str([e["action"] for e in (j or {}).get("entries", [])][:6]))
st, j = call("/audit/json?username=root&limit=50", token=admin)
check("username filters", all(e["username"] == "root"
                              for e in (j or {}).get("entries", [])))
st, j = call("/audit/json?limit=3", token=admin)
nb = (j or {}).get("next_before")
check("a full page offers somewhere to page from", nb is not None, str(j)[:120])
st, j2 = call(f"/audit/json?limit=3&before={nb}", token=admin)
check("and paging back returns older entries",
      all(e["id"] < nb for e in (j2 or {}).get("entries", [])),
      str([e["id"] for e in (j2 or {}).get("entries", [])]))

print("\n== static noise is not recorded ==")
st, body = call("/audit/log?limit=1000", token=admin, raw=True)
check("assets are skipped", "/assets/" not in body)
check("and the health probe is not an action", "/healthz" not in body)

print("\n== retention ==")
st, s = call("/api/settings", token=admin)
vals = (s or {}).get("values") or {}
check("the window defaults to 7 days", vals.get("audit.retain_days") == 7,
      str(vals.get("audit.retain_days")))
st, j = call("/audit/json?limit=1", token=admin)
check("and the json says what it is", (j or {}).get("retain_days") == 7,
      str((j or {}).get("retain_days")))
st, _ = call("/api/settings", "PATCH",
             {"values": {"audit.retain_days": 30}}, token=admin)
st, j = call("/audit/json?limit=1", token=admin)
check("a changed window is reflected", (j or {}).get("retain_days") == 30,
      str((j or {}).get("retain_days")))

# It has to be reachable from Site Config, or "configurable" means
# "editable by someone who reads the source".
st, s = call("/api/settings", token=admin)
spec = next((x for x in (s or {}).get("spec", [])
             if x.get("key") == "audit.retain_days"), None)
check("it is offered in Site Config", spec is not None, str(spec))
check("in the Site group, as a number, defaulting to 7",
      spec and spec.get("group") == "Site" and spec.get("type") == "number"
      and spec.get("default") == 7, str(spec))

# 0 would delete the entry recording the change that set it, so it is
# read as a mistake rather than obeyed.
for bad in (0, -5):
    call("/api/settings", "PATCH",
         {"values": {"audit.retain_days": bad}}, token=admin)
    st, j = call("/audit/json?limit=1", token=admin)
    check(f"a window of {bad} falls back to the default, not to nothing",
          (j or {}).get("retain_days") == 7, str((j or {}).get("retain_days")))
call("/api/settings", "PATCH",
     {"values": {"audit.retain_days": 30}}, token=admin)

if DB:
    # Reach into the suite's own database to age an entry, which is
    # the only way to test a window measured in days without waiting one.
    con = _pgconnect()
    old = datetime.now(UTC) - timedelta(days=99)
    con.execute("INSERT INTO audit_events (at, source, action, detail) "
                "VALUES (%s,%s,%s,%s)", (old, "backend", "test.ancient", "aged"))
    con.commit()
    n_before = con.execute("SELECT COUNT(*) FROM audit_events "
                           "WHERE action='test.ancient'").fetchone()[0]
    con.close()
    check("an aged entry can be planted", n_before == 1, str(n_before))

    import asyncio

    from app.audit import prune
    from app.db import SessionLocal

    async def _sweep():
        async with SessionLocal() as s:
            return await prune(s, 7)
    removed = asyncio.run(_sweep())
    check("the sweep removes what is past the window", removed >= 1, str(removed))

    con = _pgconnect()
    left = con.execute("SELECT COUNT(*) FROM audit_events "
                       "WHERE action='test.ancient'").fetchone()[0]
    recent = con.execute("SELECT COUNT(*) FROM audit_events "
                         "WHERE action='project.create'").fetchone()[0]
    con.close()
    check("the aged entry is gone", left == 0, str(left))
    check("and today's entries are untouched", recent >= 1, str(recent))

    # 0 would mean "keep nothing", which would delete the entry recording
    # the change that caused it. Treated as the default instead.
    async def _zero():
        async with SessionLocal() as s:
            return await prune(s, 0)
    check("a window of 0 does not empty the table",
          asyncio.run(_zero()) == 0 and recent >= 1)

print("\n== an oversized value cannot destroy what it is auditing ==")
# `source` is varchar(16) and was the one field `record` never clipped.
# With `commit=False` -- the default -- the row is only QUEUED, so an
# over-length value does not fail in `record`'s try/except. It fails in
# the caller's commit and rolls back the thing being audited: the
# project is not created, and the reason is the length of the log entry
# about it.
#
# Postgres enforces varchar widths, so "the caller survived" is itself
# the regression check; the value arriving CLIPPED is asserted as well,
# because that is the behaviour that makes it survive.
if DB:
    import asyncio as _aio2

    from app.audit import _WIDTH, record
    from app.db import SessionLocal as _SL

    check("the widths are read off the model, not retyped",
          _WIDTH.get("source") == 16 and _WIDTH.get("method") == 8
          and _WIDTH.get("username") == 128, str(sorted(_WIDTH.items())))

    async def _oversized():
        async with _SL() as s:
            # Deliberately through the caller's transaction, commit=False,
            # which is the path that used to take the caller down with it.
            await record(s, "x" * 200, "y" * 200,
                         username="u" * 400, ip="192.0.2.4",
                         method="PROPPATCH-AND-THEN-SOME",
                         project_code="p" * 400, detail="d" * 9000)
            await s.commit()
            return True
    survived = _aio2.run(_oversized())
    check("the caller's commit goes through", survived is True)

    con = _pgconnect()
    row = con.execute(
        "SELECT source, action, username, method, project_code, "
        "length(detail) FROM audit_events WHERE source LIKE 'xxx%' "
        "ORDER BY id DESC LIMIT 1").fetchone()
    con.close()
    check("the entry was written at all", row is not None)
    if row:
        src, act, usr, meth, pcode, dlen = row
        check("source is clipped to its column", len(src) == 16, f"{len(src)}")
        check("action is clipped to its column", len(act) == 64, f"{len(act)}")
        check("username is clipped to its column", len(usr) == 128, f"{len(usr)}")
        # varchar(8), and PROPPATCH is nine characters -- a real WebDAV
        # method overflows this column without any help from an attacker.
        check("method is clipped to its column", len(meth) == 8, f"{len(meth)}")
        check("project_code is clipped to its column",
              len(pcode) == 64, f"{len(pcode)}")
        check("detail keeps its policy cap", dlen == 4000, f"{dlen}")

    # A long path must not reach the column either. Short segments on
    # purpose: one long opaque segment is replaced by `<redacted>`,
    # which SHORTENS the path, so a single 4000-character segment
    # arrives as 15 characters and proves nothing about length at all.
    # Many two-character segments are left alone and stay long.
    async def _longpath():
        async with _SL() as s:
            await record(s, "backend", "test.longpath",
                         path="/api/" + "ab/" * 900)
            await s.commit()
    _aio2.run(_longpath())
    con = _pgconnect()
    plen = con.execute("SELECT length(path) FROM audit_events "
                       "WHERE action='test.longpath'").fetchone()[0]
    con.close()
    check("path is clipped to its column", plen == 512, str(plen))

    # Falsy must stay NULL rather than becoming an empty string: the
    # filters and the log reader both treat "" as a value.
    async def _empty():
        async with _SL() as s:
            await record(s, "backend", "test.empty",
                         username="", method="", project_code="")
            await s.commit()
    _aio2.run(_empty())
    con = _pgconnect()
    nulls = con.execute(
        "SELECT username IS NULL, method IS NULL, project_code IS NULL "
        "FROM audit_events WHERE action='test.empty'").fetchone()
    con.close()
    check("an empty field is still NULL, not an empty string",
          nulls == (1, 1, 1), str(nulls))

    # Housekeeping: these are deliberate junk rows and the suite goes on
    # to assert things about what the trail contains.
    con = _pgconnect()
    con.execute("DELETE FROM audit_events WHERE source LIKE 'xxx%' "
                "OR action IN ('test.longpath','test.empty')")
    con.commit()
    con.close()

    async def _ok_still():
        async with _SL() as s:
            await record(s, "backend", "test.normal", detail="unremarkable")
            await s.commit()
    _aio2.run(_ok_still())
    con = _pgconnect()
    normal = con.execute("SELECT source, action FROM audit_events "
                         "WHERE action='test.normal'").fetchone()
    con.execute("DELETE FROM audit_events WHERE action='test.normal'")
    con.commit()
    con.close()
    check("an ordinary entry is untouched by any of this",
          normal == ("backend", "test.normal"), str(normal))

print("\n== each origin is addressable on its own ==")
# The common narrowing, as a URL rather than a query whose spelling has
# to be remembered. Same handlers, same filters; the path pins `source`.
for origin in ("middleware", "ui", "ghost", "backend"):
    st, j = call(f"/audit/{origin}/json?limit=200", token=admin)
    check(f"/audit/{origin}/json answers", st == 200, f"status={st}")
    check(f"/audit/{origin}/json returns only {origin}",
          all(e["source"] == origin for e in (j or {}).get("entries", [])),
          str({e["source"] for e in (j or {}).get("entries", [])}))
    check(f"/audit/{origin}/json says which origin it pinned",
          (j or {}).get("source") == origin, str((j or {}).get("source")))
    st, body = call(f"/audit/{origin}/log?limit=200", token=admin, raw=True)
    check(f"/audit/{origin}/log answers as text",
          st == 200 and body.startswith("#"), body[:70])
    check(f"/audit/{origin}/log says it is narrowed",
          f"[{origin} only]" in body, body[:120])

# The path is the more specific statement of intent, so it wins. A
# query that disagreed used to be the kind of thing that silently
# returned the wrong rows.
st, j = call("/audit/ghost/json?source=ui&limit=50", token=admin)
check("the path beats a contradicting ?source=",
      all(e["source"] == "ghost" for e in (j or {}).get("entries", []))
      and (j or {}).get("source") == "ghost", str(j)[:140])

# An empty page for a typo looks exactly like a quiet day, which is the
# wrong thing for an audit tool to imply.
st, r = call("/audit/ghost-agent/json", token=admin)
check("an unknown origin is a 404, not an empty page", st == 404, f"status={st}")
check("and the 404 names the valid origins",
      all(w in str(r) for w in ("middleware", "ui", "ghost", "backend")), str(r)[:170])

st, r = call("/audit/ghost/json")
check("the per-origin routes are admin-only too", st in (401, 403), f"status={st}")
st, r = call("/audit/ui/json", token=plain)
check("and refuse an ordinary user", st == 403, f"status={st}")

print("\n== the text view ==")
st, body = call("/audit/log?limit=20", token=admin, raw=True)
check("it reads as text", st == 200 and body.startswith("#"), body[:80])
check("and says what it does not record",
      "never recorded" in body, body[:300])

print("\n== every documented type answers in both formats ==")
# The contract is /audit/$type/$format for four types and two formats.
# A combination that 404s is a documented URL that does not exist.
for t in ("ui", "backend", "middleware", "ghost"):
    st, _ = call(f"/audit/{t}/json", token=admin)
    check(f"/audit/{t}/json", st == 200, f"status={st}")
    st, b = call(f"/audit/{t}/log", token=admin, raw=True)
    check(f"/audit/{t}/log", st == 200 and b.startswith("#"),
          f"status={st} {str(b)[:60]}")


def entries(src=None, action=None, tok=admin):
    q = f"/audit/{src}/json" if src else "/audit/json"
    q += f"?limit=500{'&action=' + action if action else ''}"
    return (call(q, token=tok)[1] or {}).get("entries", [])


print("\n== destructive things leave a record that outlives them ==")
# The case this was built for. Deleting a project destroys its targets,
# its findings and its timeline, so the audit entry is the ONLY place
# that still says the engagement existed.
call("/api/projects", "POST", {"code": "GONE", "name": "Doomed"}, token=admin)
call("/api/targets?project=GONE", "POST",
     {"host": "a.acme.example"}, token=admin)
call("/api/targets?project=GONE", "POST",
     {"host": "b.acme.example"}, token=admin)
st, _ = call("/api/projects/GONE?confirm=GONE", "DELETE", token=admin)
check("the project is gone", st == 204, f"status={st}")

es = entries("ui", "project.delete")
check("and its deletion is recorded", len(es) == 1, str(es)[:140])
check("by whom", es and es[0]["username"] == "root", str(es)[:120])
check("naming the engagement, which no longer exists anywhere else",
      es and es[0]["project"] == "GONE" and "Doomed" in (es[0]["detail"] or ""),
      str(es)[:200])
check("and how much went with it",
      es and "2 targets" in (es[0]["detail"] or ""), str(es)[:200])

print("\n== merging records what was absorbed ==")
call("/api/projects", "POST", {"code": "MRGA", "name": "Merge audit"}, token=admin)
for h in ("198.51.100.9", "web.acme.example"):
    call("/api/targets?project=MRGA", "POST", {"host": h}, token=admin)
st, _ = call("/api/enumerate/merge?project=MRGA&host=198.51.100.9", "POST",
             {"into": "web.acme.example", "confirm": True}, token=admin)
check("the merge went through", st == 200, f"status={st}")
es = entries("ui", "target.merge")
check("and is in the trail, not only on the surviving target",
      es and "198.51.100.9" in (es[0]["detail"] or ""), str(es)[:180])

print("\n== settings record the key, never the value ==")
# Short on purpose. The repo's own secret scanner matches
# `xoxb-[A-Za-z0-9-]{20,}`, and a longer fake here fails that check —
# correctly: a scanner that can tell this from a real token could be
# told the same thing by somebody committing a real one. What the test
# needs is a value it can search the audit log for, not a realistic
# length.
SECRET = "xoxb-never-logged"
call("/api/settings", "PATCH", {"values": {"slack.bot_token": SECRET}},
     token=admin)
es = entries("ui", "settings.update")
check("the change is recorded", es, str(es)[:120])
check("naming which key moved",
      es and "slack.bot_token" in (es[0]["detail"] or ""), str(es)[:160])
# The whole point. Every site admin can read this table.
whole = call("/audit/log?limit=2000", token=admin, raw=True)[1]
check("and the token itself appears nowhere in the log",
      SECRET not in str(whole), "LEAKED")
check("nor anywhere in the json",
      SECRET not in json.dumps(entries()), "LEAKED")

print("\n== a failed sign-in is recorded, the password is not ==")
PW = "wrong-password-never-logged"
call("/api/auth/login", "POST", {"username": "root", "password": PW})
es = entries("ui", "auth.login.fail")
check("the failure is recorded", es, str(es)[:120])
check("with the username that was tried",
      es and es[0]["username"] == "root", str(es)[:120])
whole = call("/audit/log?limit=2000", token=admin, raw=True)[1]
check("and the attempted password is nowhere in it",
      PW not in str(whole), "LEAKED")
# A real sign-in too, or the log only ever shows failures and a normal
# session looks like an absence.
check("a successful sign-in is recorded as well",
      entries("ui", "auth.login"), "none")

print("\n== the backend records what it does on its own ==")
es = entries("backend")
check("startup is in the trail",
      any(e["action"] == "server.start" for e in es), str(es)[:160])
check("attributed to no person, because none was involved",
      all(e["username"] is None for e in es if e["action"] == "server.start"),
      str(es)[:160])

print("\n== a logged value cannot forge a log line ==")
# This is the audit log. A newline in a logged field lets a caller
# invent an entry nobody wrote, and a forged entry here is not cosmetic
# -- it is evidence. Sanitised at the logging site, because the callers
# are the part that keeps changing.
from app.audit import for_log  # noqa: E402

_forged = "scan\n2026-01-01 12:00:00 INFO  authorised by root"
check("a newline cannot start a second line",
      "\n" not in for_log(_forged), repr(for_log(_forged))[:90])
check("and the text is still readable, not dropped",
      "authorised by root" in for_log(_forged), repr(for_log(_forged))[:90])
for _ch, _name in [("\r", "carriage return"), ("\x1b", "escape"),
                   ("\x00", "null")]:
    check(f"a {_name} is escaped", _ch not in for_log(f"a{_ch}b"),
          repr(for_log(f"a{_ch}b")))
check("ordinary text is left alone", for_log("nmap.bulk") == "nmap.bulk",
      for_log("nmap.bulk"))
check("and it is bounded, so one field cannot flood the log",
      len(for_log("x" * 5000)) <= 200, str(len(for_log("x" * 5000))))

print("\n== audit search looks in more than the message ==")
# The thing half-remembered is as often the username, the path or the
# address as the detail text, and one search box that only reads one
# column trains people not to use it.
st, r = call("/audit/json?q=auth&limit=50", token=admin)
check("a free-text search is accepted", st == 200, f"status={st}")
_hits = (r or {}).get("entries", [])
check("and finds entries", len(_hits) > 0, str(r)[:120])
check("matching on any of the columns a person would type",
      all(any("auth" in str(e.get(k) or "").lower()
              for k in ("action", "username", "detail", "path", "project", "ip"))
          for e in _hits),
      str(_hits[:1])[:200])

st, r = call("/audit/json?q=zzz-definitely-not-present-anywhere", token=admin)
check("a search matching nothing returns nothing, not everything",
      st == 200 and (r or {}).get("entries") == [], str(r)[:120])

print("\n== audit export ==")
st, body = call("/audit/csv?limit=5", token=admin, raw=True)
check("csv exports", st == 200, f"status={st}")
_lines = [l for l in (body or "").splitlines() if l.strip()]
check("with a fixed header row",
      _lines and _lines[0].startswith("at,id,source,action,username"),
      (_lines[0] if _lines else "")[:80])
# Exporting must honour the filters. Someone who narrowed to one user
# and one afternoon means that afternoon; 5,000 unrelated rows is a
# different document.
st, filtered = call("/audit/csv?q=zzz-definitely-not-present-anywhere",
                    token=admin, raw=True)
_flines = [l for l in (filtered or "").splitlines() if l.strip()]
check("and exports what the filters select, not the whole table",
      len(_flines) == 1, f"{len(_flines)} line(s) for a filter matching nothing")

st, _ = call("/audit/csv?limit=5")
check("export needs a session", st in (401, 403), f"status={st}")

print("\n== the health page ==")
st, h = call("/api/health/site", token=admin)
check("site health is served to a site admin", st == 200, f"status={st}")
for _k in ("database", "cve_feed", "exploit_feed", "slack", "smtp",
           "ghosts", "audit", "server"):
    check(f"it reports {_k}", _k in (h or {}), str(list((h or {}).keys()))[:120])
check("the database is reachable and says how fast",
      (h or {}).get("database", {}).get("state") == "ok"
      and "latency_ms" in (h or {}).get("database", {}),
      str((h or {}).get("database"))[:140])

# Never just two states. A subsystem nothing has ever used is not
# healthy and is not broken, and reporting it as either is how a page
# earns the habit of being ignored.
check("a subsystem that has never run says so, rather than reading green",
      (h or {}).get("slack", {}).get("state") == "unused",
      str((h or {}).get("slack"))[:140])
check("and says why it is unused",
      (h or {}).get("slack", {}).get("note"),
      str((h or {}).get("slack"))[:140])

# The background loops. Both fail silently when they fail: a crashed
# asyncio task leaves the app healthy, every endpoint answering, and
# nothing happening. For standing orders that means an operator
# believing their estate is being enumerated and scanned when it is
# not — worse than the feature being off, because off is visible on
# the Targets screen and this is not.
_w = (h or {}).get("workers", {})
check("health reports the background loops", set(_w)
      >= {"standing_orders", "remediation"}, str(list(_w))[:120])
check("standing orders is running in this process",
      _w.get("standing_orders", {}).get("running") is True, str(_w)[:200])
# `last` and not only `running`: a loop can be alive and idle for a
# reason worth reading, and "running: true" alone does not tell an
# operator whether anything is actually being queued.
check("...and says what it last did",
      _w.get("standing_orders", {}).get("last") is not None, str(_w)[:200])
check("a loop that is alive is not reported as stopped",
      "stopped" not in _w.get("standing_orders", {}), str(_w)[:200])

st, _ = call("/api/health/site")
check("health needs a session", st in (401, 403), f"status={st}")

print("\n== versions ==")
# The version is decided in exactly one place — VERSION at the
# repository root — and both halves of this application read it rather
# than carrying a literal of their own. These assert the reading, not
# the number: hard-coding 0.0.1 here would make this file the second
# place the version is written down, which is the thing the whole
# arrangement exists to prevent.
import re as _re  # noqa: E402

from app.servicehealth import fleet_versions as _fv  # noqa: E402
from app.servicehealth import semver_key as _sk  # noqa: E402
from app.version import VERSION as _VER  # noqa: E402

_srv = (h or {}).get("server", {})
check("the health page reports the Oddjob version",
      _srv.get("version") == _VER, str(_srv.get("version")))
check("which is semver, with at most a -dev-<commit time> pre-release",
      bool(_re.fullmatch(r"\d+\.\d+\.\d+(-dev-(\d+|unknown))?", _srv.get("version") or "")),
      str(_srv.get("version")))
# Stated by the server rather than left for the UI to spot a substring.
check("and says plainly whether this is an unreleased build",
      _srv.get("dev") == ("-dev-" in (_srv.get("version") or "")),
      f"version={_srv.get('version')} dev={_srv.get('dev')}")

_dv = (h or {}).get("ghosts", {}).get("versions")
check("the fleet's versions are summarised on the health page",
      isinstance(_dv, dict) and isinstance(_dv.get("versions"), list),
      str(_dv)[:140])
check("and the summary knows what the server is running",
      (_dv or {}).get("server_version") == _VER, str((_dv or {}).get("server_version")))
check("every ghost row carries its reported version, or null",
      all("version" in d for d in (h or {}).get("ghosts", {}).get("ghosts", [])),
      str((h or {}).get("ghosts", {}).get("ghosts"))[:140])

# The aggregate itself, as a pure function, because the interesting
# cases are a mixed fleet and the server has one ghost at best.
_f = _fv(["0.0.1", "0.0.1", "0.1.0", None, "", "dev"], server_version="0.0.1")
check("every version in use gets its own row", _f["distinct"] == 3, str(_f["versions"]))
check("with a count, so a split fleet is visible rather than averaged",
      [(r["version"], r["count"]) for r in _f["versions"]][0] == ("0.1.0", 1),
      str(_f["versions"]))
check("a ghost that has reported nothing is counted apart",
      _f["unreported"] == 2, str(_f))
check("and is never folded into a version bucket",
      sum(r["count"] for r in _f["versions"]) == 4, str(_f["versions"]))
check("the newest is the newest PARSEABLE version, not the last row",
      _f["newest"] == "0.1.0", str(_f["newest"]))
check("an unorderable version sorts last rather than reading as oldest",
      _f["versions"][-1]["version"] == "dev", str(_f["versions"]))
check("rows say whether they match the server",
      [r["matches_server"] for r in _f["versions"]] == [False, True, False],
      str(_f["versions"]))
check("and how much of the fleet does", _f["matching_server"] == 2, str(_f))
# Yellow, not red. Neither a split fleet nor a silent ghost is an
# outage, and calling them failing is how a page teaches people to
# stop looking at it.
check("a split fleet is flagged without being called failing",
      _f["state"] == "attention", str(_f["state"]))
check("one version, every ghost reporting, is ok",
      _fv(["0.1.0", "0.1.0"])["state"] == "ok", str(_fv(["0.1.0", "0.1.0"])))
check("no ghosts at all is 'never used', not 'ok'",
      _fv([])["state"] == "unused" and _fv([])["newest"] is None, str(_fv([])))
check("a dev build is marked as one",
      _fv(["0.0.1-dev-1759900000"])["versions"][0]["dev"] is True,
      str(_fv(["0.0.1-dev-1759900000"])["versions"]))

# Semver precedence, which differs from a string sort in the two ways
# that bite: the tenth minor release, and a pre-release of a version
# sorting below the release of it.
check("0.10.0 is newer than 0.9.0", _sk("0.10.0") > _sk("0.9.0"))
check("a -dev- build of 0.0.1 is OLDER than 0.0.1",
      _sk("0.0.1-dev-1759900000") < _sk("0.0.1"))
check("and newer than 0.0.0", _sk("0.0.1-dev-1759900000") > _sk("0.0.0"))
check("anything unparseable sorts below everything that parses",
      _sk("dev") < _sk("0.0.0") and _sk("v0.1.0-14-gdeadbee") < _sk("0.0.0"))
check("rc.2 beats rc.10 on a string sort and loses here",
      _sk("1.0.0-rc.10") > _sk("1.0.0-rc.2"))
check("build metadata does not change precedence",
      _sk("1.0.0+abc") == _sk("1.0.0"))

print("\n== health is recorded from inside the send, not at its call sites ==")
# There are ten slack.post call sites and four send_mail ones. Recording
# at each is how one gets forgotten, and the forgotten one is the path
# whose silence nobody notices.
import asyncio as _aio  # noqa: E402

from app import servicehealth as _sh  # noqa: E402
from app import slack as _slack
from app.db import SessionLocal as _SL  # noqa: E402
from app.models import ServiceHealth as _SH  # noqa: E402


async def _post_with(stub):
    real, _slack._call = _slack._call, stub
    try:
        return await _slack.post("xoxb-test", "#chan", "hello")
    finally:
        _slack._call = real


async def _row():
    async with _SL() as s:
        return await s.get(_SH, "slack")


async def _boom(*a, **k):
    raise RuntimeError("channel_not_found")


async def _fine(*a, **k):
    return {"ok": True, "ts": "1.2", "channel": "C1"}


_r = _aio.run(_post_with(_boom))
check("a failed post is reported as failed", _r.ok is False, str(_r))
_row1 = _aio.run(_row())
check("and recorded without touching the call site",
      _row1 is not None and _row1.error_count == 1, str(_row1 and _row1.error_count))
check("with the reason kept", "channel_not_found" in (_row1.last_error or ""),
      str(_row1.last_error)[:80])
# The channel, never the text: a finding's title names a client's host,
# and every site admin reads this page.
check("and the channel, not the message", _row1.last_detail == "post to #chan",
      str(_row1.last_detail))
check("the message body is never stored",
      "hello" not in str(_row1.last_detail) + str(_row1.last_error or ""),
      str(_row1.last_detail))

_aio.run(_post_with(_fine))
_row2 = _aio.run(_row())
check("a later success is recorded", _row2.ok_count == 1, str(_row2.ok_count))
check("and the earlier failure is NOT cleared — intermittent faults are "
      "exactly what gets missed",
      "channel_not_found" in (_row2.last_error or ""), str(_row2.last_error)[:80])
check("though the state reads healthy again",
      _sh.describe(_row2)["state"] == "ok", _sh.describe(_row2)["state"])

# An unconfigured install is not a broken one.
_r = _aio.run(_slack.post(None, None, "x"))
check("an unconfigured slack records nothing at all",
      _r.ok is False and _aio.run(_row()).ok_count == 1, str(_r.error))

check("a subsystem with no row is 'unused', not 'ok'",
      _sh.describe(None)["state"] == "unused", str(_sh.describe(None)))

# =====================================================================
# 24 hours of history, bucketed
# =====================================================================
print("\n--- the health cards' sparkline data ---")

from datetime import UTC as _UTC  # noqa: E402
from datetime import datetime as _dt  # noqa: E402
from datetime import timedelta as _td  # noqa: E402

_NOW = _dt(2026, 10, 13, 12, 0, tzinfo=_UTC)
_W = _td(hours=24)


def _pts(rows, buckets=24):
    return _sh.bucket_series(rows, _NOW, _W, buckets)


b = _pts([])
check("an empty history is still a full row of buckets",
      len(b) == 24, len(b))
# THE POINT OF KEEPING THE EMPTY ONES. A line drawn only where there
# is data compresses a quiet night to nothing and makes a steady
# trickle look like a spike -- the gaps are most of the information.
check("...every one of them empty rather than absent",
      all(p["ok"] == 0 and p["errors"] == 0 and p["latency"] is None
          for p in b))

# One error an hour ago and one twenty hours ago land in different
# buckets. The cumulative counter on the card says "2" for both.
b = _pts([(_NOW - _td(hours=1), 0, 1, None),
          (_NOW - _td(hours=20), 0, 1, None)])
hit = [i for i, p in enumerate(b) if p["errors"]]
check("two errors twenty hours apart are two buckets", len(hit) == 2, hit)
check("...the recent one last", hit[-1] == 23, hit)

# A measured zero and an unmeasured bucket are different facts, and
# joining across the second draws a dive to the floor that never
# happened.
b = _pts([(_NOW - _td(hours=1), 0, 0, 0.0)])
check("a measured zero is a zero", b[23]["latency"] == 0.0, b[23])
check("...and a bucket nobody measured is None, not zero",
      b[0]["latency"] is None, b[0])

# Averaged within the bucket, not last-write-wins: half an hour of
# polling is many samples and the card is showing the period.
b = _pts([(_NOW - _td(minutes=10), 0, 0, 10.0),
          (_NOW - _td(minutes=20), 0, 0, 20.0)])
check("several timings in one bucket average",
      b[23]["latency"] == 15.0 and b[23]["samples"] == 2, b[23])

# Outside the window is dropped rather than piled into the first
# bucket, which would draw a spike at the left edge of every chart.
b = _pts([(_NOW - _td(hours=48), 0, 1, None)])
check("anything older than the window is dropped",
      sum(p["errors"] for p in b) == 0, [p["errors"] for p in b])

# A row stamped exactly now indexes one past the end without the
# clamp, and an IndexError on the health page is a poor way to find
# out the health page is broken.
b = _pts([(_NOW, 0, 1, None)])
check("a sample stamped exactly now lands in the last bucket",
      b[23]["errors"] == 1, [p["errors"] for p in b])

# Postgres hands these back aware and SQLite naive, from the same
# column. Comparing a naive one to `now()` raises.
b = _pts([(_dt(2026, 10, 13, 11, 0), 0, 1, None)])
check("a naive timestamp is read as UTC rather than raising",
      sum(p["errors"] for p in b) == 1, [p["errors"] for p in b])


# ---------------------------------------------------------------------
# The spool: the per-request line, moved off the request's own path.
#
# What matters here is not that it is faster. It is that it is still an
# audit trail: every entry that was offered is written, a full queue
# costs latency rather than entries, and a shutdown drains rather than
# discards. A batching writer that loses rows under load is worse than
# the slow one it replaced, because it only loses them when something
# interesting is happening.
# ---------------------------------------------------------------------
import asyncio as _aio

from app.audit import SPOOL_MAX, _row, _Spool


def _spooled(fn):
    """Run one coroutine on its own loop, with a spool that collects."""
    return _aio.run(fn())


# A spool nobody started must refuse politely rather than raise or
# swallow: the caller's fallback is a real write, so False is the
# answer that keeps the entry.
_idle = _Spool()
check("a spool that was never started refuses the entry",
      _idle.offer({"source": "middleware"}) is False)


class _Collect(_Spool):
    """A spool whose flush records the batches instead of writing them."""

    def __init__(self):
        super().__init__()
        self.batches = []

    async def _flush(self, rows):
        self.batches.append(list(rows))


async def _drains():
    sp = _Collect()
    sp.start()
    for i in range(50):
        sp.offer({"source": "middleware", "action": "request", "ms": i})
    await sp.stop()
    return sp


_sp = _spooled(_drains)
_written = [r for b in _sp.batches for r in b]
check("every offered entry is written", len(_written) == 50, len(_written))
check("and they keep their order",
      [r["ms"] for r in _written] == list(range(50)))
check("a backlog is written in batches, not one statement per row",
      max((len(b) for b in _sp.batches), default=0) > 1,
      [len(b) for b in _sp.batches])


async def _overflows():
    """A queue that fills must cost latency, never entries."""
    sp = _Collect()
    sp.start()
    # Nothing has run the drain task yet -- no await since start -- so
    # the queue fills exactly as it would behind a writer that stalled.
    refused = 0
    for i in range(SPOOL_MAX + 100):
        if not sp.offer({"source": "middleware", "ms": i}):
            refused += 1
    await sp.stop()
    return sp, refused


_sp2, _refused = _spooled(_overflows)
_kept = sum(len(b) for b in _sp2.batches)
check("past the high-water mark the spool refuses rather than drops",
      _refused == 100, _refused)
check("...and what it accepted it still wrote",
      _kept == SPOOL_MAX, f"{_kept} of {SPOOL_MAX}")
check("...and it says so, so a writer falling behind is visible",
      _sp2.overflowed == 100, _sp2.overflowed)
check("nothing is unaccounted for",
      _kept + _refused == SPOOL_MAX + 100, _kept + _refused)


class _Slow(_Collect):
    """A writer caught mid-flush, which is where a cancel loses rows."""

    async def _flush(self, rows):
        await _aio.sleep(0.05)
        await super()._flush(rows)


async def _stops_mid_flush():
    sp = _Slow()
    sp.start()
    for i in range(10):
        sp.offer({"source": "middleware", "action": "request", "ms": i})
    # Let the writer take the batch off the queue and get INTO the
    # flush, so the queue is empty and the only copy of those ten rows
    # is the list the writer is holding.
    await _aio.sleep(0.01)
    for i in range(10, 20):
        sp.offer({"source": "middleware", "action": "request", "ms": i})
    await sp.stop()
    return sp


_sp3 = _spooled(_stops_mid_flush)
_all3 = sorted(r["ms"] for b in _sp3.batches for r in b)
check("a shutdown during a write does not lose the batch being written",
      _all3 == list(range(20)), f"{len(_all3)} of 20: {_all3}")

# `offer` has to close the door before the drain finishes, or an entry
# accepted during the shutdown sits on a queue nobody will read again.
async def _refuses_after_stop():
    sp = _Collect()
    sp.start()
    await sp.stop()
    return sp.offer({"source": "middleware", "ms": 1})


check("a stopped spool refuses, so the caller writes it instead",
      _spooled(_refuses_after_stop) is False)


# `_row` is shared by both paths now. The historical bug was `source`
# being the one field `record` did not clip, which surfaced inside the
# CALLER's commit -- so the clip is the thing to pin down, on the one
# function both paths go through.
_long = _row("x" * 99, "a" * 999)
check("_row clips source to its column", len(_long["source"]) == 16,
      len(_long["source"]))
check("_row clips action to its column", len(_long["action"]) == 64,
      len(_long["action"]))


if DB:

    # A batch is all-or-nothing, so one row the database refuses would
    # take every good entry beside it down with it. `_flush` retries
    # singly for exactly that case; this plants the bad row.
    async def _poisoned():
        sp = _Spool()
        now = datetime.now(UTC)
        good = [_row("backend", "spool.good", detail=f"n{i}") for i in range(4)]
        for g in good:
            g["at"] = now
        bad = _row("backend", "spool.bad")
        bad["source"] = None                 # NOT NULL; the batch fails
        bad["at"] = now
        await sp._flush([good[0], good[1], bad, good[2], good[3]])

    _aio.run(_poisoned())
    con = _pgconnect()
    _good = con.execute("SELECT COUNT(*) FROM audit_events "
                        "WHERE action='spool.good'").fetchone()[0]
    _bad = con.execute("SELECT COUNT(*) FROM audit_events "
                       "WHERE action='spool.bad'").fetchone()[0]
    con.close()
    check("one row the database refuses does not take the batch with it",
          _good == 4, f"{_good} of 4 survived")
    check("...and the row that was refused is simply absent", _bad == 0, _bad)

    # End to end: the middleware's line still reaches the table, by
    # whichever path it took. The unit tests above prove the spool's
    # bookkeeping; this proves it is wired to a real database.
    _probe = "/api/zz-spool-probe"
    call(_probe)
    _seen = 0
    for _ in range(50):                      # up to 5s; it is asynchronous now
        con = _pgconnect()
        _seen = con.execute("SELECT COUNT(*) FROM audit_events "
                            "WHERE path=%s", (_probe,)).fetchone()[0]
        con.close()
        if _seen:
            break
        _time.sleep(0.1)
    check("a request still lands in the trail once the spool has run",
          _seen >= 1, f"{_seen} entries for {_probe}")

    # The entry says when the REQUEST happened. Stamped at flush time a
    # burst would compress into one instant and reorder against
    # everything `record` wrote synchronously beside it.
    con = _pgconnect()
    _at = con.execute("SELECT at FROM audit_events WHERE path=%s LIMIT 1",
                      (_probe,)).fetchone()
    con.close()
    check("...stamped with the time of the request, not of the write",
          _at is not None and abs(
              (datetime.now(UTC)
               - _at[0]).total_seconds()) < 60, _at)

# ---------------------------------------------------------------------
# The mailer's cleanup must not eat the real error.
#
# `quit()` on a connection the server already dropped raises
# SMTPServerDisconnected("please run connect() first"). In a `finally`
# that REPLACES the genuine failure, so an operator whose password was
# rejected is told about the socket close instead -- which describes
# nothing they can act on, and is not even true of the send.
# ---------------------------------------------------------------------
import smtplib as _smtplib  # noqa: E402

from app import mailer as _mailer  # noqa: E402


class _DeadSMTP:
    """A server that drops the connection, as a real one does on error."""

    def __init__(self, *a, **k): pass
    def starttls(self, *a, **k): pass
    def login(self, *a, **k):
        raise _smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
    def send_message(self, *a, **k): pass
    def quit(self):
        raise _smtplib.SMTPServerDisconnected("please run connect() first")


_real_smtp = _mailer.smtplib.SMTP
_mailer.smtplib.SMTP = _DeadSMTP
try:
    _cfg = {"smtp.host": "smtp.invalid", "smtp.port": 587,
            "smtp.security": "starttls", "smtp.username": "u",
            "smtp.password": "p", "smtp.from_address": "a@acme.example"}
    try:
        _mailer._send_sync(_cfg, "b@acme.example", "s", "body")
        _raised = None
    except Exception as e:                       # noqa: BLE001
        _raised = e
finally:
    _mailer.smtplib.SMTP = _real_smtp

check("a failed login surfaces as the auth error, not the socket close",
      isinstance(_raised, _smtplib.SMTPAuthenticationError), type(_raised).__name__)
check("...and the message still names the real reason",
      "not accepted" in str(_raised), str(_raised)[:90])


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
