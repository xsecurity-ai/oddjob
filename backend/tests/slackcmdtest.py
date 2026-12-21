#!/usr/bin/env python3
"""The `/oddjob` slash command, and the verbosity filter it configures.

Two things are proved here, and both are the kind a socket test cannot
reach because the decisions are plain functions by design:

  1. The verbosity filter (`app/slack.py`). The matrix is exhaustive and
     pure -- which category of announcement each of the three levels
     hears -- because getting one cell wrong means a channel either goes
     silent on findings or never stops talking, and neither is visible
     until an engagement is running.

  2. The command handlers (`app/slackcmd.py`), driven directly against
     the real database with a hand-built `Authz`, so the share-aware
     confinement is checked against the ABSENCE of another engagement's
     data in the output -- not against the call merely returning. A read
     command run as an admin of engagement A, naming engagement B's host
     or finding id, must come back empty.
"""

# Run from anywhere: the suites import `app`, one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1; print(f"  PASS  {label}")
    else:
        fail += 1; print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:300].decode("utf-8", "replace")}


_LOOP = asyncio.new_event_loop()


def run(coro):
    return _LOOP.run_until_complete(coro)


import app.slack as sl  # noqa: E402
import app.slackcmd as cmd  # noqa: E402
from app.db import SessionLocal  # noqa: E402

# ==================================================================
# The verbosity filter -- pure, exhaustive
# ==================================================================
print("== effective level: project wins, else site, else debug ==")
check("project choice wins over site",
      sl._effective_verbosity("quality", "default") == "quality")
check("no project choice falls back to site",
      sl._effective_verbosity(None, "default") == "default")
check("blank project choice falls back to site",
      sl._effective_verbosity("", "default") == "default")
check("neither set is debug (today's behaviour)",
      sl._effective_verbosity(None, None) == "debug")
check("an unknown stored level is ignored, site used",
      sl._effective_verbosity("bogus", "quality") == "quality")
check("an unknown site default is ignored, debug used",
      sl._effective_verbosity(None, "bogus") == "debug")

print("\n== who hears what ==")
A = sl._verbosity_allows
# A recorded finding.
check("debug hears every finding", A("debug", "finding") is True)
check("default hears every finding", A("default", "finding") is True)
check("quality withholds an unverified finding",
      A("quality", "finding", verified=False) is False)
check("quality hears a finding that is already verified",
      A("quality", "finding", verified=True) is True)
# The "now verified" transition line.
check("only quality hears the verified-transition line",
      A("quality", "finding", transition=True) is True)
check("debug does NOT get a second line at verification",
      A("debug", "finding", transition=True) is False,
      "debug already heard it when it was recorded")
check("default does NOT get a second line at verification",
      A("default", "finding", transition=True) is False)
# Membership.
check("debug hears membership", A("debug", "membership") is True)
check("default hears membership", A("default", "membership") is True)
check("quality is silent on membership", A("quality", "membership") is False)
# Ghost / other.
check("only debug hears ghost lines", A("debug", "ghost") is True)
check("default is silent on ghost lines", A("default", "ghost") is False)
check("quality is silent on ghost lines", A("quality", "ghost") is False)
check("only debug hears a plain 'other' line", A("debug", "other") is True)
check("default is silent on 'other'", A("default", "other") is False)
check("an unknown category is treated as the quietest (debug only)",
      A("debug", "wat") is True and A("default", "wat") is False)

# ==================================================================
# slackcmd pure helpers
# ==================================================================
print("\n== command helpers ==")
check("admin satisfies a user requirement", cmd._need("admin", "user") is True)
check("user does not satisfy an admin requirement",
      cmd._need("user", "admin") is False)
check("readonly satisfies readonly", cmd._need("readonly", "readonly") is True)
check("no role satisfies nothing", cmd._need(None, "readonly") is False)

check("severity aliases fold to the stored value",
      cmd._SEV_ALIASES.get("crit") == "critical"
      and cmd._SEV_ALIASES.get("informational") == "info"
      and cmd._SEV_ALIASES.get("medium") == "medium")
check("an unknown severity word has no alias",
      cmd._SEV_ALIASES.get("spicy") is None)

check("a vuln link points at the finding pane, project upper-cased",
      cmd._ui_vuln("https://oddjob.example", "aaa", 7)
      == "https://oddjob.example/projects/AAA/vulns?finding=7")
check("a target link points at the host page",
      cmd._ui_target("https://oddjob.example/", "aaa", "web01.acme.example")
      == "https://oddjob.example/projects/AAA/targets/web01.acme.example")
check("no base URL means no link rather than a relative one",
      cmd._ui_target(None, "aaa", "h") is None
      and cmd._ui_ghosts(None, "aaa") is None)

# ==================================================================
# The handlers, against the real database
# ==================================================================
print("\n== two engagements, confined reads ==")
st, _ = call("/api/auth/setup", "POST",
             {"username": "admin", "password": "Sup3rSecret!pw",
              "email": "a@acme.example"})
st, tok = call("/api/auth/login", "POST",
               {"username": "admin", "password": "Sup3rSecret!pw"})
ADMIN = (tok or {}).get("access_token")
check("the site admin signs in", bool(ADMIN), str(st))

for code, host in (("AAA", "web01.acme.example"), ("BBB", "db01.corp.example")):
    call("/api/projects", "POST",
         {"code": code, "name": f"Engagement {code}", "client": code},
         token=ADMIN)
    call(f"/api/targets?project={code}", "POST", {"host": host}, token=ADMIN)
    call(f"/api/vulns?project={code}", "POST",
         {"host": host, "title": f"{code} only finding", "severity": "high"},
         token=ADMIN)
    call(f"/api/services?project={code}", "POST",
         {"host": host, "port": 443, "protocol": "tcp", "state": "open",
          "name": "https", "product": "nginx"}, token=ADMIN)

UI = "https://oddjob.example"
CFG = {"slack.verbosity": "debug", "site.base_url": UI,
       "slack.answer_questions": False}


async def _run_handler(coro_factory, code, role="admin"):
    """Open a session, build the authz, run one handler, return its text."""
    from sqlalchemy import select

    from app.models import Project, User
    from app.slackchat import Authz
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == code))).scalar_one()
        u = (await s.execute(
            select(User).where(User.username == "admin"))).scalar_one()
        az = Authz(True, user=u, project=pr, role=role, project_admin=True,
                   members=True, data_writes=True, slack_user_id="U1",
                   channel="C1")
        return await coro_factory(s, az)


async def _vuln_id(code):
    from sqlalchemy import select

    from app.models import Project, Target, Vuln
    from app.targetshare import in_project
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == code))).scalar_one()
        return (await s.execute(
            select(Vuln.id).join(Target, Target.id == Vuln.target_id)
            .where(in_project(pr.id)))).scalar_one()


# get_vulns
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_vulns(s, az, "high", UI), "AAA"))
check("get_vulns shows this engagement's finding",
      "AAA only finding" in out, out[:160])
check("get_vulns does NOT leak the other engagement",
      "BBB only finding" not in out and "db01.corp.example" not in out, out[:200])
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_vulns(s, az, "critical", UI), "AAA"))
check("get_vulns at an empty severity says none", "No *critical*" in out, out)
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_vulns(s, az, "nonsense", UI), "AAA"))
check("get_vulns rejects a non-severity word", "Usage" in out or "one of" in out)

# get_target -- own host present, other engagement's host invisible
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_target(s, az, "web01.acme.example", UI), "AAA"))
check("get_target shows an in-engagement host",
      "web01.acme.example" in out and "Open ports" in out, out[:200])
check("get_target links back with the project upper-cased",
      "/projects/AAA/targets/web01.acme.example" in out)
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_target(s, az, "db01.corp.example", UI), "AAA"))
check("get_target cannot see the OTHER engagement's host",
      "No target" in out, out[:160])

# get_vuln_by_id -- own id resolves, other engagement's id does not
aaa_vid = run(_vuln_id("AAA"))
bbb_vid = run(_vuln_id("BBB"))
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_vuln_by_id(s, az, str(aaa_vid), UI), "AAA"))
check("get_vuln_by_id resolves this engagement's finding",
      f"#{aaa_vid}" in out and "AAA only finding" in out, out[:160])
out = run(_run_handler(
    lambda s, az: cmd._cmd_get_vuln_by_id(s, az, str(bbb_vid), UI), "AAA"))
check("get_vuln_by_id refuses the OTHER engagement's id",
      "No finding" in out, out[:160])

print("\n== verbosity is written per project ==")
out = run(_run_handler(
    lambda s, az: cmd._cmd_verbosity(s, az, "quality", CFG), "AAA"))
check("setting verbosity confirms the new level",
      "quality" in out, out[:160])


async def _read_verbosity(code):
    from sqlalchemy import select

    from app.models import Project
    async with SessionLocal() as s:
        return (await s.execute(
            select(Project.slack_verbosity).where(
                Project.code == code))).scalar_one()


check("the project now stores quality",
      run(_read_verbosity("AAA")) == "quality")
check("the OTHER project is untouched (still the site default)",
      run(_read_verbosity("BBB")) is None)
# Showing with no argument does not require a write and reports the level.
out = run(_run_handler(
    lambda s, az: cmd._cmd_verbosity(s, az, "", CFG), "AAA", role="readonly"))
check("verbosity with no argument shows the level to a reader",
      "quality" in out, out[:160])
# A reader may not change it.
out = run(_run_handler(
    lambda s, az: cmd._cmd_verbosity(s, az, "default", CFG), "AAA",
    role="readonly"))
check("a reader cannot change verbosity",
      "needs the *user* role" in out and run(_read_verbosity("AAA")) == "quality")

print(f"\n{ok} passed, {fail} failed")
_LOOP.close()
_sys.exit(1 if fail else 0)
