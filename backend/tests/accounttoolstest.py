"""The in-product agent's two test-account tools.

No server and no port: `build` defines closures and touches no database,
so a null session enumerates the surface; the two calls that do read are
given a project with no accounts in it, which is the empty case, and an
id that is not there, which is the unknown-account case -- the two
answers a model gets wrong by inventing one.

What is asserted here is the shape of the reply, because the rule this
feature lives by is that no secret leaves through a list or a tool: an
account row carries a label, an origin and a state, and a session leaves
as an opaque handle and nothing else. A description that promises a
secret, or a reply that contains one, fails here.

Everything runs on ONE event loop (`_main`): the engine's pool is
per-process, so a second `asyncio.run` picks up a connection opened on
the first and fails with asyncpg's "attached to a different loop".
"""
import asyncio as _aio
import json
import os  # noqa: E402
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from sqlalchemy import select as _sel  # noqa: E402

from app.agent.tools import MAX_ROWS  # noqa: E402
from app.agent.tools import build as _build  # noqa: E402
from app.db import SessionLocal as _SL  # noqa: E402
from app.models import Project as _P  # noqa: E402
from app.models import User as _U  # noqa: E402

# The suite's own database. runtests.py creates it and names it here;
# asserting against nothing would be the failure this file exists for.
if not os.environ.get("ODDJOB_DATABASE_URL"):
    raise SystemExit("ODDJOB_DATABASE_URL is not set; run this through "
                     "runtests.py, never directly")

passed = failed = 0
BOTH = ("list_test_accounts", "get_test_session")


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


async def _first(s, model):
    return (await s.execute(_sel(model).limit(1))).scalars().first()


async def _fixture(s):
    """A project with no test accounts in it, and a user.

    Seeded rather than assumed: this suite runs against a migrated but
    empty database, and "no accounts" is the case being asserted, so a
    project this suite makes is the honest fixture. `.example` codes, per
    the house rule about never putting a real client in the tree.
    """
    pr = await _first(s, _P)
    if pr is None:
        pr = _P(code="ACCTOOLS", name="Account tools", client="ACME")
        s.add(pr)
    u = await _first(s, _U)
    if u is None:
        u = _U(username="acctools", email="acctools@acme.example",
               full_name="Account Tools", password_hash="x")
        s.add(u)
    await s.commit()
    await s.refresh(pr)
    await s.refresh(u)
    return pr, u


async def _main():
    async with _SL() as s:
        pr, u = await _fixture(s)
        ro = {t.name: t for t in _build(s, pr, u, False, role="user")}
        rw = {t.name: t for t in _build(s, pr, u, True, role="user")}
        every = {t.name: t for t in _build(s, None, u, False,
                                           scope_ids=None, role="admin")}

        print("== catalog read and scoped session write ==")
        check("catalogue available without writes", "list_test_accounts" in ro and not ro["list_test_accounts"].writes)
        check("session task is absent without writes", "get_test_session" not in ro)
        check("session task is classified as a write", rw["get_test_session"].writes)

        print("\n== the descriptions do not promise a secret ==")
        for n in BOTH:
            d = rw[n].description.lower()
            check(f"{n} says no secret is returned", "no secret" in d, d[:90])
            check(f"{n} does not offer a password, cookie or cookie jar",
                  not any(w in d for w in (
                      "returns the password", "returns a password",
                      "returns the cookie", "returns a cookie",
                      "cookie jar is returned")), d[:160])
        d = rw["get_test_session"].description.lower()
        check("get_test_session describes the bounded visit, not general browsing",
              "same-origin" in d and "no secret, handle" in d, d[:200])
        check("list_test_accounts points at get_test_session",
              "get_test_session" in ro["list_test_accounts"].description, "")
        check("get_test_session requires an account_id",
              rw["get_test_session"].schema.get("required") == ["account_id"],
              rw["get_test_session"].schema.get("required"))
        check("list_test_accounts takes search, limit and origin",
              set(ro["list_test_accounts"].schema["properties"]) ==
              {"search", "limit", "origin"},
              sorted(ro["list_test_accounts"].schema["properties"]))
        check("MAX_ROWS is the ceiling the tool names",
              MAX_ROWS >= 100, MAX_ROWS)

        print("\n== a project with no accounts answers well-formed and "
              "empty ==")
        empty = await ro["list_test_accounts"].fn()
        check("list_test_accounts returns the _rows shape",
              isinstance(empty, dict)
              and set(empty) >= {"items", "returned", "total"},
              empty if not isinstance(empty, dict) else sorted(empty))
        check("...with no items and a zero total",
              empty.get("items") == [] and empty.get("total") == 0
              and empty.get("returned") == 0, empty)
        check("...and nothing claiming truncation", "truncated" not in empty,
              empty)
        filtered = await ro["list_test_accounts"].fn(
            search="nothing-matches-x", origin="https://app.acme.example")
        check("a search and origin filter answers the same shape",
              filtered.get("items") == [] and filtered.get("total") == 0,
              filtered)
        check("an over-cap limit is clamped, not refused",
              (await ro["list_test_accounts"].fn(limit=10 ** 6)).get("items")
              == [], "")

        print("\n== an unknown account is a 404, not an invented session ==")
        unknown = await rw["get_test_session"].fn(account_id=99999999)
        check("get_test_session for an unknown id is an error with status 404",
              isinstance(unknown, dict) and unknown.get("status") == 404
              and unknown.get("error"), unknown)
        check("...and the error names the project it looked in",
              pr.code in (unknown.get("error") or ""), unknown.get("error"))
        check("...and carries no session or handle",
              "session" not in unknown
              and "handle" not in json.dumps(unknown), unknown)
        bogus = await rw["get_test_session"].fn(account_id="not-an-id")
        check("a non-numeric account_id is the same 404, not a traceback",
              isinstance(bogus, dict) and bogus.get("status") == 404, bogus)
        check("read-only model cannot request a renewal", "get_test_session" not in ro)

        print("\n== nothing secret is in what these tools hand back ==")
        blob = json.dumps([empty, filtered, unknown, bogus]).lower()
        check("no value-shaped key in any reply",
              not any(k in blob for k in ('"password"', '"cookie"',
                                          '"secret"', '"sealed"')), blob[:200])

        print("\n== it is per engagement, and says so ==")
        listing = await every["list_test_accounts"].fn()
        check("list_test_accounts asks for a project instead of listing an "
              "estate",
              isinstance(listing, dict) and listing.get("error")
              and "items" not in listing, listing)
        check("no cross-project renewal without writes", "get_test_session" not in every)

        print("\n== a renewal queues a replay, and args carries no secret ==")
        await _renewal(s)


async def _renewal(s):
    """The `renew: true` path, end to end against a real row.

    A signin account in `authenticated` state with no live session is
    exactly the case renewal exists for. What is asserted is the task it
    queues: the kind, the four arguments, and that none of them is a
    password or a cookie -- `args` is rendered in full by the tasks list.
    """
    from app.browserkinds import REPLAY
    from app.models import AgentTask, TestAccount, TestAccountSecret

    # A replay opens the sealed values, so an install with no blob key is
    # refused -- correctly. The key is read at call time from the
    # environment, so a throwaway one here is the whole setup and leaves
    # the fixture honest about everything else.
    was = os.environ.get("ODDJOB_REPORT_KEY")
    os.environ["ODDJOB_REPORT_KEY"] = "6b" * 32     # 32 bytes of test key
    try:
        await _renewal_body(s)
    finally:
        if was is None:
            os.environ.pop("ODDJOB_REPORT_KEY", None)
        else:
            os.environ["ODDJOB_REPORT_KEY"] = was


async def _renewal_body(s):
    from app.browserkinds import REPLAY
    from app.models import AgentTask, TestAccount, TestAccountSecret

    pr, u = await _fixture(s)
    acct = TestAccount(project_id=pr.id, label="falcon user on app.acme.example",
                       origin="https://app.acme.example", kind="signin",
                       state="authenticated", state_detail="verified")
    acct.flow = json.dumps({
        "steps": [{"kind": "goto", "url": "https://app.acme.example/login"},
                  {"kind": "fill", "url": "https://app.acme.example/login",
                   "selector": "#password", "secret": "login.password"},
                  {"kind": "check", "url": "https://app.acme.example/",
                   "expect": "authenticated", "selector": "#who"}],
        "origins": ["https://app.acme.example"], "start_url": None,
        "recorded_by": "live"})
    acct.origins = json.dumps(["https://app.acme.example"])
    s.add(acct)
    await s.flush()                 # the id the secret row needs
    s.add(TestAccountSecret(account_id=acct.id, name="login.password",
                            sealed=b"\x00hunter2-in-the-sealed-store"))
    await s.commit()
    await s.refresh(acct)

    t = {x.name: x for x in _build(s, pr, u, True, role="admin")}
    legacy = next(row for row in (await t["list_test_accounts"].fn())["items"] if row["id"] == acct.id)
    check("a legacy sign-in flow stays renewable without a fresh trace validation",
          legacy["recorded"] and legacy["repeatable"] and legacy["can_renew"]
          and not legacy["has_trace"] and not legacy["replay_active"] and legacy["validation"] == "none", legacy)
    for path in ("https://other.acme.example/", "//other.acme.example", "/a/../b", "/x?password=abc", "/%2fhost", "/user:pw@app", "/x\\host", "/#x"):
        denied = await t["get_test_session"].fn(account_id=acct.id, visit_path=path)
        check("unsafe visit path refused", denied.get("status") == 422)
    for args in ({"account_id": 2**31}, {"account_id": acct.id, "agent_id": 2**31}):
        denied = await t["get_test_session"].fn(**args)
        check("out-of-range PostgreSQL identifier refused", denied.get("status") == 422)
    out = await t["get_test_session"].fn(account_id=acct.id, visit_path="/private/files")
    check("renewal answers with a queued task and the account",
          isinstance(out, dict) and out.get("task_id")
          and (out.get("account") or {}).get("id") == acct.id, out)
    check("ordinary Renew reports a replay in progress independently of validation",
          out["account"]["replay_active"] and out["account"]["validation"] == "none"
          and not out["account"]["can_renew"], out["account"])
    row = await s.get(AgentTask, out["task_id"])
    from app.models import AuditEvent
    queued_audit = (await s.execute(_sel(AuditEvent).where(AuditEvent.action == "testaccount.renew").order_by(AuditEvent.id.desc()).limit(1))).scalar_one()
    check("built-in renewal audit uses trusted agent context", queued_audit.source == "agent")
    check("...as a browser_replay", row is not None and row.kind == REPLAY,
          row.kind if row else None)
    a = json.loads(row.args) if row else {}
    check("...with url, account_id and step_count",
          set(a) == {"url", "account_id", "step_count"} and row.browser_visit_path == "/private/files"
          and a["account_id"] == acct.id and a["step_count"] == 3, a)
    check("...pointing at the application the scope gate must read",
          a.get("url") == "https://app.acme.example", a.get("url"))
    check("...queued for the pool, by this operator, at normal priority",
          row.agent_id is None and row.requested_by == u.id
          and row.priority == 0 and row.status == "queued",
          (row.agent_id, row.requested_by, row.priority, row.status))
    check("...and args holds no password, cookie or flow content",
          not any(w in row.args.lower() for w in
                  ("hunter2", "password", "cookie", "selector", "sealed")),
          row.args[:200])
    check("the tool reply carries no secret either",
          "hunter2" not in json.dumps(out).lower()
          and '"handle"' not in json.dumps(out).lower()
          and '"cookies"' not in json.dumps(out).lower(), out)
    duplicate = await t["get_test_session"].fn(account_id=acct.id)
    check("another renewal cannot race a queued sign-in", duplicate.get("status")==409)
    from app import credaccounts as ca, credsession
    from app.agent.tools import Focus
    from app.models import Agent, TestSessionHandle
    from datetime import timedelta

    first = Agent(project_id=pr.id, name="FALCON", callback_key_hash="synthetic-one")
    second = Agent(project_id=pr.id, name="FALCON2", callback_key_hash="synthetic-two")
    s.add_all([first, second]); await s.flush()
    jar = [{"name": "sid", "value": "synthetic-session-test", "domain": "app.acme.example", "path": "/"}]
    held = await ca.record_result(s, acct, state=credsession.STATE_AUTHENTICATED,
                                  detail="verified", agent_id=first.id, cookies=jar)
    check("session cookie is sealed at rest", b"synthetic-session-test" not in held.sealed)
    async def refused(label, status, call):
        try:
            await call
        except ca.Refused as e:
            check(label, e.status == status, e.status)
        else:
            check(label, False, "not refused")
    grant = await ca.issue_handle(s, held, agent_id=first.id, project_id=pr.id)
    token = grant["handle"]
    permit = (await s.execute(_sel(TestSessionHandle).where(TestSessionHandle.session_id==held.id))).scalar_one()
    check("only a hash of the grant is stored", token not in permit.token_hash and len(permit.token_hash)==64)
    def spend(agent=first.id, project=pr.id, origin=acct.origin, account=acct.id):
        return ca.redeem(s, project, token, agent_id=agent, holder="test", origin=origin, account_id=account)
    await refused("wrong Ghost cannot spend a grant", 403, spend(agent=second.id))
    await refused("wrong project cannot see a grant", 404, spend(project=pr.id+1000))
    await refused("wrong origin cannot spend a grant", 403, spend(origin="https://other.acme.example"))
    await refused("missing origin cannot spend a grant", 403, spend(origin=None))
    await refused("wrong account cannot spend a grant", 403, spend(account=acct.id+1000))
    material = await spend()
    check("the assigned Ghost gets the held jar", material["cookies"] == jar)
    await refused("a spent grant cannot be replayed", 410, spend())
    op = await ca.issue_handle(s, held, agent_id=None, user_id=u.id, project_id=pr.id)
    result = await ca.redeem(s, pr.id, op["handle"], agent_id=None, user_id=u.id,
                             holder="operator", origin=acct.origin)
    check("operator redemption never returns cookies", set(result)=={"account_id", "origin"})
    expired = await ca.issue_handle(s, held, agent_id=first.id, project_id=pr.id)
    token = expired["handle"]
    permit = (await s.execute(_sel(TestSessionHandle).where(TestSessionHandle.session_id==held.id).order_by(TestSessionHandle.id.desc()).limit(1))).scalar_one()
    permit.expires_at = ca._now() - timedelta(seconds=1)
    await refused("expired grant is refused", 410, spend())
    for rank in (None, "readonly"):
        restricted = {x.name:x for x in _build(s,pr,u,True,role=rank)}
        outcome = await restricted["get_test_session"].fn(account_id=acct.id)
        check(f"{rank or 'unknown'} role cannot obtain a grant", outcome.get("status")==403)
        listing = await restricted["list_test_accounts"].fn()
        check(f"{rank or 'unknown'} catalogue role enforced", (listing.get("status") == 403) if rank is None else bool(listing.get("items")))
    focused = {x.name:x for x in _build(s,pr,u,True,role="user",focus=Focus(1,"other.acme.example",frozenset({"other.acme.example"})))}
    outcome = await focused["get_test_session"].fn(account_id=acct.id)
    check("target-bound assistant cannot get another origin's grant", outcome.get("status")==403)
    outcome = await focused["ghost_task_status"].fn(task_id=row.id)
    check("target-bound assistant cannot fetch another origin's browser result", outcome.get("status")==403)
    reader = {x.name: x for x in _build(s, pr, u, False, role="readonly")}
    outcome = await reader["ghost_task_status"].fn(task_id=row.id)
    check("read-only assistant can read scoped browser task status", outcome.get("id") == row.id)
    await ca.record_result(s, acct, state=credsession.STATE_UNKNOWN, detail="MFA", agent_id=first.id)
    check("an unknown verification expires the previous session", await ca.live_session(s,acct.id) is None)



_aio.run(_main())

print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
