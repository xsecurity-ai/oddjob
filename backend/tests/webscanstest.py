"""The Ghost's own checks: params, xss, jwt, jwt_active, graphql, smb_shares.

What each is run against, that nothing runs twice or out of scope, that a
token never reaches a stored task, and that a result keeps "found nothing"
and "could not test" apart.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import base64
import hashlib
import json
import os
import urllib.error
import urllib.request
from datetime import timedelta

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if key:
        r.add_header("Authorization", f"Bearer {key}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw[:300]


def _b64(doc):
    return base64.urlsafe_b64encode(json.dumps(doc).encode()).rstrip(b"=").decode()


def jwt(sub="1", **claims):
    """Made here and signed by nobody."""
    return ".".join([_b64({"alg": "HS256", "typ": "JWT"}),
                     _b64({"sub": sub, **claims}), "bm90LWEtc2lnbmF0dXJl"])


from sqlalchemy import select, update  # noqa: E402

from app import webscans  # noqa: E402
from app.automation import KITCHEN_SINK, Snapshot, gaps, plan, run_once, share_subject  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.importers import detect, ghostcheck  # noqa: E402
from app.importers.model import ImportError_  # noqa: E402
from app.models import (  # noqa: E402
    AgentTask,
    Project,
    ScanCandidate,
    Service,
    Target,
    WebAddress,
    utcnow,
)
from app.redact import args as shown_args  # noqa: E402
from app.routers.agents import TASK_KINDS  # noqa: E402

NEW = {"params", "xss", "jwt", "jwt_active", "graphql", "smb_shares"}

print("--- what an address is worth checking for ---")


def kinds(url, method="GET", status=200, ctype="text/html", crawled=True, req=None, resp=None):
    return {f.kind for f in webscans.classify(url, method, status, ctype, crawled, req, resp)}


U = "https://web.acme.example"
check("a page is searched for parameters", kinds(U + "/a") == {"params"})
check("a page with parameters is tried for script injection as well",
      kinds(U + "/a?q=1") == {"params", "xss"})
check("a JSON answer cannot run script", kinds(U + "/a?q=1", ctype="application/json") == {"params"})
check("an address nobody fetched is not a page yet", not kinds(U + "/a?q=1", crawled=False))
check("nor is one that failed", not kinds(U + "/a?q=1", status=404))
check("nor a POST", not kinds(U + "/a?q=1", method="POST"))
check("nor a static file", not kinds(U + "/a.js?v=1"))
check("a GraphQL path is a GraphQL endpoint and nothing else", kinds(U + "/api/graphql", "POST",
      400, "application/json", False) == {"graphql"})
check("...unless it is not there", not kinds(U + "/graphql", status=404))
check("a URL that is not http is left alone", not kinds("ftp://web.acme.example/a?q=1"))


def key(url, kind="params", **kw):
    return next(f.key for f in webscans.classify(url, "GET", 200, "text/html", True, **kw)
                if f.kind == kind)


check("two records of one page are one page", key(U + "/item/12") == key(U + "/item/9999"))
check("...and two pages are two", key(U + "/item/a") != key(U + "/item/b"))
check("a new parameter is a new thing to try",
      key(U + "/a?q=1", "xss") != key(U + "/a?q=1&p=2", "xss"))
check("a new value is not", key(U + "/a?q=1", "xss") == key(U + "/a?q=2", "xss"))

print("--- tokens ---")
T1, T2 = jwt("1", exp=1), jwt("2", exp=2)
req = f"GET /me HTTP/1.1\r\nHost: web.acme.example\r\nAuthorization: Bearer {T1}\r\n\r\n"
got = webscans.tokens(U + "/me", req, None)
check("a bearer token is found, with how it was sent",
      [(t.where, t.name, t.prefix) for t in got] == [("header", "Authorization", "Bearer ")], got)
check("its fingerprint is the Ghost's",
      got[0].fingerprint == hashlib.sha256(T1.encode()).hexdigest()[:12])
got = webscans.tokens(U + "/me", f"GET / HTTP/1.1\nCookie: a=b; session={T1}\n\n", None)
check("one in a cookie", [(t.where, t.name) for t in got] == [("cookie", "session")], got)
got = webscans.tokens(f"{U}/me?t={T1}", None, json.dumps({"access": T2}))
check("one in the URL and one in the answer",
      [(t.where, t.name) for t in got] == [("query", "t"), ("response", "")], got)
check("text that only looks like one is not",
      not webscans.tokens(U, None, "eyJhYmNkZWZnaGlq.eyJhYmNkZWZnaGlq.xx"))
check("a token in the URL is taken out of it",
      T1 not in webscans.without_tokens(f"{U}/me?a=1&t={T1}")
      and "a=1" in webscans.without_tokens(f"{U}/me?a=1&t={T1}"))
check("...and out of a path", T1 not in webscans.without_tokens(f"{U}/verify/{T1}"))
check("a second login with the same sort of token is not a new thing to check",
      key(U + "/me", "jwt", request=req) == key(U + "/other", "jwt", request=req.replace(T1, T2)))
check("a token with other claims is", key(U + "/me", "jwt", request=req)
      != key(U + "/me", "jwt", request=req.replace(T1, jwt("1", admin=True))))
check("a token only seen in an answer is read and not replayed",
      kinds(U + "/me", resp=f'"{T1}"') == {"params", "jwt"})
check("one a request carried is both", {"jwt", "jwt_active"} <= kinds(U + "/me", req=req))
check("...but not when that request was refused",
      "jwt_active" not in kinds(U + "/me", status=401, req=req))
check("...or changed something", "jwt_active" not in kinds(U + "/me", method="POST", req=req))

print("--- every place a kind has to be known ---")
check("the server takes them, and they import", all(TASK_KINDS.get(k) == "ghostcheck" for k in NEW))
from app import roe  # noqa: E402

check("reading a token is the only one the strictest ceiling allows",
      {k for k in NEW if roe.impact_refusal(k, "read_only") is None} == {"jwt"})
check("the kitchen sink turns none of them on",
      not {k for k in KITCHEN_SINK if k in (
          "auto_params", "auto_xss", "auto_jwt", "auto_graphql", "auto_shares")})
masked = json.dumps(shown_args({"targets": [U + "/me"], "token": T1, "web_id": 4}))
check("a token is never shown, even if one got into a task", T1 not in masked, masked)

print("--- what the policy proposes ---")
snap = Snapshot(auto_shares=True, share_hosts={"a.acme.example", "b.acme.example"},
                tasked={("smb_shares", "a.acme.example")},
                scans=[(1, "params", U + "/a", {}), (2, "params", U + "/b", {}),
                       (3, "jwt", U + "/me", {"web_id": 9, "token_id": "x"})],
                scan_room={"params": 1, "jwt": 5, "smb_shares": 5})
got = [(c.kind, c.subject, c.policy, c.row) for c in plan(snap)]
check("shares not listed yet, and candidates up to the room there is", got == [
    ("smb_shares", "b.acme.example", "auto_shares", None),
    ("params", U + "/a", "auto_params", 1), ("jwt", U + "/me", "auto_jwt", 3)], got)
check("the gap report counts what is still owed", {(g.policy, g.outstanding) for g in gaps(snap)}
      == {("auto_shares", 1), ("auto_params", 2), ("auto_jwt", 1)}, gaps(snap))
check("a share on its own port keeps it", (share_subject("a.acme.example", 445),
      share_subject("a.acme.example", 1445), share_subject("2001:db8::1", 1445))
      == ("a.acme.example", "a.acme.example:1445", "[2001:db8::1]:1445"))

print("--- the importer ---")


def doc(kind, *results):
    return json.dumps({"oddjob_check": kind, "results": list(results), "requests": 3})


def res(state, path="/a", **kw):
    return {"target": U + path, "url": U + path, "host": "web.acme.example", "port": 443,
            "state": state, **kw}


check("the document is recognized", detect(doc("params", res("not_found"))) == "ghostcheck")
s = ghostcheck.parse(doc("params", res("not_found"), res("could_not_test", "/b", reason="blocked"),
                         {"target": "https://dark.acme.example/", "state": "could_not_test",
                          "reason": "no answer"}))
check("neither outcome is a finding", not s.vulns and not s.web)
check("found nothing and could not test read differently",
      [n.summary for n in s.notes] == ["Hidden parameter search found nothing",
                                       "Hidden parameter search could not test this",
                                       "Hidden parameter search could not test this"],
      [n.summary for n in s.notes])
check("a target that never answered keeps its host", s.notes[-1].host == "dark.acme.example")
s = ghostcheck.parse(doc("params", res("found", "/a?x=2", params=[
    {"name": "lang", "how": "reflected"}])))
check("a found parameter becomes an address with it",
      [(w.url, w.crawled) for w in s.web] == [(U + "/a?x=2&lang=1", True)] and not s.vulns, s.web)
hit = {"id": "xss", "title": "t", "severity": "medium", "detail": "d", "param": "q"}
s = ghostcheck.parse(doc("xss", res("found", findings=[hit]), res("found", "/b", findings=[hit])))
check("each page's finding is its own", len({v.external_id for v in s.vulns}) == 2)
s = ghostcheck.parse(doc("smb_shares", {
    "target": "fs.acme.example", "host": "fs.acme.example", "port": 445, "state": "not_found",
    "info": {"dialect": "3.0.2"}}))
check("a file server that let nobody in is still a service",
      [(x.port, x.name) for x in s.host_for("fs.acme.example").services] == [(445, "microsoft-ds")])
for bad in ("", "[]", "{}", '{"oddjob_check":"nmap","results":[]}', doc("xss")):
    try:
        ghostcheck.parse(bad)
        check(f"{bad[:30]!r} is refused", False)
    except ImportError_:
        check(f"{bad[:30]!r} is refused", True)

print("--- through the server ---")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "CHECKS", "name": "Checks"}, token=admin)
call("/api/projects/CHECKS/scope", "POST", {"lines": ["web.acme.example", "fs.acme.example"]},
     token=admin)
for h in ("web.acme.example", "fs.acme.example"):
    call("/api/targets?project=CHECKS", "POST", {"host": h}, token=admin)
st, pr = call("/api/projects/CHECKS", token=admin)
ORDERS = ("auto_params", "auto_xss", "auto_graphql", "auto_shares")
check("all are off on a new project",
      all(pr.get(f) is False for f in ORDERS) and pr.get("auto_jwt") == "off", pr)
st, _ = call("/api/projects/CHECKS", "PATCH", {"auto_jwt": "crack"}, token=admin)
check("an unknown token setting is refused", st == 422, st)
st, pr = call("/api/projects/CHECKS", "PATCH", {"auto_xss": None, "auto_jwt": None}, token=admin)
check("null is 'not sent'", st == 200 and pr["auto_jwt"] == "off", (st, pr))

st, en = call("/api/ghosts?project=CHECKS", "POST", {"name": "g1"}, token=admin)
KEY = en["callback_key"]


def register(runner_kinds):
    call("/api/ghosts/register", "POST", {
        "platform": "linux", "arch": "amd64", "version": "0.15.1", "hostname": "g1",
        "privileged": True, "tools": {}, "runner_kinds": runner_kinds}, key=KEY)


def beat():
    return ((call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 1},
                  key=KEY)[1]) or {}).get("task") or {}


register(sorted(NEW))
OLD = utcnow() - timedelta(minutes=30)


async def seed():
    async with SessionLocal() as s:
        p = (await s.execute(select(Project).where(Project.code == "CHECKS"))).scalar_one()
        web, fs = [(await s.execute(select(Target).where(
            Target.project_id == p.id, Target.host == h))).scalar_one()
            for h in ("web.acme.example", "fs.acme.example")]
        # A host the scope list does not have.
        out = Target(project_id=p.id, host="out.acme.example", kind="host")
        s.add(out)
        await s.flush()

        def page(t, url, i, **kw):
            h = hashlib.sha256(f"{url}{i}".encode()).hexdigest()
            row = WebAddress(target_id=t.id, url=url, url_hash=h, exchange_hash=h, scheme="https",
                             port=443, path="/", method="GET", status_code=200,
                             content_type="text/html", crawled=True, **kw)
            s.add(row)
            return row
        page(web, U + "/item/1", 0)
        page(web, U + "/item/2", 0)
        page(web, U + "/find?q=1", 0)
        page(web, U + "/api/graphql", 0)
        page(out, "https://out.acme.example/a", 0)
        me = page(web, U + "/me", 0, request=req)
        s.add(Service(target_id=fs.id, port=445, protocol="tcp", state="open"))
        await s.flush()
        await s.execute(update(WebAddress).values(updated_at=OLD, created_at=OLD))
        await s.commit()
        return p.id, me.id


PID, ME = asyncio.run(seed())


async def cycle():
    """One standing-orders cycle. -> what it queued, by policy."""
    async with SessionLocal() as s:
        return await run_once(s, (await s.get(Project, PID)))


async def tasks():
    async with SessionLocal() as s:
        return [(t.kind, json.loads(t.args)["targets"][0], t.id) for t in (await s.execute(
            select(AgentTask).where(AgentTask.project_id == PID).order_by(AgentTask.id))).scalars()]


async def rows():
    async with SessionLocal() as s:
        return (await s.execute(select(ScanCandidate).where(
            ScanCandidate.project_id == PID))).scalars().all()


async def everything():
    check("with every order off nothing is read and nothing is queued",
          not await cycle() and not await rows())
    call("/api/projects/CHECKS", "PATCH", {"auto_params": True}, token=admin)
    await cycle()
    got = [(k, u) for k, u, _ in await tasks()]
    check("switching one on covers what was found before it, one task a page",
          sorted(got) == [("params", U + "/find?q=1"), ("params", U + "/item/1"),
                          ("params", U + "/me")], got)
    check("a page out of scope is not queued, and stays waiting",
          [r.queued_at for r in await rows() if "out." in r.url] == [None])
    check("a second cycle queues nothing", not await cycle())

    call("/api/projects/CHECKS", "PATCH", {
        "auto_xss": True, "auto_graphql": True, "auto_shares": True, "auto_jwt": "active",
        "max_impact": "read_only"}, token=admin)
    got = await cycle()
    check("a read-only engagement gets the passive token check alone", got == {"auto_jwt": 1}, got)
    call("/api/projects/CHECKS", "PATCH", {"max_impact": "state_changing"}, token=admin)
    got = await cycle()
    # The active check of the same URL is its own kind, so it is not held up.
    check("the rest follow when the ceiling allows them",
          got == {"auto_xss": 1, "auto_graphql": 1, "auto_shares": 1, "auto_jwt": 1}, got)
    check("nothing is left to queue", not await cycle())
    async with SessionLocal() as s:
        stored = " ".join((await s.execute(select(AgentTask.args))).scalars()) + " ".join(
            json.dumps([r.url, r.token, r.subject_key]) for r in await rows())
    check("no token is stored on a task or a candidate", "eyJ" not in stored)

    # A task nobody collected was never sent.
    first = next(i for k, u, i in await tasks() if k == "params" and u == U + "/item/1")
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.id == first).values(status="cancelled"))
        await s.commit()
    check("a cancelled task's page is offered again", await cycle() == {"auto_params": 1})

    # The caps, by kind. Every candidate is new, none has a task.
    async with SessionLocal() as s:
        for i in range(webscans.MAX_WAITING + 20):
            s.add(ScanCandidate(project_id=PID, kind="params", subject_key=f"k{i}",
                                url=f"{U}/many/{i}a"))
        await s.commit()
    await cycle()
    n = sum(1 for k, _, i in await tasks() if k == "params" and i != first)
    check("no more than the cap wait at once", n == webscans.MAX_WAITING, n)
    async with SessionLocal() as s:
        room = await webscans.room(s, PID, {"params", "xss"})
        check("room is what is left of it", room == {"params": 0, "xss": webscans.MAX_WAITING - 1},
              room)
        await s.execute(update(AgentTask).where(AgentTask.kind == "params").values(status="done"))
        await s.commit()
    held, webscans.MAX_PER_DAY = webscans.MAX_PER_DAY, 51
    check("nor more than a day's worth", not await cycle())
    webscans.MAX_PER_DAY = held


asyncio.run(everything())

print("--- the token, at hand-over ---")
sent, taken = {}, []
for _ in range(12):
    t = beat()
    if not t:
        break
    sent[t["kind"]] = t
    found = [hit] if t["kind"] == "xss" else []
    taken.append(call(f"/api/ghosts/tasks/{t['id']}/result", "POST", {
        "status": "done", "exit_code": 0, "summary": "s", "output": doc(t["kind"], {
            **res("found" if found else "not_found", "/find?q=1", findings=found),
            **({"host": "fs.acme.example", "port": 445} if t["kind"] == "smb_shares" else {})}),
        }, key=KEY))
check("every result is accepted", taken and all(st == 200 for st, _ in taken), taken)
check("each kind reached the Ghost", set(sent) >= NEW - {"params"}, sorted(sent))
a = (sent.get("jwt_active") or {}).get("args") or {}
check("the Ghost gets the token and how to send it",
      (a.get("token"), a.get("token_in"), a.get("token_name"), a.get("token_prefix"))
      == (T1, "header", "Authorization", "Bearer "), sorted(a))
check("...and a rate the project allows", a.get("rps", 0) > 0 and "rps" not in (
      (sent.get("jwt") or {}).get("args") or {"rps": 1}))
st, body = call("/api/ghosts/tasks?project=CHECKS", token=admin)
check("the task list never shows it", "eyJ" not in json.dumps(body))


async def handover():
    async with SessionLocal() as s:
        p = await s.get(Project, PID)
        base = {"web_id": ME, "targets": [U + "/me"]}
        out = await webscans.for_handover(s, p, "jwt_active", {
            **base, "targets": ["https://evil.example/me"]})
        check("a token never goes to another host", "token" not in out)
        out = await webscans.for_handover(s, p, "jwt_active", {**base, "targets": [U + "/x"]})
        check("on the same host it goes to the page it was seen on",
              out["targets"] == [U + "/me"] and out["token"] == T1)
        other = Project(code="OTHER", name="Other")
        s.add(other)
        await s.flush()
        out = await webscans.for_handover(s, other, "jwt", base)
        check("another project cannot have it", "token" not in out)
        await s.rollback()


asyncio.run(handover())
Q = "/api/ghosts/tasks?project=CHECKS"
st, _ = call(Q, "POST", {"kind": "jwt", "args": {"targets": [U + "/me"], "token": T1}}, token=admin)
check("a token in a hand-queued task is refused", st == 422, st)
st, _ = call(Q, "POST", {"kind": "jwt", "args": {"targets": [U + "/me"]}}, token=admin)
check("...and so is one with no request to take it from", st == 422, st)
for kind, target in (("xss", "https://out.acme.example/?q=1"), ("smb_shares", "203.0.113.9")):
    st, _ = call(Q, "POST", {"kind": kind, "args": {"targets": [target]}}, token=admin)
    check(f"{kind} out of scope is refused", st in (403, 422), st)

print("--- a result, end to end ---")
st, v = call("/api/vulns?project=CHECKS", token=admin)
check("the finding is on the host", "xss-web-acme-example-443-find-q" in json.dumps(v),
      json.dumps(v)[:400])
st, log = call("/api/targets/CHECKS/fs.acme.example/timeline", token=admin)
check("what was not found is on the timeline",
      "File share listing found nothing" in json.dumps(log), json.dumps(log)[:400])

print("--- a Ghost too old to know them ---")
register(["nmap"])
st, _ = call(Q, "POST", {"kind": "graphql", "args": {"targets": [U + "/graphql"]}}, token=admin)
check("is not handed one", st in (200, 201) and not beat(), st)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
