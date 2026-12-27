#!/usr/bin/env python3
"""The create/edit/delete tools of app/tooldefs.py, on both surfaces.

Every tool that names rows is tried against another engagement's row, and
every delete through its preview, its token and its audit line. Then Require
Approval: held, approved for one run, refused, and skipped by each of the
switches that skip it, with nobody but a signed-in person able to throw one.

MCP calls are what the MCP server sends: POST /api/tools/run and /gate with an
API key. The agent's go through `app.agent.tools.run`, in process.

*.acme.example and documentation addresses only.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import itertools
import json
import logging
import os

import httpx
import toolcoverage
from sqlalchemy import func, select

from app import bulkedit, bulkrecords, tooldefs, toolrun
from app import models as m
from app.agent import gate, sessions
from app.agent.tools import Focus, build
from app.agent.tools import run as run_tool
from app.agent.untrusted import unframe
from app.db import SessionLocal
from app.main import app as asgi
from app.routers.toolcatalog import catalog

logging.getLogger("httpx").setLevel(logging.WARNING)
BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8012")
PW = "tools-test-password-1"
SECRET = "synthetic-value-for-tests"
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=60)
LOOP = asyncio.new_event_loop()
serial = itertools.count(1)


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label}  {extra}")


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    r = client.request(method, path, json=body,
                       headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        return r.status_code, r.json() if r.content else None
    except ValueError:
        return r.status_code, r.text


def db(fn):
    async def go():
        async with SessionLocal() as s:
            out = await fn(s)
            await s.commit()
            return out
    return LOOP.run_until_complete(go())


def login(name):
    return call("/api/auth/login", "POST",
                {"username": name, "password": PW})[1]["access_token"]


# ------------------------------------------------------------------ setup
ROOT = call("/api/auth/setup", "POST", {"username": "root", "password": PW})[1]["access_token"]
for code in ("TOOLA", "TOOLB"):
    call("/api/projects", "POST", {"name": code, "code": code}, ROOT)
for name, role in (("lead", "admin"), ("tester", "user"), ("viewer", "readonly")):
    call("/api/users", "POST", {"username": name, "password": PW}, ROOT)
    call("/api/projects/TOOLA/acl", "POST", {"username": name, "role": role}, ROOT)
TOK = {"root": ROOT, **{n: login(n) for n in ("lead", "tester", "viewer")}}
KEYS = {n: call(f"/api/auth/keys?name={n}-key", "POST", token=t)[1] for n, t in TOK.items()}


def mcp(who, tool, project="TOOLA", **args):
    status, out = call("/api/tools/run", "POST",
                       {"tool": tool, "project": project, "args": args}, KEYS[who]["key"])
    return out if status == 200 else {"error": out, "http": status}


def policy(name, on):
    return call(f"/api/tools/{name}", "PATCH", {"require_approval": on}, ROOT)


async def _ids(s):
    return (dict((await s.execute(select(m.Project.code, m.Project.id))).all()),
            dict((await s.execute(select(m.User.username, m.User.id))).all()))


PIDS, UIDS = db(_ids)
A, B = PIDS["TOOLA"], PIDS["TOOLB"]


async def seed(s, entity, pid):
    """One row of a kind on a project, on a host of its own."""
    n = next(serial)
    host = f"h{n}.acme.example"
    t = m.Target(project_id=pid, host=host)
    s.add(t)
    await s.flush()
    on = {"target_id": t.id}
    own = {"project_id": pid}
    if entity == "target":
        return t
    if entity == "project":
        if pid == A:                 # one to lose, not the one under test
            t = m.Project(code=f"GONE{n}", name=f"Gone {n}")
            s.add(t)
            await s.flush()
            return t
        return await s.get(m.Project, pid)
    if entity in ("listener",):
        g = m.Agent(name=f"g{n}", callback_key_hash="x", **own)
        s.add(g)
        await s.flush()
        row = m.ShellListener(agent_id=g.id, port=4000 + n, **own)
    elif entity == "access grant":
        u = m.User(username=f"granted{n}")
        s.add(u)
        await s.flush()
        row = m.ProjectACL(user_id=u.id, role="user", **own)
    elif entity in ("report", "report file"):
        row = m.Report(title=f"Report {n}", revision=1, archived_at=m.utcnow(), **own)
        s.add(row)
        await s.flush()
        rev = m.ReportRevision(report_id=row.id, revision=1, title=row.title,
                               markdown="x", sha256=f"{n:064d}")
        s.add(rev)
        await s.flush()
        if entity == "report file":
            blob = m.ReportBlob(sha256=f"{n:064d}", mime="text/plain", size=1, ciphertext=b"x")
            s.add(blob)
            await s.flush()
            row.archived_at = None
            row = m.ReportFile(revision_id=rev.id, blob_id=blob.id, path="a.txt",
                               kind="attachment")
    elif entity == "report type":
        row = m.ReportPack(slug=f"type-{n}", name=f"Type {n}", **own)
        s.add(row)
        await s.flush()
        s.add(m.ReportPackRevision(pack_id=row.id, revision=1, manifest={}, documents={},
                                   sha256=f"{n:064d}"))
    else:
        row = {
            "service": lambda: m.Service(port=n, **on),
            "finding": lambda: m.Vuln(title=f"Finding {n}", severity="low", **on),
            "trash item": lambda: m.TrashItem(kind="target", root_id=n, name=host, state="trashed",
                                              via="person", deleted_at=m.utcnow(), **own),
            "poc": lambda: m.Poc(title=f"PoC {n}", **on),
            "log book entry": lambda: m.LogbookEntry(action="tried", outcome="failed", **on, **own),
            "timeline entry": lambda: m.Event(kind="note", summary=f"note {n}", **on),
            "fact": lambda: m.Fact(kind="fact", subject=host, body="b", **own),
            "scope entry": lambda: m.ProjectScope(kind="fqdn", value=host, included=False, **own),
            "web page": lambda: m.WebAddress(url=f"https://{host}/", url_hash=f"{n:064d}",
                                             exchange_hash=f"{n:064d}", **on),
            "takeover": lambda: m.Takeover(hostname=host, cname="x.example", provider="p",
                                           verdict="candidate", **own),
            "credential": lambda: m.Credential(host=host, username="u", secret=SECRET, **own),
            "test account": lambda: m.TestAccount(label=f"acct {n}", origin=f"https://{host}", **own),
            "software": lambda: m.KnownSoftware(name=f"Soft {n}", name_key=f"{n:064d}",
                                                document="{}", **own),
            "intel file": lambda: m.IntelFile(path=f"n{n}.md", body="b", revision=1,
                                              updated_by="t", source="ui", **on),
            "user": lambda: m.User(username=f"user{n}", email=f"user{n}@acme.example"),
            "group": lambda: m.Group(name=f"group{n}"),
            "API key": lambda: m.ApiKey(user_id=UIDS["root"], name=f"key{n}", prefix="msk_test",
                                        key_hash=f"{n:064d}"),
            "site setting": lambda: m.Setting(key="site.name", value=f"Name {n}"),
            "cloud account": lambda: m.CloudAccount(provider="aws", region="us-east-1", **own),
            "site cloud account": lambda: m.CloudAccount(provider="gcp", region="us-east1"),
            "contact": lambda: m.ProjectContact(name=f"Contact {n}", **own),
            "shell session": lambda: m.ShellSession(**own),
            "browser session": lambda: m.BrowserSession(**own),
            "program": lambda: m.Binary(name=f"p{n}", status="done", **own),
            "WAF observation": lambda: m.TargetWafObservation(endpoint=f"https://{host}/", **on, **own),
            "ghost": lambda: m.Agent(name=f"g{n}", callback_key_hash="x", **own),
            "category": lambda: m.Category(name=f"Cat {n}", slug=f"cat-{n}"),
            "engagement template": lambda: m.ProjectTemplate(name=f"T{n}", slug=f"t-{n}"),
            "skill": lambda: m.SkillEntry(slug=f"skill-{n}", files={
                "SKILL.md": f"---\nname: skill-{n}\ndescription: A test skill.\n---\nx\n"}),
        }[entity]()
    s.add(row)
    await s.flush()
    return row


def named(op, row):
    """The arguments that name `row`, for this op."""
    ent = toolrun.ENTITIES[op.entity]
    value = row.id if op.key == "target_id" else getattr(row, ent.key)
    p = next(p for p in op.params if p.name == op.key)
    return {op.key: [value] if p.type.startswith("[") else value}


def required(op):
    """Something for each argument it requires."""
    sample = {"string": "x", "integer": 1, "boolean": True, "object": {"a": "b"},
              "[string]": ["x"], "[integer]": [1], "[object]": [{"a": "b"}], "number": 1.0}
    return {p.name: p.enum[0] if p.enum else sample[p.type] for p in op.params if p.required}


def filled(op, row):
    return {**required(op), **named(op, row)}


# ------------------------------------------------------------ declarations
print("== every tool names a route that takes its arguments ==")
spec = asgi.openapi()


def fields(schema):
    while "$ref" in schema:
        schema = spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]
    out = dict(schema.get("properties") or {})
    for part in (*schema.get("allOf", []), *schema.get("anyOf", [])):
        out |= fields(part)
    return out


def shape(path):
    return "/".join("{}" if p.startswith("{") else p for p in path.split("/"))


def takes(op, name, body):
    """Whether the route has a body argument of this name. `where.host` is one
    of the conditions the kind takes, `fields.status` one of what it may set."""
    group, _, inner = name.partition(".")
    if not inner:
        return name in body
    if group == "fields":
        return inner in bulkedit.EDITS[op.fixed["kind"]].fields
    kinds = ([bulkrecords.KINDS[op.fixed["kind"]]] if op.bulk
             else bulkrecords.KINDS.values())
    return group in body and any(inner in k.filters for k in kinds)


routes = {(shape(path), verb.upper()): r for path, verbs in spec["paths"].items()
          for verb, r in verbs.items()}
for op in tooldefs.OPS:
    r = routes.get((shape(op.path), op.method))
    if r is None:
        check(f"{op.name}: {op.method} {op.path} exists", False)
        continue
    query = {p["name"] for p in r.get("parameters", []) if p["in"] == "query"}
    content = (r.get("requestBody") or {}).get("content", {})
    body = fields(content["application/json"]["schema"]) if content else {}
    unknown = [p.name for p in op.params if op.kind != "delete" and (
        (p.where == "query" and (p.field or p.name) not in query)
        or (p.where == "body" and not takes(op, p.field or p.name, body)))]
    unknown += [k for k in op.fixed if k.lstrip("?") not in (query if k[0] == "?" else body)]
    check(f"{op.name} matches {op.method} {op.path}", not unknown, unknown)
problems = toolcoverage.check(spec, {t["name"] for t in catalog()})
check("every route that writes has a tool or a reason", not problems, problems)
docs = (_pathlib.Path(__file__).resolve().parents[2] / "docs" / "reference.md").read_text()
check("docs/reference.md is up to date (tests/toolcoverage.py --write)",
      toolcoverage.render(catalog()) in docs)
check("every tool has a title and a summary",
      all(op.title and op.summary for op in tooldefs.OPS))

# ------------------------------------------------------- another project's row
print("\n== a row of another engagement is not found ==")
for op in tooldefs.OPS:
    if not op.key or op.entity == "held import" or toolrun.ENTITIES[op.entity].within is None:
        continue
    row = db(lambda s, e=op.entity: seed(s, e, B))
    args = filled(op, row)
    if op.bulk:
        change = next(p for p in op.params if p.field.startswith("fields."))
        args = {"ids": [row.id], change.name: change.enum[0] if change.enum
                else {"boolean": True, "[string]": ["x"]}.get(change.type, "x")}
    if op.mcp:
        out = mcp("root", op.name, **args)
    else:
        async def agent_call(op=op, args=args):
            async with SessionLocal() as s:
                return await toolrun.call(op, args, toolrun.Caller(
                    user=await s.get(m.User, UIDS["root"]), project=await s.get(m.Project, A),
                    via="agent"))
        out = LOOP.run_until_complete(agent_call())
    check(op.name, str(out.get("error", "")).startswith(f"no such {op.entity} here"), out)

print("\n== a conversation about one host keeps to it ==")
near = db(lambda s: seed(s, "finding", A))
far = db(lambda s: seed(s, "finding", A))
near_host, far_host = (db(lambda s, r=r: s.get(m.Target, r.target_id)).host for r in (near, far))


def focused(name, **args):
    async def go():
        async with SessionLocal() as s:
            return await toolrun.call(tooldefs.BY_NAME[name], args, toolrun.Caller(
                user=await s.get(m.User, UIDS["root"]), project=await s.get(m.Project, A),
                via="agent", focus=Focus(near.target_id, near_host, frozenset({near_host}))))
    return LOOP.run_until_complete(go())


out = focused("get_records", kind="vulns", ids=[near.id, far.id])
check("another host's id is missing", [i["id"] for i in out.get("items", [])] == [near.id]
      and out["missing"] == [far.id], out)
out = focused("get_records", kind="vulns")
check("and every one means this host's",
      {i["host"] for i in out.get("items", [])} == {near_host}, out)
check("another host by name", "another host" in str(
    focused("get_records", kind="vulns", where_host=far_host)))
check("a kind with no host", "error" in focused("get_records", kind="reports"))
check("a change by another host's id", "another host" in str(
    focused("update_findings", ids=[far.id], status="closed")))
out = focused("update_findings", where_severity=near.severity, status="closed", dry_run=True)
check("a change by condition", "result" in out and near.id in [
    r["id"] for r in out["result"]["results"]] and far.id not in [
    r["id"] for r in out["result"]["results"]], out)

# ------------------------------------------------------------------ deletes
print("\n== every delete: preview, token, delete, audit ==")
for op in tooldefs.OPS:
    if op.kind == "delete":
        policy(op.name, False)
for op in tooldefs.OPS:
    if op.kind != "delete" or op.entity == "held import":
        continue
    row = db(lambda s, e=op.entity: seed(s, e, A))
    args = named(op, row)
    if op.name == "delete_waf_observation":
        args["host"] = db(lambda s, r=row: s.get(m.Target, r.target_id)).host
    where = {"project": row.code} if op.entity == "project" else {}
    model = type(row)
    pk = next(iter(model.__table__.primary_key.columns)).key
    pk = getattr(row, pk)
    first = mcp("root", op.name, **args, **where)
    token = first.get("confirm_token")
    here = db(lambda s, mo=model, k=pk: s.get(mo, k))
    check(f"{op.name}: the first call only previews",
          token and first.get("deleted") == 0 and here is not None, first)
    if not token:
        continue
    other = mcp("lead", op.name, **args, **where, confirm_token=token)
    check(f"{op.name}: somebody else cannot use the token", "error" in other, other)
    done = mcp("root", op.name, **args, **where, confirm_token=token)
    gone = db(lambda s, mo=model, k=pk: s.get(mo, k))
    # A closed session keeps its record, and an earlier report revision its file.
    ended = gone is None or op.entity == "report file" or (
        op.entity == "browser session" and gone.state != here.state) or (
        op.entity == "API key" and gone.revoked)
    check(f"{op.name}: the second call deletes", done.get("deleted") == 1 and ended, done)
    again = mcp("root", op.name, **args, **where, confirm_token=token)
    check(f"{op.name}: the token works once", "error" in again, again)
    n = db(lambda s, name=op.name: s.scalar(select(func.count(m.AuditEvent.id)).where(
        m.AuditEvent.action == "tool.delete", m.AuditEvent.detail.startswith(f"{name} by"))))
    check(f"{op.name}: audited", n >= 1, n)

print("\n== what a preview says and what makes it stale ==")


async def loaded(s):
    t = await seed(s, "target", A)
    s.add_all([m.Service(target_id=t.id, port=p) for p in (22, 443)])
    v = m.Vuln(target_id=t.id, title="A finding", severity="high")
    s.add(v)
    await s.flush()
    s.add_all([m.Poc(target_id=t.id, vuln_id=v.id, title="proof"),
               m.WebAddress(target_id=t.id, url="https://x.acme.example/", url_hash="a" * 64,
                            exchange_hash="b" * 64)])
    return t


t = db(loaded)
first = mcp("tester", "delete_targets", hosts=[t.host])
counts = first["would_delete"].get("deleted_with_it", {})
check("cascade counts are exact", (counts.get("services"), counts.get("findings"),
      counts.get("PoCs"), counts.get("web rows")) == (2, 1, 1, 1), counts)


async def more(s):
    s.add(m.Service(target_id=t.id, port=8443))


db(more)
stale = mcp("tester", "delete_targets", hosts=[t.host], confirm_token=first["confirm_token"])
check("a changed target refuses the old token and previews again",
      "changed" in str(stale.get("error"))
      and stale["would_delete"]["deleted_with_it"]["services"] == 3, stale)
swap = db(lambda s: seed(s, "target", A))
out = mcp("tester", "delete_targets", hosts=[swap.host], confirm_token=stale["confirm_token"])
check("a token does not fit other rows", "not for this call" in str(out.get("error")), out)


async def age(s):
    row = (await s.execute(select(m.ToolConfirmation).order_by(
        m.ToolConfirmation.id.desc()).limit(1))).scalar_one()
    row.expires_at = m.utcnow()


db(age)
out = mcp("tester", "delete_targets", hosts=[t.host], confirm_token=stale["confirm_token"])
check("an expired token is refused", "expired" in str(out.get("error")), out)
out = mcp("tester", "delete_services", ids=list(range(1, 60)))
check("more than fifty at a time is refused", "at most 50" in str(out.get("error")), out)
out = mcp("tester", "delete_services", ids=[])
check("an empty list is refused", "error" in out, out)


async def shared(s):
    row = await seed(s, "target", A)
    s.add(m.TargetShare(target_id=row.id, project_id=B))
    s.add(m.Service(target_id=row.id, port=80))
    return row


t = db(shared)
first = mcp("root", "delete_targets", hosts=[t.host])
check("a shared target is said to be only unlinked",
      "only taken out of this one" in first["would_delete"].get("note", "")
      and "deleted_with_it" not in first["would_delete"], first)
mcp("root", "delete_targets", hosts=[t.host], confirm_token=first["confirm_token"])
left = db(lambda s: s.get(m.Target, t.id))
check("...and stays in the other engagement", left is not None and left.project_id == B, left)

print("\n== the caller's own role ==")
row = db(lambda s: seed(s, "scope entry", A))
check("readonly cannot delete a finding", "user required" in str(
    mcp("viewer", "delete_findings", ids=[1]).get("error")))
check("user cannot delete scope", "admin required" in str(
    mcp("tester", "delete_scope_entries", ids=[row.id]).get("error")))
check("a project admin cannot edit skills", "site admins" in str(
    mcp("lead", "delete_skill", project=None, slug="x").get("error")))
check("a project the key cannot see is not found",
      mcp("lead", "delete_findings", project="TOOLB", ids=[1]).get("http") == 404)
note = db(lambda s: seed(s, "timeline entry", A))
check("somebody else's note takes a project admin", "author" in str(
    mcp("tester", "delete_timeline_entries", ids=[note.id]).get("error")))


async def automatic(s):
    row = await seed(s, "timeline entry", A)
    row.kind = "change"
    return row


row = db(automatic)
check("an entry Oddjob wrote cannot be edited", "itself" in str(
    mcp("root", "edit_timeline_entry", entry_id=row.id, summary="x").get("error")))

print("\n== creating and editing ==")
out = mcp("tester", "add_credential", host="c.acme.example", secret=SECRET)
check("what a later scan would send waits for a person",
      out.get("approval_required") and SECRET not in json.dumps(out), out)
check("...which a site admin can change", policy("add_credential", False)[0] == 200
      and policy("edit_contact", False)[0] == 200)
out = mcp("tester", "add_credential", host="c.acme.example", username="svc", secret=SECRET)
check("a credential is added and its value not returned",
      out.get("ok") and SECRET not in json.dumps(out), out)
cred = out["result"]["id"]
out = mcp("lead", "add_contact", name="Pat Example", email="pat@acme.example")
check("a contact is added", out.get("ok"), out)
out = mcp("lead", "edit_contact", contact_id=out["result"]["id"], phone="555-0100")
check("...and edited, keeping the rest", out["result"]["phone"] == "555-0100"
      and out["result"]["name"] == "Pat Example", out)
policy("add_credential", True)
policy("edit_contact", True)
row = db(lambda s: seed(s, "fact", A))
out = mcp("tester", "edit_fact", fact_id=row.id, body="corrected")
check("a fact is corrected", out["result"]["body"] == "corrected", out)
t = db(lambda s: seed(s, "target", A))
out = mcp("tester", "edit_target", host=t.host, os="Debian", ip_addresses=["192.0.2.10"])
check("a target is edited", out.get("ok") and out["result"]["os"] == "Debian"
      and out["result"]["ip_address"] == "192.0.2.10", out)
out = mcp("root", "create_category", project=None, name="Internal")
check("a category is created without a project", out.get("ok"), out)
out = mcp("tester", "edit_target", host=t.host, nonsense=1)
check("an unknown argument is said, not dropped", "no argument" in str(out.get("error")), out)
out = mcp("tester", "edit_fact", fact_id="not a number")
check("a wrong type is said", "integer" in str(out.get("error")), out)
live = db(lambda s: seed(s, "report", A))


async def unarchive(s):
    (await s.get(m.Report, live.id)).archived_at = None


db(unarchive)
check("a report in use cannot be deleted", "archive it first" in str(
    mcp("lead", "delete_reports", ids=[live.id]).get("error"))
    and call(f"/api/reports/{live.id}", "DELETE", token=ROOT)[0] == 409)

# --------------------------------------------------------- Require Approval
print("\n== Require Approval ==")
for op in tooldefs.OPS:
    if op.kind == "delete":
        policy(op.name, True)
listing = call("/api/tools", token=TOK["tester"])[1]
rows = {r["name"]: r for r in listing["items"]}
check("the page says which tools wait", rows["delete_findings"]["require_approval"]
      and rows["delete_findings"]["kind"] == "delete"
      and not rows["list_findings"]["require_approval"] and not listing["can_edit"])
check("every delete waits by default", all(
    r["approval_default"] for r in rows.values()
    if r["name"].startswith("delete_")))


def held(who="tester", tool="delete_findings", entity="finding"):
    row = db(lambda s: seed(s, entity, A))
    args = {"ids": [row.id]}
    args["confirm_token"] = mcp(who, tool, **args)["confirm_token"]
    return row, args, mcp(who, tool, **args)


def exists(row):
    return db(lambda s: s.get(type(row), row.id)) is not None


row, args, out = held()
aid = out.get("approval_id")
check("a delete waits, and nothing is gone", out.get("approval_required") and exists(row), out)
status = call(f"/api/tools/approvals/{aid}", token=KEYS["tester"]["key"])[1]
check("its caller can ask after it", status["status"] == "pending", status)
waiting = call("/api/approvals/waiting", token=TOK["tester"])[1]
mine = next(w for w in waiting if w["id"] == aid)
check("the approver reads what would go", "Finding" in (mine["preview"] or "")
      and mine["source"] == "tool" and mine["can_decide"], mine)
for who, what in ((KEYS["tester"]["key"], "an API key"),):
    s1 = call(f"/api/approvals/{aid}/decide?project=TOOLA", "POST", {"decision": "approve"}, who)
    s2 = call("/api/approvals/bulk", "POST", {"ids": [aid], "decision": "approve"}, who)
    check(f"{what} cannot approve it", s1[0] == s2[0] == 403, (s1, s2))
s1 = call(f"/api/approvals/{aid}/decide?project=TOOLA", "POST", {"decision": "approve"},
          TOK["tester"])
check("a person can", s1[0] == 200, s1)
out = mcp("tester", "delete_findings", **args)
check("the same call then runs", out.get("deleted") == 1 and not exists(row), out)
line = db(lambda s: s.scalar(select(m.AuditEvent.detail).where(
    m.AuditEvent.action == "tool.delete").order_by(m.AuditEvent.id.desc()).limit(1)))
check("the audit names the approval", f"#{aid}, by a person" in line, line)
row, args, out = held()
call(f"/api/approvals/{out['approval_id']}/decide?project=TOOLA", "POST",
     {"decision": "deny", "note": "no"}, TOK["tester"])
out = call(f"/api/tools/approvals/{out['approval_id']}", token=KEYS["tester"]["key"])[1]
check("a refusal is told with its note", out["status"] == "denied" and out["note"] == "no", out)

row, args, out = held("lead", "delete_contacts", "contact")
s1 = call(f"/api/approvals/{out['approval_id']}/decide?project=TOOLA", "POST",
          {"decision": "approve"}, TOK["tester"])
check("an admin's action takes an admin to approve", s1[0] == 403, s1)

print("\n== the bypass on an API key ==")
kid = KEYS["tester"]["id"]
for who, token in (("itself", KEYS["tester"]["key"]), ("another user", TOK["lead"])):
    s1 = call(f"/api/auth/keys/{kid}", "PATCH", {"bypass_approvals": True}, token)
    check(f"{who} cannot switch it on", s1[0] in (403, 404), s1)
s1 = call(f"/api/auth/keys/{kid}", "PATCH", {"bypass_approvals": True}, TOK["tester"])
check("its owner, signed in, can", s1[0] == 200 and s1[1]["bypass_approvals"], s1)
row, args, out = held()
check("a delete then runs without asking", out.get("deleted") == 1 and not exists(row), out)
line = db(lambda s: s.scalar(select(m.AuditEvent.detail).where(
    m.AuditEvent.action == "tool.approval_bypassed").order_by(m.AuditEvent.id.desc()).limit(1)))
check("the audit names the switch", "tester-key" in (line or ""), line)
check("...and a preview is still needed", mcp(
    "tester", "delete_findings", ids=[db(lambda s: seed(s, "finding", A)).id]).get("deleted") == 0)
check("...and the role still applies", "admin required" in str(
    mcp("tester", "delete_contacts", ids=[1]).get("error")))
check("...and so does the project",
      mcp("tester", "delete_findings", project="TOOLB", ids=[1]).get("http") == 404)
out = mcp("tester", "edit_credential", credential_id=cred, secret=SECRET + "2")
check("a bypassed credential change works", out.get("ok"), out)
call(f"/api/auth/keys/{kid}", "PATCH", {"bypass_approvals": False}, TOK["tester"])

print("\n== secrets stay out of approvals and the audit ==")
out = mcp("tester", "edit_credential", credential_id=cred, secret=SECRET + "3")
check("a credential change waits", out.get("approval_required"), out)


async def leaked(s):
    seen = []
    for col in (m.Approval.subject, m.Approval.command, m.Approval.preview,
                m.AuditEvent.detail, m.ToolConfirmation.preview):
        seen += (await s.execute(select(col).where(col.contains(SECRET)))).scalars().all()
    return seen


check("no value in either", not db(leaked))

print("\n== older MCP tools ask before they run ==")
gate_of = lambda who, tool, **a: call(  # noqa: E731
    "/api/tools/gate", "POST", {"tool": tool, "project": "TOOLA", "args": a}, KEYS[who]["key"])[1]
out = gate_of("tester", "bulk_import", targets=[])
check("a bulk import waits", out["allow"] is False and out["approval_id"], out)
check("one finding's triage does not", gate_of(
    "tester", "triage_findings", ids=[1], triage="true_positive")["allow"])
check("several do", not gate_of(
    "tester", "triage_findings", ids=[1, 2], triage="true_positive")["allow"])
check("an ordinary write does not", gate_of("tester", "add_target", host="x")["allow"])
policy("add_target", True)
check("...until a site admin says so", not gate_of("tester", "add_target", host="x")["allow"])
policy("add_target", False)
s1 = call("/api/tools/delete_findings", "PATCH", {"require_approval": False}, KEYS["root"]["key"])
s2 = call("/api/tools/delete_findings", "PATCH", {"require_approval": False}, TOK["lead"])
s3 = call("/api/tools/list_findings", "PATCH", {"require_approval": True}, ROOT)
check("not by a key, not by a project admin, not on a read",
      (s1[0], s2[0], s3[0]) == (403, 403, 404), (s1, s2, s3))

# ---------------------------------------------------------------- the site
print("\n== users, access, site and project settings ==")
for op in tooldefs.OPS:
    if op.role == "site":
        out = mcp("lead", op.name, project=None, **required(op))
        check(f"{op.name} is refused to a project admin", "site admins" in str(out.get("error")), out)
on = lambda who, value: call(  # noqa: E731
    f"/api/auth/keys/{KEYS[who]['id']}", "PATCH", {"bypass_approvals": value}, TOK[who])
on("lead", True)
out = mcp("lead", "edit_user", project=None, username="tester", is_active=False)
check("...with the bypass on too", "site admins" in str(out.get("error")), out)
out = mcp("lead", "delete_users", project=None, usernames=["tester"])
check("...and a delete does not even preview", "site admins" in str(out.get("error")), out)
on("lead", False)

out = mcp("root", "edit_user", project=None, username="viewer", full_name="V")
check("changing a user waits", out.get("approval_required"), out)
s1 = call("/api/approvals/bulk", "POST",
          {"ids": [out["approval_id"]], "decision": "approve"}, TOK["lead"])
check("...and only a site admin can approve it", db(lambda s: s.get(
    m.Approval, out["approval_id"])).status == "pending", s1)
on("root", True)
out = mcp("root", "edit_user", project=None, username="viewer", full_name="V", new_username="seer")
check("with the bypass on it runs", out.get("ok") and out["result"]["username"] == "seer", out)
out = mcp("root", "edit_user", project=None, username="seer", new_username="viewer")
check("no tool sets a password", "no argument" in str(
    mcp("root", "edit_user", project=None, username="viewer", password="x" * 12).get("error")))
out = mcp("root", "edit_user", project=None, username="root", is_active=False)
check("the last site admin cannot be turned off", "last active site admin" in str(out.get("error")), out)
out = mcp("root", "remove_group_member", project=None, group="site-admins", username="root")
check("...or taken out of the group", "at least one" in str(out.get("error")), out)
out = mcp("root", "delete_users", project=None, usernames=["root"])
check("...or deleted", "error" in out and "confirm_token" not in out, out)
out = mcp("root", "delete_groups", project=None, names=["site-admins"])
check("...nor the group", "cannot be deleted" in str(out.get("error")), out)


async def inactive_admin(s):
    u = m.User(username="dormant", is_active=False)
    u.groups = [(await s.execute(select(m.Group).where(
        m.Group.name == "site-admins"))).scalar_one()]
    s.add(u)


db(inactive_admin)
s1 = call("/api/users/root", "PATCH", {"is_active": False}, ROOT)
s2 = call("/api/groups/site-admins/members/root", "DELETE", token=ROOT)
check("a disabled admin does not count as another one", s1[0] == s2[0] == 409, (s1, s2))

out = mcp("root", "create_group", project=None, name="qa")
check("a group is created", out.get("ok"), out)
out = mcp("root", "add_group_member", project=None, group="qa", username="tester")
check("...and joined", out.get("ok"), out)
out = mcp("lead", "grant_project_access", role="admin", username="viewer")
check("granting access waits", out.get("approval_required"), out)
out = mcp("tester", "grant_project_access", role="user", username="viewer")
check("...and takes a project admin", "admin required" in str(out.get("error")), out)
out = mcp("lead", "grant_project_access", project="TOOLB", role="user", username="viewer")
check("...on that project", out.get("http") == 404, out)
out = mcp("root", "invite_user", project=None, email="new@acme.example")
check("an invite without email set up says so", "SMTP" in str(out.get("error")), out)
other = db(lambda s: seed(s, "API key", A))


async def not_mine(s):
    (await s.get(m.ApiKey, other.id)).user_id = UIDS["lead"]


db(not_mine)
out = mcp("root", "revoke_api_keys", project=None, ids=[other.id])
check("another person's API key is not found", "no such API key" in str(out.get("error")), out)

listing = mcp("root", "get_site_settings", project=None)
check("site settings are read", listing["settings"]["site.name"]["label"] == "Site name", listing)
out = mcp("root", "edit_site_settings", project=None,
          values={"websearch.api_key": SECRET, "site.name": "Synthetic"})
check("an engagement's credential is not one for the site", out.get("refused"), out)
SITE_KEY = "synthetic-site-key-for-tests"
out = mcp("root", "edit_site_settings", project=None,
          values={"websearch.api_key": SITE_KEY, "site.name": "Synthetic"})
check("a secret is stored and not returned", out.get("ok") and SITE_KEY not in json.dumps(out)
      and db(lambda s: s.get(m.Setting, "websearch.api_key")).value == SITE_KEY, out)
listing = mcp("root", "get_site_settings", project=None)
check("...then shown only as set", listing["settings"]["websearch.api_key"].get("secret_set")
      and SITE_KEY not in json.dumps(listing))
for key, value in (("agent.allow_writes", True), ("agent.egress_enforce", "warn"),
                   ("slack.chat_write_projects", "TOOLA"), ("audit.retain_days", 1)):
    out = mcp("root", "edit_site_settings", project=None, values={key: value})
    check(f"{key} takes a person", out.get("status") == 403, out)
s1 = call("/api/settings", "PATCH", {"values": {"audit.retain_days": 90}}, KEYS["root"]["key"])
s2 = call("/api/settings/audit.retain_days", "DELETE", token=KEYS["root"]["key"])
s3 = call("/api/settings", "PATCH", {"values": {"audit.retain_days": 90}}, ROOT)
check("...not an API key", (s1[0], s2[0], s3[0]) == (403, 403, 200), (s1, s2, s3))
mcp("root", "edit_project", name="Tools A")
out = mcp("root", "get_project")
check("a project is edited", out["name"] == "Tools A", out)
out = mcp("root", "edit_project", agentic_auto_approve=True)
check("no tool turns auto-approve on", "no argument" in str(out.get("error")), out)
out = mcp("root", "edit_project_llm", agent_provider="local", agent_local_token=SECRET)
check("a project's LLM token is stored, not returned", out.get("ok")
      and SECRET not in json.dumps(out) + json.dumps(mcp("root", "get_project_llm")), out)
out = mcp("root", "set_project_llm_profiles", profiles=[
    {"name": "a", "provider": "openai", "model": "m", "token": SECRET}])
check("...nor a failover profile's", out.get("ok") and SECRET not in json.dumps(out), out)
out = mcp("root", "set_cloud_account", provider="aws", access_key_id="SYNTHETICKEYID",
          secret_key=SECRET, region="us-east-2", max_instances=3)
check("a cloud account is stored, not returned", out.get("ok")
      and SECRET not in json.dumps(out) and "SYNTHETICKEYID" not in json.dumps(out), out)
out = mcp("root", "set_cloud_account", provider="aws", rotate_minutes=20)
kept = db(lambda s: s.scalar(select(m.CloudAccount).where(
    m.CloudAccount.project_id == A, m.CloudAccount.provider == "aws")))
check("...and changing one field keeps the rest", (kept.region, kept.max_instances,
      kept.rotate_minutes, kept.access_key_id) == ("us-east-2", 3, 20, "SYNTHETICKEYID"), out)
out = mcp("root", "delete_project", code="TOOLB")
check("only this project can be deleted from here", "no such project" in str(out.get("error")), out)
out = mcp("root", "delete_project", code="TOOLA")
check("deleting it says what goes", "targets" in str(out["would_delete"]["deleted_with_it"]), out)
on("root", False)
check("no secret in an approval or the audit", not db(leaked))

# ----------------------------------------------------------------- the agent
print("\n== the built-in agent ==")


async def _thread(s):
    row = m.AgentSession(project_id=A, title="t")
    s.add(row)
    await s.flush()
    return row.id


THREAD = db(_thread)


def agent(who, role, tool, turbo=False, turbo_by=None, auto=None, auto_edit=None, **args):
    async def go():
        async with SessionLocal() as s:
            user, pr = await s.get(m.User, UIDS[who]), await s.get(m.Project, A)
            tools = {t.name: t for t in build(s, pr, user, True, role=role)}
            if tool not in tools:
                return {"absent": True}
            ctx = gate.GateContext(project_id=A, session_id=THREAD, user_id=user.id,
                                   turbo=turbo, turbo_by_id=turbo_by, auto=auto,
                                   auto_edit=auto_edit)
            with gate.active(ctx):
                return json.loads(unframe(await run_tool(tools[tool], args)))
    return LOOP.run_until_complete(go())


def agent_delete(who="tester", role="user", tool="delete_findings", entity="finding", **kw):
    row = db(lambda s: seed(s, entity, A))
    token = agent(who, role, tool, ids=[row.id])["confirm_token"]
    return row, token, agent(who, role, tool, ids=[row.id], confirm_token=token, **kw)


check("a preview is not held", agent(
    "tester", "user", "delete_findings",
    ids=[db(lambda s: seed(s, "finding", A)).id]).get("deleted") == 0)
row, token, out = agent_delete()
check("a delete is", out.get("approval_required") and exists(row), out)
call(f"/api/approvals/{out['approval_id']}/decide?project=TOOLA", "POST",
     {"decision": "approve"}, TOK["tester"])
out = agent("tester", "user", "delete_findings", ids=[row.id], confirm_token=token)
check("approved, it runs", out.get("deleted") == 1 and not exists(row), out)
row, _, out = agent_delete(turbo=True, turbo_by=UIDS["tester"])
check("auto-approve on the chat covers deletes", not exists(row), out)
row, _, out = agent_delete(turbo=True)
check("a switch thrown before Require Approval does not", exists(row), out)
row, _, out = agent_delete("lead", "admin", "delete_contacts", "contact",
                           turbo=True, turbo_by=UIDS["tester"])
check("nor one thrown by somebody who could not approve it", exists(row), out)


async def standing():
    return UIDS["lead"]


row, _, out = agent_delete(auto=standing)
check("a project's auto-approve alone does not cover a delete", exists(row), out)
row, _, out = agent_delete(turbo=True)
check("nor does a chat switched to auto-approve before deletes existed", exists(row), out)
row, _, out = agent_delete(auto=standing, auto_edit=standing)
check("the project's own switch for editing records does", not exists(row), out)


def project_switch(who=None, **body):
    status, out = call("/api/projects/TOOLA", "PATCH", body, who or TOK["lead"])
    return status, (out or {}).get("agentic_auto_edit") if status == 200 else out


async def releases(edits):
    async with SessionLocal() as s:
        t = await seed(s, "target", A)
        return await sessions.auto_approver(s, A, t.id, edits=edits)


check("it needs auto-approve first", project_switch(agentic_auto_edit=True)[0] == 422)
check("turning auto-approve on does not turn it on",
      project_switch(agentic_testing=True, agentic_auto_approve=True) == (200, False))
check("so sessions are approved but may not edit",
      LOOP.run_until_complete(releases(False)) == UIDS["lead"]
      and LOOP.run_until_complete(releases(True)) is None)
check("a person turns it on", project_switch(agentic_auto_edit=True) == (200, True))
check("then they may", LOOP.run_until_complete(releases(True)) == UIDS["lead"])
check("an API key cannot turn it on",
      project_switch(KEYS["root"]["key"], agentic_auto_edit=True)[0] == 403)
check("turning auto-approve off turns it off",
      project_switch(agentic_auto_approve=False) == (200, False)
      and project_switch(agentic_auto_approve=True) == (200, False))
project_switch(agentic_testing=False, agentic_auto_approve=False)
check("no edit or delete of anything but target records is ever for a session", {
    op.entity for op in tooldefs.OPS if op.unattended} <= set(tooldefs._RECORDS))
check("a user is not offered admin or site tools",
      agent("tester", "user", "delete_contacts").get("absent")
      and agent("lead", "admin", "delete_skill").get("absent"))
bypassed = agent("tester", "admin", "delete_contacts", turbo=True, turbo_by=UIDS["tester"],
                 ids=[1])
check("the role is read again on the call", "admin required" in str(bypassed.get("error")),
      bypassed)

print("\n== a deploy approved once runs once ==")


async def twice():
    ctx = gate.GateContext(project_id=A, session_id=THREAD, user_id=UIDS["lead"])
    with gate.active(ctx):
        first = await gate.decide("deploy_cloud_ghosts", {"count": 1})
        async with SessionLocal() as s:
            row = await s.get(m.Approval, first.approval_id)
            row.status, row.decided_by, row.decided_at = "approved", "human", m.utcnow()
            await s.commit()
        return [(await gate.decide("deploy_cloud_ghosts", {"count": 1})).allow
                for _ in range(2)]


check("the second asks again", LOOP.run_until_complete(twice()) == [True, False])

print("\n== a model cannot release itself ==")


async def as_tool(method, path, body, query=None):
    async with SessionLocal() as s:
        who = toolrun.Caller(user=await s.get(m.User, UIDS["root"]), project=None, via="agent")
    return (await toolrun.request(who, method, path, query, body))[0]


pending = db(lambda s: s.scalar(select(m.Approval.id).where(
    m.Approval.status == "pending", m.Approval.project_id == A).limit(1)))
for method, path, body, query in (
        ("POST", f"/api/approvals/{pending}/decide", {"decision": "approve"}, {"project": "TOOLA"}),
        ("POST", "/api/approvals/bulk", {"ids": [pending], "decision": "approve"}, None),
        ("POST", "/api/approvals/turbo", {"turbo": True}, {"project": "TOOLA", "thread": THREAD}),
        ("PATCH", "/api/tools/delete_findings", {"require_approval": False}, None),
        ("PATCH", f"/api/auth/keys/{KEYS['root']['id']}", {"bypass_approvals": True}, None),
        ("PATCH", "/api/projects/TOOLA", {"agentic_auto_approve": True}, None),
        ("POST", "/api/approval-rules", {"name": "x", "pattern_type": "string", "pattern": "x"},
         {"project": "TOOLA"}),
        ("PATCH", "/api/approval-rules/1", {"enabled": False}, {}),
        ("DELETE", "/api/approval-rules/1", None, {"project": "TOOLA"})):
    status = LOOP.run_until_complete(as_tool(method, path, body, query))
    check(f"{method} {path.replace(str(pending), 'N')} from a tool", status == 403, status)
    key = call(path + ("?" + "&".join(f"{k}={v}" for k, v in query.items()) if query else ""),
               method, body, KEYS["root"]["key"])
    check("...and from an API key", key[0] == 403, key)
names = {r["name"] for r in rows.values()}
check("no tool decides, switches or edits the audit", not [
    n for n in names if "turbo" in n or "audit_" in n or "bypass" in n
    or ("approv" in n and n not in ("list_waiting_approvals", "check_approval"))])

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
