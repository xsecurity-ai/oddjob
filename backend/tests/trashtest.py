"""The trash: what a delete takes, that nothing sees it, and what comes back.

The first half is driven by the schema. It writes one row into EVERY table a
delete can reach, each full of one odd word, and then looks for that word in
every table of the database. A new table, or a new column that copies a
finding's text somewhere, is covered without anybody editing this file, and
fails here until the trash takes it along.

Runs the app in this process, so that the worker's passes happen when asked.
"""
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
os.environ["ODDJOB_DB_NULLPOOL"] = "1"

import asyncio
import json
import logging
import re
import time
import traceback
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    Integer,
    LargeBinary,
    func,
    insert,
    select,
    text,
    update,
)

from app import events, holding, toolrun, trash
from app.db import SessionLocal
from app.main import app
from app.models import (
    TRASH_KINDS,
    AgentTask,
    AuditEvent,
    Base,
    Event,
    Project,
    ReportBlob,
    Setting,
    Target,
    TargetAddress,
    TrashItem,
    TrashRow,
    User,
    Vuln,
    WebAddress,
)
from app.targetshare import in_project

ok = fail = 0
WORD = "zqtrashword"          # only on rows a delete should take
OTHER = "keepme"              # on rows that must stay
OWN = {"trash_items", "trash_rows"}
#: Where a deleted record may still be named, and why.
RECORDS = {"audit_events": "who deleted what is the point of it"}


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


class Http:
    def __init__(self):
        self.c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                   base_url="http://test", timeout=120)

    async def __call__(self, method, path, who=None, body=None, **params):
        head = {"Authorization": f"Bearer {who}"} if who else {}
        r = await self.c.request(method, path, json=body, headers=head,
                                 params={k: v for k, v in params.items() if v is not None})
        try:
            return r.status_code, r.json() if r.content else None
        except ValueError:
            return r.status_code, r.text


# ------------------------------------------------ one row in every table
FIXED = {("tags", "entity_type"): "target", ("intel_links", "kind"): "web",
         ("report_revisions", "severity"): "low", ("report_blobs", "mime"): "image/png"}


class Filler:
    """Writes a full row into any table, making the rows it needs first."""

    def __init__(self, session, project_id, user_id):
        self.s = session
        self.made = {"projects": project_id, "users": user_id}
        self.busy = set()
        self.n = 1000

    async def row(self, name, word):
        if name in self.made:
            return self.made[name]
        self.busy.add(name)
        table, values, later = Base.metadata.tables[name], {}, {}
        for c in table.columns:
            fk = next(iter(c.foreign_keys), None)
            if fk is not None:
                to = fk.column.table.name
                if to in self.made:
                    values[c.name] = self.made[to]
                elif to == name or to in self.busy or (c.nullable and to in self.inside):
                    later[c.name] = to
                elif to in self.inside or not c.nullable:
                    values[c.name] = await self.row(
                        to, word if to in self.inside else OTHER)
                continue
            if c.primary_key and c.name == "id":
                continue
            self.n += 1
            kind, size = c.type, getattr(c.type, "length", None)
            if (name, c.name) in FIXED:
                values[c.name] = FIXED[name, c.name]
            elif isinstance(kind, Boolean):
                values[c.name] = True
            elif isinstance(kind, (Integer, BigInteger)):
                values[c.name] = self.n
            elif isinstance(kind, Float):
                values[c.name] = 0.1 + self.n
            elif isinstance(kind, DateTime):
                values[c.name] = datetime(2026, 1, 2, 3, 4, 5, 678901, UTC)
            elif isinstance(kind, LargeBinary):
                values[c.name] = b"\x00\xff" + word.encode()
            elif isinstance(kind, JSON):
                values[c.name] = {"b": [word, None, 1.25], "a": "\u00e9\n\"'"}
            else:
                values[c.name] = f"{word}-{self.n} \u00e9'\"\\"[:size]
        for soft, col, of in trash.MIRRORS:
            if soft == name and of in self.inside:
                values[col] = self.made.get(of) or (
                    None if of in self.busy else await self.row(of, word))
        pk = trash._pk(name)
        self.made[name] = (await self.s.execute(
            insert(table).values(values).returning(table.c[pk]))).scalar_one()
        for col, to in later.items():
            self.later.append((table, table.c[pk] == self.made[name], col, to))
        self.busy.discard(name)
        return self.made[name]

    async def everything(self, root):
        self.inside, self.later = set(trash.tables(root)), []
        # Rows that would only be unlinked: they stay, and must be linked again.
        outside = [k for k in trash._keys() if k.rule == "unlink" and k.to in self.inside
                   and k.table not in self.inside]
        await self.row(root, WORD)
        for name in trash.tables(root):
            await self.row(name, WORD)
        for table, where, col, to in self.later:
            await self.s.execute(update(table).where(where).values({col: self.made[to]}))
        links = {}
        for k in outside:
            table = Base.metadata.tables[k.table]
            await self.row(k.table, OTHER)
            await self.s.execute(update(table).where(
                table.c[trash._pk(k.table)] == self.made[k.table])
                .values({k.column: self.made[k.to]}))
            links[k.table, k.column] = self.made[k.to]
        await self.s.commit()
        return links


async def dump(names):
    """{table: every row as the database prints it}."""
    out = {}
    async with SessionLocal() as s:
        for n in names:
            out[n] = sorted((await s.execute(text(
                f'SELECT row_to_json(t)::text FROM "{n}" t'))).scalars())
    return out


async def seen(word):
    """Every table but the trash's own with this word anywhere in it."""
    hex_ = word.encode().hex()
    out = []
    async with SessionLocal() as s:
        for n in Base.metadata.tables:
            if n in OWN or n in RECORDS:
                continue
            if (await s.execute(text(
                    f'SELECT count(*) FROM "{n}" t WHERE row_to_json(t)::text ILIKE :w '
                    "OR row_to_json(t)::text ILIKE :h"),
                    {"w": f"%{word}%", "h": f"%{hex_}%"})).scalar_one():
                out.append(n)
    return out


async def count(model, *where):
    async with SessionLocal() as s:
        return (await s.execute(
            select(func.count()).select_from(model).where(*where))).scalar_one()


async def age(days, *where):
    """Make items look as if they were deleted that long ago."""
    async with SessionLocal() as s:
        await s.execute(update(TrashItem).where(*where).values(
            deleted_at=datetime.now(UTC) - timedelta(days=days)))
        await s.commit()


# ------------------------------------------------------------- the schema half
async def every_table(http, admin, user_id):
    print("\n== every table a delete reaches ==")
    for kind, root in TRASH_KINDS.items():
        code = f"SCH{kind[0].upper()}"
        await http("POST", "/api/projects", admin, {"code": code, "name": "Schema"})
        async with SessionLocal() as s:
            pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
            f = Filler(s, pr.id, user_id)
            links = await f.everything(root)
        names = [*trash.tables(root), *(c[2] for c in trash.COPIES
                                        if c[0] in trash.tables(root))]
        before = await dump(names)
        whole = await dump({t for t, _ in links})
        check(f"{kind}: the fixture filled all {len(names)} tables",
              all(before.values()), [n for n in names if not before[n]])
        async with SessionLocal() as s:
            user = await s.get(User, user_id)
            done = await trash.delete(s, kind, {f.made[root]: pr.id}, user=user,
                                      via=("person", None), reason="a test")
            await s.commit()
        left = await seen(WORD)
        check(f"{kind}: nothing of it is left in any table", not left, left)
        cut = [k for k in links if await _value(k, f.made[k[0]]) is not None]
        check(f"{kind}: {len(links)} links from what stays are cut", not cut, cut)
        async with SessionLocal() as s:
            user = await s.get(User, user_id)
            out = await trash.restore(s, done[pr.id].items[0], user=user,
                                      via=("person", None))
            await s.commit()
        check(f"{kind}: restore says nothing was lost", out["not_restored"] == {}, out)
        after = await dump(names)
        extra = {n: set(after[n]) - set(before[n]) for n in names if n == "events"}
        for n in extra:
            after[n] = [r for r in after[n] if r in before[n]]
        wrong = [n for n in names if after[n] != before[n]]
        check(f"{kind}: every row is back exactly as it was, ids included", not wrong,
              [(n, before[n][:1], after[n][:1]) for n in wrong][:2])
        check(f"{kind}: links from what stayed point at it again",
              await dump({t for t, _ in links}) == whole)
        check(f"{kind}: the trash is empty after",
              await count(TrashItem) == 0 and await count(TrashRow) == 0)
        async with SessionLocal() as s:
            await s.execute(text("DELETE FROM projects WHERE id = :i"), {"i": pr.id})
            await s.commit()

    rest = [k for k in trash._keys() if k.rule == "hold" and any(
        k.to in trash.tables(r) for r in TRASH_KINDS.values())]
    check("no key would stop a delete", not rest, rest)
    soft = [f"{t.name}.{c.name}" for t in Base.metadata.tables.values() for c in t.columns
            if not c.foreign_keys and t.name not in OWN
            and re.fullmatch(r"(target|vuln|finding|report|poc|logbook)_id", c.name)]
    known = {"exploration_nodes.vuln_id", "exploration_nodes.logbook_id",
             # The log book is on the target itself, so these go with it.
             "target_logbook.vuln_id", "target_logbook.poc_id"}
    check("a column that names a record without a key is a decision",
          set(soft) == known, sorted(set(soft) ^ known))


async def _value(key, pk):
    table = Base.metadata.tables[key[0]]
    async with SessionLocal() as s:
        return (await s.execute(select(table.c[key[1]]).where(
            table.c[trash._pk(key[0])] == pk))).scalar_one()


def one_door():
    print("\n== one door ==")
    may = {"app/trash.py", "app/models.py", "app/toolrun.py"}
    bad = [str(p.relative_to(ROOT / "backend")) for p in (ROOT / "backend/app").rglob("*.py")
           if re.search(r"\bTrashItem\b|\bTrashRow\b|trash_items|trash_rows", p.read_text())
           and str(p.relative_to(ROOT / "backend")) not in may]
    check("only app/trash.py reads the trash tables", not bad, bad)
    check("toolrun knows items, never their rows",
          "TrashRow" not in (ROOT / "backend/app/toolrun.py").read_text())
    # Every other delete of a target, finding or report goes around the trash.
    past = {
        "app/merge.py: session.delete(src)":
            "what it held is on the survivor by then",
        "app/assetwork.py: session.delete(v)":
            "a scanner's own finding nobody has looked at, taken back by the scanner",
        "app/routers/agents.py: session.delete(t)": "a task",
        "app/routers/templates.py: session.delete(t)": "a template",
    }
    found = {f"{p.relative_to(ROOT / 'backend')}: {hit}"
             for p in (ROOT / "backend/app").rglob("*.py") if p.name != "trash.py"
             for hit in re.findall(
                 r"session\.delete\((?:t|v|src|dst|target|vuln|finding|report)\)"
                 r"|\bdelete\((?:Target|Vuln|Report)\)"
                 r"|DELETE FROM (?:targets|vulns|reports)\b", p.read_text())}
    check("what deletes one without the trash is a decision", found == set(past),
          sorted(found ^ set(past)))
    body = (ROOT / "backend/app/routers/trash.py").read_text()
    check("no route returns a row's data", ".data" not in body)


# ------------------------------------------------------------- behavior
async def fixture(http, who, code, host="web.acme.example", word=WORD):
    """A target with a bit of everything, made the way people make it."""
    ids = {}
    _, t = await http("POST", "/api/targets", who, {
        "host": host, "ip_addresses": ["203.0.113.9"], "notes": f"{word} note"}, project=code)
    ids["target"] = t["id"]
    st, sv = await http("POST", "/api/services", who, {
        "host": host, "port": 443, "protocol": "tcp", "name": "https",
        "product": f"{word}-server"}, project=code)
    ids["service"] = sv["id"]
    st, v = await http("POST", "/api/vulns", who, {
        "host": host, "title": f"{word} finding", "severity": "high",
        "external_id": f"{word}-1"}, project=code)
    assert st == 201, v
    ids["finding"] = v["id"]
    st, c = await http("POST", "/api/secrets/finding", who, {
        "host": host, "title": f"{word} key in page", "severity": "high",
        "secret": f"{word}-not-a-real-secret"}, project=code)
    assert st == 201, c
    ids["secret_finding"] = c["finding"]["id"]
    st, p = await http("POST", "/api/pocs", who, {
        "host": host, "title": f"{word} proof", "vuln_id": v["id"]}, project=code)
    assert st == 201, p
    ids["poc"] = p["id"]
    await http("PATCH", f"/api/vulns/{v['id']}/triage", who, {
        "triage": "true_positive", "reason": f"{word} checked by hand"})
    await http("POST", f"/api/targets/{code}/{host}/timeline", who, {
        "summary": f"{word} said"})
    await http("POST", f"/api/targets/{code}/{host}/logbook", who, {
        "action": f"{word} tried", "outcome": "no_effect", "technique": "test"})
    await http("POST", "/api/web", who, {
        "target_id": t["id"], "url": f"https://{host}/{word}", "status_code": 200})
    for kind, i in (("target", t["id"]), ("vuln", v["id"])):
        await http("POST", "/api/tags", who, {
            "entity_type": kind, "ids": [i], "tags": [f"{word}-tag"]}, project=code)
    return ids


async def reads(http, who, code, skip=()):
    """Every GET that a project alone is enough for. -> {path: body}."""
    out = {}
    for path, verbs in app.openapi()["paths"].items():
        op = verbs.get("get")
        if op is None or any(s in path for s in skip):
            continue
        ps = op.get("parameters", [])
        need = {p["name"] for p in ps if p.get("required")}
        if need - {"project"} or re.findall(r"{(?!project})", path):
            continue
        if not any(p["name"] == "project" for p in ps):
            continue
        st, body = await http("GET", path.replace("{project}", code), who, project=code)
        out[path] = (st, body if isinstance(body, str) else json.dumps(body))
    return out


async def invisible(http, admin):
    print("\n== nothing shows a trashed record ==")
    await http("POST", "/api/projects", admin, {"code": "INV", "name": "Invisible"})
    base = (await http("GET", "/api/stats", admin, project="INV"))[1]
    skip = ("/events", "/stream", "/trash", "/audit")
    ids = await fixture(http, admin, "INV")
    live = await reads(http, admin, "INV", skip)
    showed = [p for p, (_, b) in live.items() if WORD in b]
    check(f"while it is live, {len(showed)} of {len(live)} reads show it",
          len(showed) >= 10, showed)
    st, gone = await http("DELETE", "/api/targets/INV/web.acme.example", admin,
                          reason="wrong host")
    check("deleting answers with where it went", st == 200 and len(gone["trash_ids"]) == 1
          and gone["retention_days"] == 30 and not gone["permanent"], gone)
    after = await reads(http, admin, "INV", skip)
    leaks = [p for p, (_, b) in after.items() if WORD in b or "web.acme.example" in b]
    check("in the trash, no read shows it: lists, counts, exports, search, reports",
          not leaks, leaks)
    broke = [p for p, (s, _) in after.items() if s >= 500]
    check("and none of them breaks", not broke, broke)
    check("the project's counts are what they were before it existed",
          (await http("GET", "/api/stats", admin, project="INV"))[1] == base)
    for path in (f"/api/vulns/{ids['finding']}", f"/api/pocs/{ids['poc']}",
                 "/api/targets/INV/web.acme.example"):
        got = await http("GET", path, admin, project="INV")
        check(f"{path.split('/')[2]} by id is a 404", got[0] == 404, got)
    from app.agent.tools import build
    async with SessionLocal() as s:
        user = (await s.execute(select(User).where(User.username == "root"))).scalar_one()
        pr = (await s.execute(select(Project).where(Project.code == "INV"))).scalar_one()
        tools = await _tools(build, s, pr, user)
        said = {}
        for name in ("list_targets", "list_findings", "list_vulns", "stats", "list_services",
                     "list_logbook", "rank_targets", "list_scope", "read_facts"):
            if name in tools:
                said[name] = json.dumps(await tools[name].fn(), default=str)
    check(f"the assistant's own tools do not see it ({len(said)} asked)",
          len(said) >= 3 and not [n for n, b in said.items() if WORD in b], list(said))

    st, page = await http("GET", "/api/projects/INV/trash", admin)
    it = page["items"][0]
    check("the trash lists it", page["total"] == 1 and it["name"] == "web.acme.example"
          and it["deleted_by"] == "root" and it["via"] == "person"
          and it["reason"] == "wrong host" and it["size_bytes"] > 0
          and it["contents"]["vulns"] == 2, it)
    check("without a word of its contents", WORD not in json.dumps(page))
    check("search finds it by name",
          (await http("GET", "/api/projects/INV/trash", admin, q="WEB.ACME"))[1]["total"] == 1
          and (await http("GET", "/api/projects/INV/trash", admin, q="nope"))[1]["total"] == 0)
    st, back = await http("POST", "/api/projects/INV/trash/restore", admin,
                          {"ids": gone["trash_ids"]})
    check("restore answers with what came back",
          st == 200 and back["restored"][0]["record_id"] == ids["target"]
          and back["restored"][0]["not_restored"] == {}, back)
    again = await reads(http, admin, "INV", skip)
    lost = [p for p in showed if WORD not in again[p][1]]
    check("everything that showed it shows it again", not lost, lost)
    st, v = await http("GET", f"/api/vulns/{ids['finding']}", admin)
    check("triage and proof are back on the finding",
          v["triage"] == "true_positive" and v["poc_id"] == ids["poc"],
          {k: v.get(k) for k in ("triage", "poc_id")})
    st, sec = await http("POST", f"/api/vulns/{ids['secret_finding']}/secret/reveal", admin)
    if st in (404, 405):
        st, sec = await http("GET", f"/api/vulns/{ids['secret_finding']}/secret", admin)
    check("and the stored secret still opens", f"{WORD}-not-a-real-secret" in json.dumps(sec),
          (st, str(sec)[:80]))
    return ids


async def _tools(build, s, pr, user):
    return {t.name: t for t in build(s, pr, user, False)}


async def findings(http, admin, ids):
    print("\n== findings ==")
    st, gone = await http("DELETE", f"/api/vulns/{ids['finding']}", admin)
    item = gone["trash_ids"]
    check("a finding goes to the trash", st == 200 and len(item) == 1, gone)
    st, p = await http("GET", f"/api/pocs/{ids['poc']}", admin, project="INV")
    check("its proof stays on the host, unlinked", st == 200 and p["vuln_id"] is None, p)
    # A scanner reports it again.
    st, v2 = await http("POST", "/api/vulns", admin, {
        "host": "web.acme.example", "title": f"{WORD} finding", "severity": "high",
        "external_id": f"{WORD}-1"}, project="INV")
    check("a trashed finding does not block a new one", st == 201, v2)
    st, r = await http("POST", "/api/projects/INV/trash/restore", admin,
                       {"ids": item, "merge": True})
    check("restoring beside a duplicate is refused, with the reason",
          r["restored"] == [] and str(v2["id"]) in r["failed"][0]["error"], r)
    await http("DELETE", f"/api/vulns/{v2['id']}", admin)

    st, host = await http("DELETE", "/api/targets/INV/web.acme.example", admin)
    st, r = await http("POST", "/api/projects/INV/trash/restore", admin, {"ids": item})
    check("a finding waits for its host",
          "restore that first" in r["failed"][0]["error"], r)
    st, r = await http("POST", "/api/projects/INV/trash/restore", admin,
                       {"ids": [*item, *host["trash_ids"]]})
    check("restoring both puts the host back first",
          [x["kind"] for x in r["restored"]] == ["target", "finding"], r)
    st, p = await http("GET", f"/api/pocs/{ids['poc']}", admin, project="INV")
    check("and the proof points at its finding again", p["vuln_id"] == ids["finding"], p)
    check("the finding was not doubled", await count(
        Vuln, Vuln.external_id == f"{WORD}-1") == 1)

    # The host is merged into another while the finding is in the trash.
    st, gone = await http("DELETE", f"/api/vulns/{ids['finding']}", admin)
    await http("POST", "/api/targets", admin, {"host": "www.acme.example"}, project="INV")
    st, m = await http("POST", "/api/enumerate/merge", admin,
                       {"into": "www.acme.example", "confirm": True},
                       project="INV", host="web.acme.example")
    st, r = await http("POST", "/api/projects/INV/trash/restore", admin,
                       {"ids": gone["trash_ids"]})
    async with SessionLocal() as s:
        v = await s.get(Vuln, ids["finding"])
        t = await s.get(Target, v.target_id) if v else None
    check("a finding follows a host that was merged away",
          t is not None and t.host == "www.acme.example", (st, m, r))
    # And the host is gone for good.
    st, gone = await http("DELETE", f"/api/vulns/{ids['finding']}", admin)
    await http("PUT", "/api/projects/INV/trash/retention", admin, {"days": 0, "confirm": True})
    await http("DELETE", "/api/targets/INV/www.acme.example", admin)
    st, r = await http("POST", "/api/projects/INV/trash/restore", admin,
                       {"ids": gone["trash_ids"]})
    check("a finding whose host is gone for good says so",
          "no longer in this project" in r["failed"][0]["error"], r)
    await http("PUT", "/api/projects/INV/trash/retention", admin, {"days": None})


async def false_positives(http, admin):
    print("\n== false positives ==")
    await http("POST", "/api/projects", admin, {"code": "FALSE", "name": "False positives"})
    nmap = ('<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sC" start="1760000000" '
            'version="7.94"><host><status state="up"/><address addr="203.0.113.20" '
            'addrtype="ipv4"/><hostnames><hostname name="ftp.acme.example" type="user"/>'
            '</hostnames><ports><port protocol="tcp" portid="21"><state state="open"/>'
            '<service name="ftp"/><script id="ftp-anon" output="Anonymous FTP login allowed '
            '(FTP code 230)"/></port></ports></host></nmaprun>')

    async def scan():
        st, r = await http("POST", "/api/scans/nmap", admin, {"xml": nmap}, project="FALSE")
        assert st == 200, r
        return r["vulns_created"]

    async def listed():
        _, r = await http("GET", "/api/vulns", admin, project="FALSE")
        return {x["id"]: x["triage"] for x in r["items"]}

    async def mark(i, verdict="false_positive"):
        return (await http("PATCH", f"/api/vulns/{i}/triage", admin, {"triage": verdict}))[1]

    async def restore(ids):
        return (await http("POST", "/api/projects/FALSE/trash/restore", admin, {"ids": ids}))[1]

    async def in_db(*where):
        async with SessionLocal() as s:
            return (await s.execute(select(Vuln.id, Vuln.triage, Vuln.validation_state).where(
                *where).execution_options(**holding.SEE))).all()

    new = await scan()
    [vid] = await listed()
    r = await mark(vid)
    check("a false positive goes to the trash", new == 1 and r["changed"] == 1
          and len(r["trash_ids"]) == 1 and r["trash_project"] == "FALSE"
          and not await listed(), r)
    first = r["trash_ids"]
    n = await scan()
    check("a scan that finds it again does not bring it back",
          n == 0 and not await listed(), n)
    kept = await in_db(Vuln.id != vid)
    check("it is remembered, hidden", [k[1:] for k in kept] == [
        ("false_positive", "false_positive")], kept)
    await scan()
    check("once, however often it is found", len(await in_db(Vuln.id != vid)) == 1)
    r = await restore(first)
    check("restoring it clears the verdict", len(r["restored"]) == 1
          and await listed() == {vid: "needs_investigating"}, (r, await listed()))
    check("and what was remembered is gone", len(await in_db()) >= 1
          and not await in_db(Vuln.triage_by == trash.REMEMBERED))
    check("the timeline says so", await count(Event, Event.summary.like("%verdict cleared")) == 1)
    await trash.work()
    check("and it stays", vid in await listed())

    # Verdicts that no route gave.
    st, two = await http("POST", "/api/vulns", admin, {
        "host": "ftp.acme.example", "title": "Second", "severity": "low"}, project="FALSE")
    async with SessionLocal() as s:
        await s.execute(update(Vuln).where(Vuln.id == two["id"]).values(triage="false_positive"))
        await s.commit()
    done = await trash.work(due=False)
    st, page = await http("GET", "/api/projects/FALSE/trash", admin)
    check("the worker takes the others", done["dismissed"] == 1 and two["id"] not in await listed()
          and [i["via"] for i in page["items"]] == ["rule"], (done, page))
    st, three = await http("POST", "/api/vulns", admin, {
        "host": "ftp.acme.example", "title": "Second", "severity": "low"}, project="FALSE")
    check("a person who files it again has filed it", three["id"] in await listed(), three)
    await mark(three["id"], "verified_benign")
    await trash.work()
    check("verified benign stays in the list", three["id"] in await listed())

    # After the purge nothing in the trash remembers it, but the hidden row does.
    r = await mark(vid)
    await scan()
    await age(31, TrashItem.id.in_(r["trash_ids"]))
    await trash.work()
    n = await scan()
    check("it is not filed again after the purge either", n == 0 and vid not in await listed()
          and await count(TrashItem, TrashItem.id.in_(r["trash_ids"])) == 0, n)

    # No trash: a verdict must not destroy the evidence.
    await http("PUT", "/api/projects/FALSE/trash/retention", admin, {"days": 0, "confirm": True})
    r = await mark(three["id"])
    await trash.work()
    check("a project without a trash keeps it in the list", not r["trash_ids"]
          and (await listed()).get(three["id"]) == "false_positive", r)


async def rediscovery(http, admin):
    print("\n== the host is found again ==")
    await http("POST", "/api/projects", admin, {"code": "RED", "name": "Rediscovery"})
    async with SessionLocal() as s:
        pid = (await s.execute(select(Project.id).where(Project.code == "RED"))).scalar_one()
        s.add_all([
            AgentTask(project_id=pid, kind="nmap", args=json.dumps(
                {"targets": ["web.acme.example"]}), status="queued"),
            AgentTask(project_id=pid, kind="httpx", args=json.dumps(
                {"targets": ["https://web.acme.example/", "other.acme.example"]}),
                status="queued"),
            AgentTask(project_id=pid, kind="nmap", args=json.dumps(
                {"targets": ["203.0.113.9"]}), status="queued"),
            AgentTask(project_id=pid, kind="nmap", args=json.dumps(
                {"targets": ["notweb.acme.example", "xweb.acme.example"]}), status="queued"),
            AgentTask(project_id=pid, kind="amass", args=json.dumps(
                {"domain": "acme.example"}), status="queued")])
        await s.commit()
    ids = await fixture(http, admin, "RED")
    st, gone = await http("DELETE", "/api/targets/RED/web.acme.example", admin)
    async with SessionLocal() as s:
        left = {(t.kind, t.args) for t in (await s.execute(select(AgentTask).where(
            AgentTask.project_id == pid))).scalars()}
    check("queued work on it is cancelled, by name and by address",
          len(left) == 3 and not [a for _, a in left if '"web.acme.example' in a
                                  or "//web." in a or "203.0.113.9" in a], left)
    check("a task on several hosts keeps the others",
          ("httpx", json.dumps({"targets": ["other.acme.example"]})) in left, left)
    check("an address only it had is not left to be scanned",
          await count(TargetAddress, TargetAddress.project_id == pid) == 0)

    xml = ('<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap" start="1760000000" '
           'version="7.94"><host><status state="up"/><address addr="203.0.113.9" '
           'addrtype="ipv4"/><hostnames><hostname name="web.acme.example" type="user"/>'
           '</hostnames><ports><port protocol="tcp" portid="8443"><state state="open"/>'
           '<service name="https-alt"/></port></ports></host></nmaprun>')
    st, r = await http("POST", "/api/scans/import", admin,
                       {"content": xml, "format": "nmap"}, project="RED")
    check("a strict import neither revives it nor is blocked by it",
          st < 500 and await count(Target, Target.project_id == pid) == 0, (st, str(r)[:200]))
    st, r = await http("POST", "/api/scans/nmap", admin, {"xml": xml}, project="RED")
    async with SessionLocal() as s:
        new = (await s.execute(select(Target).where(Target.project_id == pid))).scalar_one()
        notes = (await s.execute(select(Event.summary).where(
            Event.target_id == new.id))).scalars().all()
    check("an import that may add hosts records a new one", new.id != ids["target"])
    check("whose timeline says one was deleted", any("in the trash" in n for n in notes), notes)
    st, page = await http("GET", "/api/projects/RED/trash", admin)
    check("and the trash says it was found again", page["items"][0]["found_again"] == new.id)
    st, r = await http("POST", "/api/projects/RED/trash/restore", admin,
                       {"ids": gone["trash_ids"]})
    check("restoring beside it is refused and offers a merge",
          r["failed"][0]["merge_into"] == "web.acme.example"
          and await count(Target, Target.project_id == pid) == 1, r)
    st, r = await http("POST", "/api/projects/RED/trash/restore", admin,
                       {"ids": gone["trash_ids"], "merge": True})
    async with SessionLocal() as s:
        got = (await s.execute(select(Target).where(in_project(pid)))).scalars().all()
        ports = (await s.execute(text(
            "SELECT port FROM services WHERE target_id = :t ORDER BY port"),
            {"t": new.id})).scalars().all()
        on = (await s.get(Vuln, ids["finding"])).target_id
    check("a merge ends with one host holding both", len(got) == 1 and got[0].id == new.id
          and ports == [443, 8443] and on == new.id, (r, ports))
    check("under its own name only", ".invalid" not in (got[0].hostnames or "")
          and got[0].host == "web.acme.example", got[0].hostnames)
    async with SessionLocal() as s:
        n = (await s.execute(select(func.count()).select_from(AgentTask).where(
            AgentTask.project_id == pid))).scalar_one()
    check("no task came back with it", n == 3, n)

    # Shared: only taken out of this one.
    await http("POST", "/api/projects", admin, {"code": "RED2", "name": "Second"})
    st, r = await http("POST", "/api/targets/RED/web.acme.example/share", admin,
                       {"project": "RED2", "confirm": "RED,RED2"})
    st, r = await http("DELETE", "/api/targets/RED/web.acme.example", admin)
    check("a shared host is only taken out of this project",
          r["kept_elsewhere"] and not r["trash_ids"]
          and await count(Target, Target.id == new.id) == 1, r)


async def reports(http, admin):
    print("\n== reports ==")
    await http("POST", "/api/projects", admin, {"code": "REP", "name": "Reports"})
    st, packs = await http("GET", "/api/reports/packs", admin, project="REP")
    if not packs:
        st, starters = await http("GET", "/api/reports/packs/starters", admin)
        await http("POST", "/api/reports/packs/import", admin, starters[0], project="REP")
        st, packs = await http("GET", "/api/reports/packs", admin, project="REP")
    made = []
    from app.models import Report, ReportFile, ReportRevision
    async with SessionLocal() as s:
        pid = (await s.execute(select(Project.id).where(Project.code == "REP"))).scalar_one()
        blob = ReportBlob(sha256="ab" * 32, mime="image/png", size=4, ciphertext=b"\x00\x01zz")
        s.add(blob)
        await s.flush()
        for n in (1, 2):
            r = Report(project_id=pid, title=f"{WORD} report {n}", number=n, position=n,
                       revision=1, archived_at=datetime.now(UTC))
            s.add(r)
            await s.flush()
            rev = ReportRevision(report_id=r.id, revision=1, title=r.title, markdown=WORD,
                                 sha256="cd" * 32, author="root", source="create")
            s.add(rev)
            await s.flush()
            s.add(ReportFile(revision_id=rev.id, blob_id=blob.id, path="images/a.png",
                             kind="image"))
            made.append(r.id)
        await s.commit()
        old = blob.id
    st, a = await http("DELETE", f"/api/reports/{made[0]}", admin)
    check("a shared picture stays while another report has it",
          st == 200 and await count(ReportBlob, ReportBlob.sha256 == "ab" * 32) == 1, a)
    st, b = await http("DELETE", f"/api/reports/{made[1]}", admin)
    check("and leaves with the last one", await count(ReportBlob, ReportBlob.sha256 == "ab" * 32) == 0)
    check("no table still has the text", not await seen(WORD + " report"))
    # The same picture is uploaded again meanwhile, and gets a new id.
    async with SessionLocal() as s:
        s.add(ReportBlob(sha256="ab" * 32, mime="image/png", size=4, ciphertext=b"\x00\x01zz"))
        await s.commit()
    st, r = await http("POST", "/api/projects/REP/trash/restore", admin,
                       {"ids": a["trash_ids"] + b["trash_ids"]})
    async with SessionLocal() as s:
        files = (await s.execute(select(ReportFile.blob_id, ReportBlob.ciphertext)
                                 .join(ReportBlob, ReportBlob.id == ReportFile.blob_id))).all()
    check("both come back onto the one that is there",
          len(r["restored"]) == 2 and len(files) == 2 and {f[0] for f in files} != {old}
          and all(f[1] == b"\x00\x01zz" for f in files), (r, files))
    await http("DELETE", f"/api/reports/{made[0]}", admin)
    await http("DELETE", f"/api/reports/{made[1]}", admin)
    await age(31, TrashItem.project_id == pid)
    await trash.work()
    check("a purge takes the picture's bytes with it", await count(
        TrashRow, TrashRow.tbl == "report_blobs") == 0
          and await count(ReportBlob, ReportBlob.sha256 == "ab" * 32) == 0)


async def keeping(http, admin, member):
    print("\n== retention ==")
    st, r = await http("GET", "/api/projects/INV/trash/retention", admin)
    check("30 days by default, following the site",
          r == {"days": 30, "site_days": 30, "project_days": None, "max_days": 365}, r)
    await http("POST", "/api/projects", admin, {"code": "RET", "name": "Retention"})

    async def put(code="RET", who=admin, **body):
        return await http("PUT", f"/api/projects/{code}/trash/retention", who, body)

    async def add(host, code="RET"):
        await http("POST", "/api/targets", admin, {"host": host}, project=code)
        st, r = await http("DELETE", f"/api/targets/{code}/{host}", admin)
        return r["trash_ids"][0] if r["trash_ids"] else None

    ids = [await add(f"h{i}.acme.example") for i in range(3)]
    await age(10, TrashItem.id == ids[0])
    st, r = await put(days=7)
    check("lowering needs a yes, and says how many go and when",
          st == 428 and "1 of 3" in r["detail"] and "UTC" in r["detail"], r)
    st, im = await http("GET", "/api/projects/RET/trash/retention/preview", admin, days=7)
    check("the preview says the same", im["removed_at_next_purge"] == 1
          and im["in_trash"] == 3 and im["lowers"], im)
    st, r = await put(days=7, confirm=True)
    check("confirmed, it applies", st == 200 and r["days"] == 7 and r["project_days"] == 7, r)
    check("and nothing was purged in the request", await count(
        TrashItem, TrashItem.id.in_(ids)) == 3)
    await trash.work(due=False)
    check("nor by a pass that was only asked to finish work", await count(
        TrashItem, TrashItem.id.in_(ids)) == 3)
    st, r = await put(days=90)
    await trash.work()
    check("raised again before the purge, it is saved", await count(
        TrashItem, TrashItem.id.in_(ids)) == 3)
    for bad in (-1, 366, 1.5, "x"):
        check(f"{bad!r} is refused", (await put(days=bad))[0] == 422)

    # Site-wide.
    async def site(value, **more):
        return await http("PATCH", "/api/settings", admin,
                          {"values": {"trash.retention_days": value}, **more})
    red = await add("site.acme.example", "RED")
    await age(20, TrashItem.id == red)
    st, r = await site(14)
    check("lowering the site's needs a yes too", st == 428 and "1 of" in r["detail"], r)
    st, r = await http("GET", "/api/settings/trash/preview", admin, days=14)
    check("which does not count a project with its own", r["in_trash"] < await count(TrashItem), r)
    st, _ = await site(14, confirm_trash=True)
    check("then applies", st == 200)
    await trash.work()
    check("to projects that follow it, and to no other",
          await count(TrashItem, TrashItem.id == red) == 0
          and await count(TrashItem, TrashItem.id.in_(ids)) == 3)
    check("out of range is refused", (await site(400))[0] == 422 and (await site(-1))[0] == 422)
    st, _ = await site(60)
    check("raising it needs no yes", st == 200)
    st, r = await http("DELETE", "/api/settings/trash.retention_days", admin)
    check("clearing it back to 30 lowers it, so asks", st == 428, r)
    st, r = await http("DELETE", "/api/settings/trash.retention_days", admin,
                       confirm_trash="true")
    check("and does it when told", st == 204, r)

    # Exactly on time, never early.
    async with SessionLocal() as s:
        await s.execute(update(TrashItem).where(TrashItem.id == ids[1]).values(
            deleted_at=func.now() - text("interval '90 days' + interval '30 seconds'")))
        await s.commit()
    await trash.work()
    check("30 seconds before its time it stays", await count(TrashItem, TrashItem.id == ids[1]))
    await age(91, TrashItem.id == ids[1])
    await trash.work()
    check("after its time it goes", not await count(TrashItem, TrashItem.id == ids[1]))
    async with SessionLocal() as s:
        said = (await s.execute(select(AuditEvent.action, AuditEvent.detail).where(
            AuditEvent.action.in_(("trash.purge", "trash.purge.batch")))
            .order_by(AuditEvent.id.desc()).limit(2))).all()
        await s.merge(Setting(key="trash.retention_days", value="soon"))
        await s.commit()
    check("one audit entry for the batch and one for the item",
          {a for a, _ in said} == {"trash.purge", "trash.purge.batch"}
          and all("h1.acme.example" in d or "RET/target" in d for _, d in said), said)
    keep = await add("odd.acme.example", "RED")
    await age(300, TrashItem.id == keep)
    await trash.work()
    check("a setting that cannot be read purges nothing",
          await count(TrashItem, TrashItem.id == keep) == 1)
    async with SessionLocal() as s:
        await s.delete(await s.get(Setting, "trash.retention_days"))
        await s.commit()

    # None.
    st, r = await put(days=0)
    check("no retention needs a yes", st == 428 and "permanent" in r["detail"], r)
    await put(days=0, confirm=True)
    await http("POST", "/api/targets", admin, {"host": "now.acme.example"}, project="RET")
    before = await count(TrashItem)
    st, r = await http("DELETE", "/api/targets/RET/now.acme.example", admin)
    check("with none, a delete is permanent and says so",
          r["permanent"] and not r["trash_ids"] and await count(TrashItem) == before
          and await count(Target, Target.host == "now.acme.example") == 0, r)
    await trash.work()
    check("what was there goes at the next purge", await count(
        TrashItem, TrashItem.id.in_(ids)) == 0)
    await put(days=30)

    print("\n== closing and deleting a project ==")
    one = await add("close.acme.example")
    st, r = await http("PATCH", "/api/projects/RET", admin, {"status": "complete"})
    check("closing a project with a full trash asks", st == 428 and "1 item" in r["detail"], r)
    st, r = await http("PATCH", "/api/projects/RET", admin,
                       {"status": "complete", "confirm_trash": True})
    check("then closes", st == 200 and r["status"] == "complete", r)
    await http("PATCH", "/api/projects/RET", admin, {"status": "active"})
    await trash.work()
    check("opened again in time, nothing is lost", await count(TrashItem, TrashItem.id == one))
    await http("PATCH", "/api/projects/RET", admin, {"status": "archived", "confirm_trash": True})
    await trash.work()
    check("closed at the purge, its trash goes", not await count(TrashItem, TrashItem.id == one))
    await http("PATCH", "/api/projects/RET", admin, {"status": "active"})
    two = await add("last.acme.example")
    st, d = await http("GET", "/api/projects/RET/deletion", admin)
    check("the project's delete preview counts its trash", d["trash"] == 1, d)
    await http("DELETE", "/api/projects/RET", admin, confirm="RET")
    check("deleting the project takes its trash", not await count(TrashItem, TrashItem.id == two)
          and not await count(TrashRow, TrashRow.item_id == two))


async def who(http, admin, member, reader, stranger, key):
    print("\n== who may ==")
    base = "/api/projects/INV/trash"
    await http("POST", "/api/targets", admin, {"host": "who.acme.example"}, project="INV")
    st, gone = await http("DELETE", "/api/targets/INV/who.acme.example", member)
    i = gone["trash_ids"]
    check("a contributor sees the trash", (await http("GET", base, member))[0] == 200)
    check("a reader does not", (await http("GET", base, reader))[0] == 403)
    check("a stranger gets a 404", (await http("GET", base, stranger))[0] == 404)
    check("a reader cannot restore", (await http(
        "POST", base + "/restore", reader, {"ids": i}))[0] == 403)
    check("a contributor cannot delete for good", (await http(
        "POST", base + "/purge", member, {"ids": i}))[0] == 403)
    check("or set retention", (await http(
        "PUT", base + "/retention", member, {"days": 90}))[0] == 403)
    check("an admin's API key cannot delete for good", (await http(
        "POST", base + "/purge", key, {"ids": i}))[0] == 403)
    check("or set the project's retention", (await http(
        "PUT", base + "/retention", key, {"days": 90}))[0] == 403)
    check("or the site's", (await http("PATCH", "/api/settings", key, {
        "values": {"trash.retention_days": 90}}))[0] == 403)
    st, r = await http("POST", "/api/projects/RED/trash/restore", admin, {"ids": i})
    check("an item of another project is not found here",
          "not in this project" in r["failed"][0]["error"], r)
    st, r = await http("POST", base + "/purge", admin, {})
    check("emptying the trash wants the code typed", st == 428 and "INV" in r["detail"], r)
    st, r = await http("POST", base + "/restore", member, {"ids": i})
    check("a contributor restores", len(r["restored"]) == 1, r)
    st, gone = await http("DELETE", "/api/targets/INV/who.acme.example", key)
    st, page = await http("GET", base, admin)
    it = next(x for x in page["items"] if x["id"] == gone["trash_ids"][0])
    check("the trash says an API key did it", it["via"] == "api_key" and it["via_detail"], it)
    st, r = await http("POST", base + "/purge", admin, {"ids": gone["trash_ids"]})
    st, page = await http("GET", base, admin)
    check("deleted for good, it leaves the list at once",
          r["deleted"] == 1 and it["id"] not in [x["id"] for x in page["items"]], r)
    st, r = await http("POST", base + "/restore", admin, {"ids": gone["trash_ids"]})
    check("and can no longer be restored", "permanently" in r["failed"][0]["error"], r)
    await trash.work(due=False)
    check("and is gone", not await count(TrashItem, TrashItem.id == it["id"]))
    st, r = await http("POST", base + "/purge", admin, {"confirm": "INV"})
    await trash.work(due=False)
    st, page = await http("GET", base, admin)
    check("emptying takes the rest", page["total"] == 0, page)


async def tools(http, admin, key):
    print("\n== the tools ==")

    async def run(tool, **args):
        return (await http("POST", "/api/tools/run", key,
                           {"tool": tool, "project": "INV", "args": args}))[1]
    await http("PATCH", "/api/tools/delete_targets", admin, {"require_approval": False})
    await http("POST", "/api/targets", admin, {"host": "tool.acme.example"}, project="INV")
    pre = await run("delete_targets", hosts=["tool.acme.example"], reason="asked to")
    check("a preview says where it goes", "restored for 30 days" in pre["would_delete"]["note"],
          pre)
    await http("PUT", "/api/projects/INV/trash/retention", admin, {"days": 0, "confirm": True})
    r = await run("delete_targets", hosts=["tool.acme.example"], reason="asked to",
                  confirm_token=pre["confirm_token"])
    check("retention changed since: the old preview no longer deletes",
          "changed since" in r.get("error", "") and "permanently" in r["would_delete"]["note"], r)
    await http("PUT", "/api/projects/INV/trash/retention", admin, {"days": None})
    pre = await run("delete_targets", hosts=["tool.acme.example"], reason="asked to")
    r = await run("delete_targets", hosts=["tool.acme.example"], reason="asked to",
                  confirm_token=pre["confirm_token"])
    check("a delete says how to undo it", r["deleted"] == 1 and len(r["trash_ids"]) == 1, r)
    page = await run("list_trash")
    it = page["items"][0]
    check("list_trash pages, and says which tool key did it",
          it["via"] == "mcp" and it["reason"] == "asked to", it)
    back = await run("restore_from_trash", ids=r["trash_ids"])
    check("restore_from_trash waits: it could undo a person's delete",
          back.get("approval_required") is True, back)
    await http("PATCH", "/api/tools/restore_from_trash", admin, {"require_approval": False})
    back = await run("restore_from_trash", ids=r["trash_ids"])
    check("it brings it back where a site admin said it need not",
          back.get("ok") and back["result"]["restored"], back)
    from app import tooldefs
    names = {op.name for op in tooldefs.OPS}
    check("no tool deletes from the trash or sets retention",
          not [op.name for op in tooldefs.OPS if "trash/purge" in op.path
               or "retention" in op.path], names & {"purge_trash"})
    async with SessionLocal() as s:
        user = (await s.execute(select(User).where(User.username == "root"))).scalar_one()
        pr = (await s.execute(select(Project).where(Project.code == "INV"))).scalar_one()
    caller = toolrun.Caller(user=user, project=pr, via="agent")
    st, _ = await toolrun.request(caller, "PUT", "/api/projects/INV/trash/retention",
                                  body={"days": 0, "confirm": True})
    check("nor can the assistant through the route", st == 403, st)
    st, r = await toolrun.request(caller, "DELETE", "/api/targets/INV/tool.acme.example")
    st, page = await http("GET", "/api/projects/INV/trash", admin)
    check("a delete from a chat is recorded as one", page["items"][0]["via"] == "chat", page)


async def big(http, admin, user_id):
    print("\n== a big target, and a restart ==")
    was, trash.INLINE_ROWS = trash.INLINE_ROWS, 300
    chunk, trash.CHUNK = trash.CHUNK, 100
    try:
        await http("POST", "/api/projects", admin, {"code": "BIG", "name": "Big"})
        ids = await fixture(http, admin, "BIG", "big.acme.example", "zqbigword")
        async with SessionLocal() as s:
            await s.execute(text(
                "INSERT INTO web_addresses (target_id, service_id, url, scheme, path, crawled, "
                "created_at, updated_at, method, truncated, url_hash, exchange_hash, has_login, "
                "has_detection) SELECT :t, :s, 'https://big.acme.example/' || g, 'https', '/' "
                "|| g, false, now(), now(), 'GET', false, md5(g::text), md5('x' || g), false, "
                "false FROM generate_series(1, 950) g"),
                {"t": ids["target"], "s": ids["service"]})
            await s.commit()
        names = [n for n in trash.tables("targets") if n != "events"]
        before = await dump(names)
        st, r = await http("DELETE", "/api/targets/BIG/big.acme.example", admin)
        check("it is handed to the worker", r["moving"] and len(r["trash_ids"]) == 1, r)
        i = r["trash_ids"][0]
        st, x = await http("POST", "/api/projects/BIG/trash/restore", admin, {"ids": [i]})
        check("which has to finish first", "still being" in x["failed"][0]["error"], x)
        st, x = await http("DELETE", "/api/targets/BIG/big.acme.example", admin)
        check("deleting it twice is one delete", st in (200, 409)
              and await count(TrashItem, TrashItem.root_id == ids["target"]) == 1, (st, x))

        async def dies(fn, after):
            """Run a step and stop it after some transactions, as a restart would."""
            real, n = asyncio.sleep, 0

            async def stop(t, *a):
                nonlocal n
                n += 1
                if n > after:
                    raise asyncio.CancelledError
                await real(0)
            trash.asyncio.sleep = stop
            try:
                await fn(i)
            except asyncio.CancelledError:
                return True
            finally:
                trash.asyncio.sleep = real
            return False

        async def state():
            async with SessionLocal() as s:
                it = await s.get(TrashItem, i)
                return it and it.state
        check("stopped part way through moving", await dies(trash._move_one, 3)
              and 0 < await count(WebAddress, WebAddress.target_id == ids["target"]) < 951
              and await state() == "moving")
        await trash.work(due=False)
        check("the next pass finishes it", await state() == "trashed"
              and not await count(Target, Target.id == ids["target"]))
        left = await seen("zqbigword")
        check("and nothing of it is left anywhere", not left, left)
        async with SessionLocal() as s:
            check("the count is of what is held",
                  (await s.get(TrashItem, i)).counts["web_addresses"] == 951,
                  (await s.get(TrashItem, i)).counts)
        st, r = await http("POST", "/api/projects/BIG/trash/restore", admin, {"ids": [i]})
        check("restoring is handed over too", r["restored"][0]["state"] == "restoring", r)
        await age(400, TrashItem.id == i)
        check("stopped part way through restoring", await dies(trash._restore_one, 25)
              and await state() == "restoring")
        await trash.work()
        after = await dump(names)
        wrong = [n for n in names if after[n] != before[n]]
        check("the next pass finishes that, and no purge took it", await state() is None
              and not wrong, wrong)

        st, r = await http("DELETE", "/api/targets/BIG/big.acme.example", admin)
        await trash.work(due=False)
        i = r["trash_ids"][0]
        await age(31, TrashItem.id == i)
        check("due, it is claimed once", await trash._claim_due() == 1
              and await trash._claim_due() == 0)
        held = await count(TrashRow, TrashRow.item_id == i)
        check("stopped part way through a purge", await dies(trash._purge_one, 3)
              and 0 < await count(TrashRow, TrashRow.item_id == i) < held
              and await state() == "purging")
        await trash.work()
        check("the next pass finishes the purge", await state() is None
              and not await count(TrashRow, TrashRow.item_id == i))

        await http("PUT", "/api/projects/BIG/trash/retention", admin,
                   {"days": 0, "confirm": True})
        st, t = await http("POST", "/api/targets", admin, {"host": "big2.acme.example"},
                           project="BIG")
        async with SessionLocal() as s:
            await s.execute(text(
                "INSERT INTO events (target_id, at, kind, summary) SELECT :t, now(), 'note', "
                "'n' FROM generate_series(1, 700)"), {"t": t["id"]})
            await s.commit()
        before = await count(TrashRow)
        st, r = await http("DELETE", "/api/targets/BIG/big2.acme.example", admin)
        await trash.work(due=False)
        check("without retention a big one is removed in pieces and kept nowhere",
              r["permanent"] and r["moving"] and not r["trash_ids"]
              and not await count(Target, Target.id == t["id"]) and await count(TrashRow) == before, r)
    finally:
        trash.INLINE_ROWS, trash.CHUNK = was, chunk


async def many(http, admin):
    print("\n== many at once ==")
    await http("POST", "/api/projects", admin, {"code": "MANY", "name": "Many"})
    await http("POST", "/api/targets", admin, {"host": "many.acme.example"}, project="MANY")
    async with SessionLocal() as s:
        pid, tid = (await s.execute(select(Target.project_id, Target.id).where(
            Target.host == "many.acme.example"))).one()
        s.add_all([Vuln(target_id=tid, title=f"Finding {i}", severity="low")
                   for i in range(1200)])
        await s.commit()
        ids = (await s.execute(select(Vuln.id).where(Vuln.target_id == tid))).scalars().all()
    t0 = time.monotonic()
    st, r = await http("POST", "/api/bulk/delete", admin, {
        "kind": "vulns", "ids": ids, "reason": "noise"})
    took = time.monotonic() - t0
    check(f"1,200 findings in one request ({took:.1f}s)", r["changed"] == 1200
          and len(r["trash_ids"]) == 1200 and not r["permanent"] and took < 20, str(r)[:200])
    st, page = await http("GET", "/api/projects/MANY/trash", admin, limit=50, offset=1150)
    check("the list pages", page["total"] == 1200 and len(page["items"]) == 50)
    st, r = await http("POST", "/api/projects/MANY/trash/restore", admin,
                       {"ids": r["trash_ids"][:200]})
    check("and a selection is restored", len(r["restored"]) == 200
          and await count(Vuln, Vuln.target_id == tid) == 200, r["failed"][:2])


async def held(http, admin):
    """A finding still waiting to be validated goes and comes back waiting."""
    print("\n== a held finding ==")
    await http("POST", "/api/projects", admin, {"code": "HELD", "name": "Held"})
    ids = await fixture(http, admin, "HELD", host="held.acme.example", word="zebrafinch")
    async with SessionLocal() as s:
        await s.execute(text("UPDATE vulns SET validation_state='candidate' WHERE id=:i"),
                        {"i": ids["finding"]})
        await s.execute(text("UPDATE pocs SET held=true WHERE id=:i"), {"i": ids["poc"]})
        await s.commit()

    async def state():
        async with SessionLocal() as s:
            return (await s.execute(text(
                "SELECT v.validation_state, p.held FROM vulns v JOIN pocs p ON p.vuln_id=v.id "
                "WHERE v.id=:i"), {"i": ids["finding"]})).one_or_none()

    async def listed():
        _, v = await http("GET", "/api/vulns", admin, project="HELD")
        return ids["finding"] in [x["id"] for x in (v if isinstance(v, list) else v["items"])]

    check("it is not listed while it waits", not await listed())
    st, gone = await http("DELETE", "/api/targets/HELD/held.acme.example", admin)
    check("it goes with its host", st == 200 and await state() is None, gone)
    st, page = await http("GET", "/api/projects/HELD/trash", admin)
    check("the trash does not name it", st == 200 and "zebrafinch finding" not in json.dumps(page))
    st, r = await http("POST", "/api/projects/HELD/trash/restore", admin,
                       {"ids": gone["trash_ids"]})
    check("it comes back still held, with its proof",
          tuple(await state() or ()) == ("candidate", True), r)
    check("and restoring did not publish it", not await listed())


async def main():
    logging.getLogger("httpx").setLevel(logging.WARNING)
    events.broker.publish = _quiet
    http = Http()
    st, a = await http("POST", "/api/auth/setup",
                       body={"username": "root", "password": "root-password-1"})
    admin = a["access_token"]
    people = {}
    for name in ("member", "reader", "stranger"):
        await http("POST", "/api/users", admin, {
            "username": name, "email": f"{name}@acme.example", "password": "a-long-password-1"})
        st, a = await http("POST", "/api/auth/login", body={
            "username": name, "password": "a-long-password-1"})
        people[name] = a["access_token"]
    async with SessionLocal() as s:
        uid = (await s.execute(select(User.id).where(User.username == "root"))).scalar_one()
    st, k = await http("POST", "/api/auth/keys", admin, name="test key")
    key = k["key"]

    one_door()
    await part(every_table(http, admin, uid))
    ids = await part(invisible(http, admin))
    for name, role in (("member", "user"), ("reader", "readonly")):
        st, r = await http("POST", "/api/projects/INV/acl", admin,
                           {"username": name, "role": role})
        assert st < 300, r
    await part(findings(http, admin, ids))
    await part(false_positives(http, admin))
    await part(rediscovery(http, admin))
    await part(held(http, admin))
    await part(keeping(http, admin, people["member"]))
    await part(reports(http, admin))
    await part(who(http, admin, people["member"], people["reader"], people["stranger"], key))
    await part(tools(http, admin, key))
    await part(big(http, admin, uid))
    await part(many(http, admin))


async def part(coro):
    """One section. If it breaks, that is a failure and the others still run."""
    try:
        return await coro
    except Exception as e:                                   # noqa: BLE001
        traceback.print_exc()
        at = traceback.extract_tb(e.__traceback__)
        line = next(f.lineno for f in at if f.filename.endswith("trashtest.py")
                    and f.name != "part")
        check(f"{coro.__name__} ran to its end", False, f"line {line}: {str(e)[:300]!r}")


async def _quiet(*a, **k):
    return None


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
