"""The project timeline: one table of everything that happened, in UTC."""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8096")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:300]


def tl(token, **kw):
    kw.setdefault("project", "TIME")
    if "filters" in kw:
        kw["filters"] = json.dumps(kw["filters"])
    return call("/api/timeline?" + urllib.parse.urlencode(kw), token=token)


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "TIME", "name": "time"}, token=admin)
call("/api/projects", "POST", {"code": "OTHER", "name": "other"}, token=admin)
call("/api/targets?project=TIME", "POST", {"host": "web.acme.example"}, token=admin)
call("/api/targets?project=OTHER", "POST", {"host": "elsewhere.acme.example"}, token=admin)
st, v = call("/api/vulns?project=TIME", "POST",
             {"host": "web.acme.example", "title": "Exposed admin panel",
              "severity": "high"}, token=admin)
VID = v["id"]
call("/api/targets/TIME/web.acme.example/timeline", "POST",
     {"kind": "note", "summary": "checked the login page by hand"}, token=admin)


async def _task():
    """A finished Ghost task, the way a real one ends."""
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import AgentTask, Project
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "TIME"))).scalar_one()
        t = AgentTask(project_id=pr.id, kind="nmap", status="done",
                      args=json.dumps({"targets": ["web.acme.example"]}),
                      summary="3 open ports", output="PORT 443/tcp open https",
                      finished_at=datetime.now(UTC) + timedelta(seconds=5))
        s.add(t)
        await s.commit()
        return t.id

TID = asyncio.run(_task())

print("== the table ==")
st, page = tl(admin)
items = (page or {}).get("items", [])
kinds = {i["kind"] for i in items}
check("the timeline answers", st == 200, f"{st} {page}")
check("it holds scans, findings, hosts and host notes",
      {"scan", "finding", "host", "event"} <= kinds, kinds)
check("newest first", [i["at"] for i in items] == sorted((i["at"] for i in items), reverse=True),
      [i["at"] for i in items])
check("times are UTC", all(i["at"].endswith(("Z", "+00:00")) for i in items),
      [i["at"] for i in items][:3])
scan = next((i for i in items if i["kind"] == "scan"), {})
check("a finished scan says what ran and points at its task",
      scan.get("ref") == str(TID) and scan.get("title") == "nmap done", scan)
check("...and what it ran against", scan.get("host") == "web.acme.example", scan)
fnd = next((i for i in items if i["kind"] == "finding"), {})
check("a finding points at its vuln", fnd.get("ref") == str(VID)
      and fnd.get("status") == "high" and fnd.get("host") == "web.acme.example", fnd)
note = next((i for i in items if i["kind"] == "event"), {})
check("a host note is there, pointing at the host",
      "login page" in note.get("title", "") and note.get("ref") == "web.acme.example", note)
check("another engagement's hosts are not", all(
      "elsewhere" not in (i.get("host") or "") for i in items), items)
check("total counts every row", page.get("total") == len(items), page.get("total"))

print("\n== narrowing ==")
st, p = tl(admin, filters=[{"field": "kind", "op": "isAnyOf", "value": ["finding"]}])
check("filter by kind", st == 200 and {i["kind"] for i in p["items"]} == {"finding"}
      and p["total"] == 1, p)
st, p = tl(admin, filters=[{"field": "kind", "op": "is", "value": "scan"},
                           {"field": "status", "op": "is", "value": "done"}])
check("kind and status together", st == 200 and len(p["items"]) == 1, p)
st, p = tl(admin, q="admin panel")
check("search finds the finding by title", st == 200 and [i["kind"] for i in p["items"]] == ["finding"], p)
st, p = tl(admin, limit=1, offset=1)
check("paging", st == 200 and len(p["items"]) == 1 and p["total"] == len(items), p)
st, p = tl(admin, order="asc")
check("oldest first on request",
      [i["at"] for i in p["items"]] == sorted(i["at"] for i in p["items"]), p)
st, p = tl(admin, filters=[{"field": "kind", "op": "is", "value": "nonsense"}])
check("an unknown kind is empty, not an error", st == 200 and p["total"] == 0, p)
st, _ = tl(admin, filters=[{"field": "secret", "op": "is", "value": "x"}])
check("a field the timeline does not have is a 400", st == 400, st)
st, _ = tl(None)
check("no session, no timeline", st in (401, 403), st)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
