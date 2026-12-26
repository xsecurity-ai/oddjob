"""A sweep that could tell nothing about its site is its own outcome: not a
failure to retry, and not a finished scan that found nothing."""
import json
import os
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select, update

from app import automation, tasking
from app.agent import sessions, writeback
from app.db import SessionLocal
from app.models import AgentTask, Project

BASE = os.environ["ODDJOB_TEST_BASE"]
CRED = {"username": "admin", "password": "correct-horse-battery-9"}
A, B, C = (f"https://{n}.acme.example/" for n in "abc")
WHY = tasking.NOT_TESTED_MARK + "every path gets the same answer (status 403)"
PART = (tasking.PARTLY_TESTED_MARK + "after 90 of 400 paths the site began "
        "giving every name the same answer; the 1 found before that were kept")


def output(url, *paths, **more):
    return json.dumps({
        "found": list(paths), "url": url, "wordlist": "built-in", **more,
        "hits": [{"path": p, "method": "GET", "status": 200} for p in paths]})


class Lab:
    """One engagement, one Ghost, over HTTP."""

    def __init__(self, web, code):
        self.web, self.code = web, code

    async def get(self, path, **params):
        r = await self.web.get(path, params={"project": self.code, **params})
        assert r.status_code == 200, r.text
        return r.json()

    async def queue(self, kind, url, **args):
        r = await self.web.post(
            f"/api/ghosts/{self.ghost['agent']['id']}/tasks",
            params={"project": self.code},
            json={"kind": kind, "args": {"targets": [url], **args}})
        assert r.status_code < 300, r.text
        return r.json()["id"]

    async def report(self, task, **body):
        async with httpx.AsyncClient(base_url=BASE, timeout=60, headers={
                "X-Ghost-Key": self.ghost["callback_key"]}) as ghost:
            r = await ghost.post(f"/api/ghosts/tasks/{task}/result", json=body)
        assert r.status_code == 200, r.text
        return r.json()

    async def row(self, task):
        return next(t for t in await self.get("/api/ghosts/tasks") if t["id"] == task)


async def lab(web, code):
    await web.post("/api/auth/setup", json=CRED)
    token = (await web.post("/api/auth/login", json=CRED)).json()["access_token"]
    web.headers["Authorization"] = f"Bearer {token}"
    r = await web.post("/api/projects", json={"code": code, "name": code})
    assert r.status_code < 300, r.text
    out = Lab(web, code)
    out.ghost = (await web.post("/api/ghosts", params={"project": code},
                                json={"name": "g"})).json()
    for host in "abc":
        r = await web.post("/api/targets", params={"project": code}, json={
            "host": f"{host}.acme.example", "ip": "192.0.2.10"})
        assert r.status_code < 300, r.text
    return out


async def project(code):
    async with SessionLocal() as s:
        return (await s.execute(select(Project).where(
            Project.code == code))).scalars().one()


async def tasked(pid, *kinds):
    async with SessionLocal() as s:
        return await tasking.tasked_subjects(s, pid, kinds)


async def age(task, by):
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.id == task).values(
            finished_at=datetime.now(UTC) - by))
        await s.commit()


async def test_a_site_that_cannot_be_tested():
    async with httpx.AsyncClient(base_url=BASE, timeout=60) as web:
        x = await lab(web, "NOTTEST")
        pid = (await project("NOTTEST")).id
        gob = await x.queue("gobuster", A)
        vhost = await x.queue("vhost", A)
        good = await x.queue("gobuster", B)
        bad = await x.queue("nmap", "c.acme.example")
        got = await x.report(gob, status="done", error=WHY,
                             output=output(A, not_tested="same answer"))
        assert not got.get("imported")          # nothing was looked at
        await x.report(vhost, status="done", error=WHY,
                       output=json.dumps({"url": A, "domain": "a.acme.example",
                                          "found": [], "hits": []}))
        await x.report(good, status="done", output=output(B))
        # The same words from a kind that has no such outcome mean nothing.
        await x.report(bad, status="done", error=WHY, output="")

        row = await x.row(gob)
        assert (row["state"], row["raw_status"]) == ("not tested", "not_tested")
        assert row["notes"] == WHY and row["attempts"] == 0 and row["finished_at"]
        assert (await x.row(good))["state"] == "complete"
        assert (await x.row(bad))["state"] == "complete"

        # Counted as itself, everywhere tasks are counted.
        counts = await x.get("/api/ghosts/tasks/counts")
        assert counts == {"not tested": 2, "complete": 2}
        summary = await x.get("/api/ghosts/tasks/summary")
        assert summary["by_state"] == counts
        assert summary["by_status"] == {"not_tested": 2, "done": 2}
        page = await x.get("/api/ghosts/tasks/page", state="not tested")
        assert {t["id"] for t in page["items"]} == {gob, vhost}

        # Coverage: not owed, and not covered.
        cover = await x.get("/api/targets/web-pending", mode="gobuster")
        assert A not in {u["url"] for u in cover["urls"]}
        assert [(r["subject"], r["reason"], r["partly"])
                for r in cover["not_tested"]] == [(A, WHY, False)]
        for params in ({}, {"technique": "version"}):
            seen = await x.get("/api/targets/unscanned", **params)
            assert {(r["kind"], r["task_id"]) for r in seen["web_not_tested"]} == {
                ("gobuster", gob), ("vhost", vhost)}

        # No standing order asks again until the interval has passed, and
        # asking then does not make it a loop: the next answer starts it over.
        assert ("gobuster", A) in await tasked(pid, "gobuster")
        await age(gob, tasking.RETEST_AFTER - timedelta(hours=1))
        assert ("gobuster", A) in await tasked(pid, "gobuster")
        await age(gob, tasking.RETEST_AFTER + timedelta(hours=1))
        assert await tasked(pid, "gobuster", "vhost") == {
            ("gobuster", B), ("vhost", A)}
        again = await x.queue("gobuster", A)
        await x.report(again, status="done", error=WHY, output=output(A))
        assert ("gobuster", A) in await tasked(pid, "gobuster")

        # A person can, one at a time or by name. A filter leaves it alone.
        r = await web.post("/api/ghosts/tasks/retry", params={"project": x.code},
                           json={"kind": "gobuster"})
        assert r.json()["restarted"] == 0
        r = await web.post("/api/ghosts/tasks/retry", params={"project": x.code},
                           json={"ids": [vhost, good]})
        assert r.json()["ids"] == [vhost] and str(good) in r.json()["skipped"]
        r = await web.post(f"/api/ghosts/tasks/{again}/retry",
                           params={"project": x.code})
        assert r.status_code == 200 and r.json()["state"] == "awaiting"

        # A later run that worked settles it.
        fixed = await x.queue("gobuster", A, rescan=True)
        await x.report(fixed, status="done", output=output(A, "admin"))
        cover = await x.get("/api/targets/web-pending", mode="gobuster")
        assert cover["not_tested"] == []


async def test_a_run_that_stopped_partway_keeps_what_it_found():
    async with httpx.AsyncClient(base_url=BASE, timeout=60) as web:
        x = await lab(web, "PARTLY")
        t = await x.queue("gobuster", A)
        got = await x.report(t, status="done", error=PART,
                             output=output(A, "admin", stopped_early=PART))
        assert got["imported"]
        row = await x.row(t)
        assert row["state"] == "not tested" and row["notes"] == PART
        urls = [w["url"] for w in (await x.get("/api/web", limit=100))["items"]]
        assert urls == [A + "admin"]
        cover = await x.get("/api/targets/web-pending", mode="both")
        assert [r["partly"] for r in cover["not_tested"]] == [True]

        # What was sent with credentials is not repeated to a listing.
        s = await x.queue("gobuster", B, cookies="session=synthetic")
        await x.report(s, status="done", error=WHY, output=output(B))
        cover = await x.get("/api/targets/web-pending", mode="both")
        assert "403" not in next(r["reason"] for r in cover["not_tested"]
                                 if r["subject"] == B)


async def test_an_older_ghost_still_fails():
    async with httpx.AsyncClient(base_url=BASE, timeout=60) as web:
        x = await lab(web, "OLDGHOST")
        t = await x.queue("gobuster", A)
        old = ("gobuster: the server returns a status code that matches the "
               "provided options for non existing urls. " + A + "x => 403 "
               "(Length: 9). Please exclude the response length or the status "
               "code or set the wildcard option.")
        await x.report(t, status="failed", error=old)
        assert (await x.row(t))["state"] == "awaiting"
        async with SessionLocal() as s:
            await s.execute(update(AgentTask).where(AgentTask.id == t).values(
                status="failed", error=old, finished_at=datetime.now(UTC)))
            await s.commit()
        # The way back for the backlog: the bulk retry's own filter.
        r = await web.post("/api/ghosts/tasks/retry", params={"project": x.code},
                           json={"kind": "gobuster",
                                 "error_contains": "for non existing urls"})
        assert r.json()["ids"] == [t]


def test_gaps_name_what_could_not_be_tested():
    s = automation.Snapshot(auto_web="gobuster", web_urls={A, B},
                            tasked={("gobuster", A)}, not_tested={("gobuster", A)})
    said = {(g.what, g.outstanding) for g in automation.gaps(s)}
    assert ("URL(s) with no gobuster run", 1) in said
    assert ("URL(s) gobuster could not test; tried again after 7 days", 1) in said
    assert [c.subject for c in automation.plan(s)] == [B]


async def test_the_model_hears_that_it_proves_nothing(monkeypatch):
    t = AgentTask(id=1, kind="gobuster", status=tasking.NOT_TESTED, error=WHY,
                  args=json.dumps({"targets": [A]}))
    entry, wrote = type("E", (), {"target_id": 1})(), []

    class Session:
        async def execute(self, q):
            return self

        def scalar_one_or_none(self):
            return t

        def scalars(self):
            return self

        def all(self):
            return [entry]

        async def commit(self):
            pass

    async def rewrite(session, e, **kw):
        wrote.append(kw)

    async def said(session, tid, text, cap):
        return text

    monkeypatch.setattr(writeback, "_rewrite", rewrite)
    monkeypatch.setattr(writeback, "_said", said)
    await writeback.finished(Session(), 1)
    assert wrote[0]["outcome"] == "inconclusive" and WHY in wrote[0]["detail"]
    assert "gobuster not tested" in wrote[0]["action"]
    # And a testing session does not wait for a run that has ended.
    state = sessions.__dict__[next(
        n for n, v in vars(sessions).items()
        if isinstance(v, type) and "nuclei" in getattr(v, "__slots__", ()))]()
    state.add(1, "gobuster", tasking.NOT_TESTED, False, datetime.now(UTC))
    assert state.web and not state.busy
