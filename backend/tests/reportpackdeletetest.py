"""Permanent report type deletion through the real HTTP API."""
from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
PACKS = "/api/reports/packs"


def call(path, method="GET", body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(BASE + path, method=method, headers=headers,
                      data=json.dumps(body).encode() if body is not None else None)
    try:
        with urlopen(request, timeout=30) as response:
            data = response.read()
            return response.status, json.loads(data) if data else None
    except HTTPError as error:
        data = error.read()
        try:
            return error.code, json.loads(data)
        except ValueError:
            return error.code, data.decode(errors="replace")


def main():
    credentials = {"username": "root", "password": "root-password-1"}
    _, setup = call("/api/auth/setup", "POST", {**credentials, "email": "root@example.com"})
    if "access_token" not in setup:
        _, setup = call("/api/auth/login", "POST", credentials)
    admin = setup["access_token"]
    project = "ACME" + uuid4().hex[:6].upper()
    assert call("/api/projects", "POST", {"code": project, "name": project, "client": "ACME"}, admin)[0] == 201
    status, starters = call(f"{PACKS}/starters", token=admin)
    assert status == 200 and starters
    starter = starters[0]
    status, report_target = call(f"/api/targets?project={project}", "POST",
                                 {"host": "portal.example.com"}, admin)
    assert status == 201

    def clone(name):
        status, pack = call(f"{PACKS}/{starter['id']}/clone", "POST",
                            {"name": name, "project": project}, admin)
        assert status == 201, (status, pack)
        return pack

    def create_report(pack, title):
        return call(f"/api/reports?project={project}", "POST",
                    {"title": title, "pack_revision_id": pack["latest_revision_id"],
                     "target_ids": [report_target["id"]]}, admin)

    def delete(pack, token=admin):
        return call(f"{PACKS}/{pack['id']}", "DELETE", token=token)

    unused = clone("Unused report type")
    path = f"{PACKS}/{unused['id']}"
    assert delete(unused) == (204, None)
    assert call(path, token=admin)[0] == 404
    assert call(f"{path}/history", token=admin)[0] == 404
    assert all(p["id"] != unused["id"] for p in call(f"{PACKS}?project={project}", token=admin)[1])
    recreated = clone(unused["name"])
    assert recreated["id"] != unused["id"]
    archived = clone("Archived unused report type")
    assert call(f"{PACKS}/{archived['id']}/archive", "POST", token=admin)[0] == 200
    assert delete(archived) == (204, None)
    print("  PASS  unused report type and its history are permanently removed")

    username = "member" + project.lower()
    member_credentials = {"username": username, "password": "member-password-1"}
    assert call("/api/users", "POST", member_credentials, admin)[0] == 201
    _, login = call("/api/auth/login", "POST", member_credentials)
    member = login["access_token"]
    assert delete(recreated, member)[0] == 404
    assert delete(starter)[0] == 403
    acl = f"/api/projects/{project}/acl"
    assert call(acl, "POST", {"username": username, "role": "user"}, admin)[0] in (200, 201)
    writable = clone("Writer deletable")
    assert delete(writable, member)[0] == 204
    status, shared = call(f"{PACKS}/{starter['id']}/clone", "POST",
                          {"name": f"Shared report type {project}"}, admin)
    assert status == 201, (status, shared)
    assert delete(shared, member)[0] == 404
    assert delete(shared) == (204, None)
    print("  PASS  deletion requires management rights and never deletes a built-in")

    pinned = clone("Historical type")
    title = "Private engagement report title"
    status, report = create_report(pinned, title)
    assert status == 201, (status, report)
    report_path = f"/api/reports/{report['id']}"
    status, body = delete(pinned)
    assert status == 409 and title not in json.dumps(body), (status, body)
    target = recreated["latest_revision_id"]
    status, upgraded = call(f"{report_path}/upgrade?pack_revision_id={target}&expected_revision=1",
                            "POST", token=admin)
    assert status == 200 and upgraded["pack_revision_id"] == target, (status, upgraded)
    assert call(f"{report_path}/archive", "POST", token=admin)[0] == 200
    # The pack has no current usage. Only the archived report's first revision keeps it alive.
    assert call(f"{PACKS}/{pinned['id']}/usage", token=admin) == (200, [])
    assert delete(pinned)[0] == 409
    status, history = call(f"{report_path}/revisions", token=admin)
    assert status == 200 and any(r["revision"] == 1 and r["pack_revision_id"] == pinned["latest_revision_id"]
                                 for r in history), (status, history)
    print("  PASS  current and archived historical pins block deletion and remain intact")

    status, private = create_report(starter, title)
    assert status == 201, (status, private)
    status, usage = call(f"{PACKS}/{starter['id']}/usage", token=member)
    assert status == 200 and any(r["report_id"] == private["id"] for r in usage), (status, usage)
    outsider_credentials = {"username": "other" + project.lower(), "password": "outside-password-1"}
    assert call("/api/users", "POST", outsider_credentials, admin)[0] == 201
    _, login = call("/api/auth/login", "POST", outsider_credentials)
    assert call(f"{PACKS}/{starter['id']}/usage", token=login["access_token"]) == (200, [])
    print("  PASS  shared report type usage hides reports from other projects")

    for i in range(4):
        raced = clone(f"Raced report type {i}")
        barrier = Barrier(2)

        def concurrent(fn, *args, barrier=barrier):
            barrier.wait(timeout=10)
            return fn(*args)

        with ThreadPoolExecutor(max_workers=2) as pool:
            creation = pool.submit(concurrent, create_report, raced, f"Raced report {i}")
            deletion = pool.submit(concurrent, delete, raced)
            (create_status, result), (delete_status, error) = creation.result(), deletion.result()
        assert (create_status, delete_status) in ((201, 409), (404, 204)), (result, error)
        if create_status == 201:
            _, persisted = call(f"/api/reports/{result['id']}", token=admin)
            assert persisted["pack_revision_id"] == raced["latest_revision_id"]
    print("  PASS  concurrent creation and deletion never leave a report without its pin")

    # The database must still allow a whole project and its own reports to be removed together.
    status, result = call(f"/api/projects/{project}?confirm={project}", "DELETE", token=admin)
    assert status == 204, (status, result)
    print("  PASS  deleting a whole project still removes its reports and packs together")

    print("6 passed, 0 failed")


if __name__ == "__main__":
    main()
