"""Shared external ids stay per host, and the listings page."""
import os

import httpx
import pytest

if not os.environ.get("ODDJOB_TEST_BASE"):
    pytest.skip("needs the test server", allow_module_level=True)


async def test_shared_external_id_and_paging():
    base = os.environ["ODDJOB_TEST_BASE"]
    async with httpx.AsyncClient(base_url=base, timeout=30) as web:
        cred = {"username": "admin", "password": "correct-horse-battery-9"}
        await web.post("/api/auth/setup", json=cred)
        token = (await web.post("/api/auth/login", json=cred)).json()["access_token"]
        web.headers["Authorization"] = f"Bearer {token}"
        await web.post("/api/projects", json={"code": "BULK", "name": "Bulk"})

        hosts = ["a.acme.example", "b.acme.example"]
        payload = {"project": "BULK",
                   "targets": [{"host": h} for h in hosts],
                   "vulns": [{"host": h, "title": "T", "external_id": "x",
                              "severity": "low"} for h in hosts]}
        first = (await web.post("/api/bulk", json=payload)).json()
        assert first["created"]["vulns"] == 2, first
        again = (await web.post("/api/bulk", json=payload)).json()
        assert again["created"]["vulns"] == 0, again

        ghost = (await web.post("/api/ghosts?project=BULK", json={"name": "g"})).json()
        for h in hosts:
            await web.post(f"/api/ghosts/{ghost['agent']['id']}/tasks?project=BULK",
                           json={"kind": "nslookup", "args": {"targets": [h]}})
        for path in ("tasks", "queue"):
            url = f"/api/ghosts/{path}?project=BULK&limit=1"
            one = (await web.get(url)).json()
            two = (await web.get(url + "&offset=1")).json()
            assert one[0]["id"] != two[0]["id"], path
