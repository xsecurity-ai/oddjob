"""Both ways of asking for a triage state return only that state."""
import os

import httpx
import pytest

if not os.environ.get("ODDJOB_TEST_BASE"):
    pytest.skip("needs the test server", allow_module_level=True)


async def test_triage_param_and_equals_sign():
    async with httpx.AsyncClient(base_url=os.environ["ODDJOB_TEST_BASE"], timeout=30) as web:
        cred = {"username": "admin", "password": "correct-horse-battery-9"}
        await web.post("/api/auth/setup", json=cred)
        token = (await web.post("/api/auth/login", json=cred)).json()["access_token"]
        web.headers["Authorization"] = f"Bearer {token}"
        await web.post("/api/projects", json={"code": "TRI", "name": "Tri"})
        await web.post("/api/bulk", json={
            "project": "TRI", "targets": [{"host": "a.acme.example"}],
            "vulns": [{"host": "a.acme.example", "title": t, "severity": "low"} for t in "AB"]})
        url = "/api/vulns?project=TRI"
        first = (await web.get(url)).json()["items"][0]["id"]
        await web.post("/api/vulns/triage", json={"ids": [first], "triage": "true_positive"})
        for extra in ({"triage": "needs_investigating"},
                      {"filters": '[{"field":"triage","op":"=","value":"needs_investigating"}]'}):
            got = (await web.get("/api/vulns", params={"project": "TRI", **extra})).json()
            assert got["total"] == 1 and got["items"][0]["id"] != first, extra


def test_timeline_fast_count_only_for_kind_filters_it_can_push_down():
    from app.routers.timeline import _kind_pushdown, _only_kind_filters

    eq = '[{"field":"kind","op":"=","value":"scan"}]'
    assert _kind_pushdown(eq, "and") == {"scan"} and _only_kind_filters(eq)
    assert not _only_kind_filters('[{"field":"kind","op":"!=","value":"scan"}]')


def test_or_logic_has_no_pushdown():
    from app.routers.timeline import _kind_pushdown

    two = ('[{"field":"kind","op":"=","value":"scan"},'
           '{"field":"kind","op":"=","value":"finding"}]')
    assert _kind_pushdown(two, "or") is None
