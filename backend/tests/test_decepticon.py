"""The Decepticon integration, driven by the sync client against the server."""
import os

import httpx
import pytest

if not os.environ.get("ODDJOB_TEST_BASE"):
    pytest.skip("needs the test server", allow_module_level=True)

from app import decepticon_sync as client  # noqa: E402

BASE = os.environ["ODDJOB_TEST_BASE"]
FINDING = '''---
"title": "Debug page exposed"
"severity": "medium"
"assets": ["web.acme.example (192.0.2.10)", "elsewhere.other.example"]
---
## Summary
Found it.
'''


def test_a_folder_syncs_into_one_project_and_credentials_stay_home(tmp_path):
    folder = tmp_path / "acme-run"
    for name, text in {"findings/medium_01_debug.md": FINDING,
                       "timeline.jsonl": '{"targets": ["web.acme.example"], "technique": "probe"}\n',
                       "recon/notes.txt": "token odc_" + "a" * 30,
                       "creds/initial.json": '{"password": "x"}', ".env": "A=1"}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)
    with httpx.Client(base_url=BASE) as web:
        cred = {"username": "admin", "password": "correct-horse-battery-9"}
        web.post("/api/auth/setup", json=cred)
        web.headers["Authorization"] = "Bearer " + web.post(
            "/api/auth/login", json=cred).json()["access_token"]
        web.post("/api/projects", json={"code": "DCPT", "name": "d"})
        link = web.put("/api/projects/DCPT/decepticon", json={"enabled": True}).json()
        token = link["token"]
        assert token and web.get("/api/projects/DCPT/decepticon").json()["token"] is None
        # The token opens the sync calls and nothing else.
        auth = {"Authorization": f"Bearer {token}"}
        assert httpx.get(f"{BASE}/api/projects", headers=auth).status_code == 401

        # No target yet: kept, and offered again on the next pass.
        assert client.sync(BASE, token, folder)[0] == 3
        assert client.sync(BASE, token, folder)[0] == 2       # finding and timeline
        r = web.post("/api/targets?project=DCPT", json={"host": "web.acme.example"})
        assert r.status_code < 300, r.text
        assert client.sync(BASE, token, folder)[0] == 2
        assert client.sync(BASE, token, folder)[0] == 0

        state = web.get("/api/projects/DCPT/decepticon").json()
        assert (state["files"], state["findings"], state["unmatched"]) == (3, 1, 0)
        vulns = web.get("/api/vulns?project=DCPT").json()
        rows = vulns if isinstance(vulns, list) else vulns["items"]
        assert [(v["title"], v["severity"]) for v in rows] == [("Debug page exposed", "medium")]
        kept = {f["path"]: f for f in web.get("/api/projects/DCPT/decepticon/files").json()}
        assert "creds/initial.json" not in kept and ".env" not in kept
        body = web.get(f"/api/projects/DCPT/decepticon/files/{kept['recon/notes.txt']['id']}")
        assert body.text == "token [redacted]"
        assert "attachment" in body.headers["content-disposition"]

        web.put("/api/projects/DCPT/decepticon", json={"enabled": False})
        with pytest.raises(OSError):
            client.sync(BASE, token, folder)


def test_frontmatter_reads_json_values():
    from app.decepticon import frontmatter

    meta, body = frontmatter(FINDING)
    assert meta["assets"][0].startswith("web.acme") and body.startswith("## Summary")


def test_tokens_are_blanked_and_only_this_machine_may_use_plain_http():
    made_up = [p + "A" * 30 for p in ("ghost_", "ghp_", "sk-", "github_pat_", "msk_")]
    for token in made_up:
        assert client.SECRET.sub(b"[redacted]", token.encode()) == b"[redacted]", token
    assert client.safe_server("http://127.0.0.1:8000") and client.safe_server("https://a.example")
    for url in ("http://localhost.acme.example", "http://127.0.0.1.acme.example", "ftp://x"):
        assert not client.safe_server(url), url


def test_a_redirect_is_not_followed_with_the_token():
    handler = client._NoRedirect()
    assert handler.redirect_request(None, None, 302, "Found", {}, "http://elsewhere.example") is None
