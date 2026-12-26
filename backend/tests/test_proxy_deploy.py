"""The ports and paths the deployment files share with the code."""
import asyncio
import pathlib
import re
from types import SimpleNamespace

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("published, setting, want", [
    (None, None, 8444),       # from source, default settings
    (None, 9444, 9444),       # from source, the listener moved
    ("8444", None, 8444),     # compose, default mapping
    ("8443", None, 8443),     # compose, published on another host port
    ("junk", None, 8444),
])
def test_pac_names_the_tls_listener(monkeypatch, published, setting, want):
    from app.routers import agents, settings

    async def load_all(_session):
        return {"proxy.enabled": True, "proxy.port": 8443, "proxy.tls_port": setting,
                "proxy.tls_cert": "/c.crt", "proxy.tls_key": "/c.key"}

    monkeypatch.setattr(settings, "load_all", load_all)
    if published is None:
        monkeypatch.delenv("ODDJOB_PROXY_TLS_PUBLIC_PORT", raising=False)
    else:
        monkeypatch.setenv("ODDJOB_PROXY_TLS_PUBLIC_PORT", published)
    request = SimpleNamespace(url=SimpleNamespace(hostname="oddjob.example.com"))
    pac = asyncio.run(agents.proxy_pac(request, None))
    assert f'return "HTTPS oddjob.example.com:{want}";' in pac
    assert "DIRECT" not in pac


def test_nginx_exempts_every_ghost_path_from_the_rate_limit():
    conf = (ROOT / "deploy/nginx/oddjob.conf").read_text()
    block = re.search(r"location (/api/ghosts/) \{([^}]*)\}", conf)
    assert block and "limit_req" not in block[2] and "proxy_read_timeout 1h" in block[2]
    paths = set()
    for f in (ROOT / "ghost/internal").rglob("*.go"):
        if not f.name.endswith("_test.go"):
            paths |= set(re.findall(r'"(/api/[^"]*)"', f.read_text()))
    assert "/api/ghosts/heartbeat" in paths
    # Tried on a target by the GraphQL check, never asked of Oddjob.
    paths -= {"/api/graphql"}
    assert not [p for p in paths if not p.startswith(block[1])], paths


def test_nginx_connect_port_is_not_one_docker_holds():
    conf = (ROOT / "deploy/nginx/oddjob-connect.conf").read_text()
    listens = set(re.findall(r"^\s*listen .*?(\d+) ssl;", conf, re.M))
    compose = (ROOT / "docker-compose.yml").read_text()
    published = set(re.findall(r"PORT:-(\d+)\}:\d+", compose))
    assert listens and {"8443", "8444"} <= published
    assert not listens & published


def test_nginx_does_not_redirect_a_path_without_its_slash():
    """A proxied `location /x/` makes nginx answer `/x` with a 301.

    Only the API matters: nothing asks for a static folder by its bare name."""
    conf = (ROOT / "deploy/nginx/oddjob.conf").read_text()
    for path in re.findall(r"^\s*location (?:\^~ )?(/api/\S+)/ \{", conf, re.M):
        assert re.search(rf"^\s*location = {re.escape(path)} \{{", conf, re.M), path
