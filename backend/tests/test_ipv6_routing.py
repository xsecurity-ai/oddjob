"""Which targets need a Ghost with IPv6. No database."""
import asyncio
import json
import pathlib
import re

from app import ipv6

GO = pathlib.Path(__file__).resolve().parents[2] / "ghost/internal/tasks/ipv6.go"


class Needs(ipv6.Needs):
    def __init__(self, *names):
        super().__init__(None, 1)
        self._names = set(names)


def need(kind, args, *names):
    return asyncio.run(Needs(*names)(kind, args))


def test_the_kinds_are_the_ghosts():
    body = GO.read_text().split("var ipv6Kinds = map[string]bool{")[1].split("}")[0]
    assert set(re.findall(r'"([a-z_]+)": true', body)) == ipv6.KINDS


def test_what_needs_ipv6():
    v6 = ["2001:db8::1", "[2001:db8::1]", "[2001:db8::1]:8443", "https://[2001:db8::1]/a",
          "https://[2001:db8::1]:8443/", "2001:db8::/120", "2001:db8::1-2001:db8::9"]
    for t in v6:
        assert need("httpx", {"targets": [t]}), t
        assert not need("httpx", {"targets": [t, "192.0.2.1"]}), t
        assert not need("dnsx", {"targets": [t]}), "a lookup works over IPv4"
    for t in ["192.0.2.0/24", "app.acme.example", "https://app.acme.example:8443/",
              "::ffff:192.0.2.1", ""]:
        assert not need("nmap", {"targets": [t]}), t
    assert need("katana", {"url": "https://v6.acme.example/"}, "v6.acme.example")
    assert not need("nmap", {"targets": ["v6.acme.example", "app.acme.example"]},
                    "v6.acme.example")
    assert need("nmap", json.dumps({"targets": ["2001:db8::1", "v6.acme.example"]}),
                "v6.acme.example")
    assert not need("nmap", "not json") and not need("nmap", None)
