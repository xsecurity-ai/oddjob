"""Where this server may connect when it fetches a repository.

A repository address is typed by a person or proposed by a model, and the
server sits next to a database and, in a cloud, a metadata service. So the
name is resolved HERE, every address it has must be public, and the
connection is made to the address that was checked, not to the name again:
checking and then letting a client resolve a second time is a race a DNS
server can win.
"""
from __future__ import annotations

import ipaddress
import os
import socket


class Blocked(Exception):
    """The destination is not one this server may fetch from."""


def _refusal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is None and ip in ipaddress.ip_network("64:ff9b::/96"):
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return _refusal(inner)
    # The harness's own switch (app/hosts.py), and loopback only.
    if ip.is_loopback and os.environ.get("ODDJOB_ALLOW_LOOPBACK_TARGETS") == "1":
        return False
    return (not ip.is_global) or ip.is_multicast or ip.is_reserved


def resolve(host: str, port: int) -> str:
    """-> one address that was checked, or Blocked."""
    try:
        found = {i[4][0].split("%", 1)[0] for i in socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM)}
    except (socket.gaierror, UnicodeError) as e:
        raise Blocked(f"{host} does not resolve from the Oddjob server") from e
    addrs = sorted((ipaddress.ip_address(a) for a in found),
                   key=lambda a: (a.version, int(a)))
    if not addrs:
        raise Blocked(f"{host} does not resolve from the Oddjob server")
    # ANY private answer refuses: a name with one public and one internal
    # address is how a filter that checks the first one is walked past.
    if any(_refusal(a) for a in addrs):
        raise Blocked(
            f"{host} is at a private, local or reserved address. The Oddjob "
            f"server only fetches from public ones; use a Ghost that can "
            f"reach it")
    return str(addrs[0])
