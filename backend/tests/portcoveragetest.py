"""Which scans a port still needs, given what has already been run.

The rules under test are the operator's, stated as they were given:

    do -sS then -sT  ->  the -sT still has to run
    do -sT then -sV  ->  the -sV still has to run
    already did -sT  ->  do not do a -sS
    already did -sV  ->  do not do a -sS or a -sT
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.portcoverage import (  # noqa: E402
    Range,
    covered,
    expand,
    gaps,
    merge,
    needed,
    parse_ports,
    rank,
    span,
    spec,
    subsumes,
    technique_from_scan,
)

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


# =====================================================================
# Part 1 — the operator's four rules, verbatim
# =====================================================================
print("\n--- the stated rules ---")

check("did -sS, still need -sT", not subsumes("syn", "connect"))
check("did -sT, still need -sV", not subsumes("connect", "version"))
check("did -sT, so no -sS", subsumes("connect", "syn"))
check("did -sV, so no -sS", subsumes("version", "syn"))
check("did -sV, so no -sT", subsumes("version", "connect"))
check("did -sS, so no second -sS", subsumes("syn", "syn"))

# An unknown technique must not suppress anything. An nmap that invents
# a scan type would otherwise silently cancel future real scans.
check("an unrecognised technique subsumes nothing",
      not subsumes("xmas", "syn") and not subsumes("syn", "xmas"))
check("unknown ranks 0", rank("nonsense") == 0)

# =====================================================================
# Part 2 — technique comes from what nmap DID, not what we asked for
# =====================================================================
print("\n--- the technique is read off the scan, not the request ---")

check("syn scan", technique_from_scan("syn", "nmap -sS -oX /t 10.0.0.1") == "syn")
check("connect scan", technique_from_scan("connect", "nmap -sT -oX /t 10.0.0.1")
      == "connect")
# The one that matters: -sS without raw sockets silently becomes a
# connect scan, and nmap says so in scaninfo. Recording the REQUEST
# would record a syn scan that never happened.
check("asked -sS, nmap did connect -> recorded as connect",
      technique_from_scan("connect", "nmap -sS -oX /t 10.0.0.1") == "connect",
      technique_from_scan("connect", "nmap -sS -oX /t 10.0.0.1"))
check("-sV promotes a syn scan to version",
      technique_from_scan("syn", "nmap -sS -sV -oX /t 10.0.0.1") == "version")
check("-sV promotes a connect scan to version",
      technique_from_scan("connect", "nmap -sT -sV -oX /t 10.0.0.1") == "version")

# ACK and window scans map firewall rules, not services. Letting one
# count as coverage would suppress a real -sS forever.
check("an ack scan is not coverage", technique_from_scan("ack", "nmap -sA") is None)
check("a window scan is not coverage",
      technique_from_scan("window", "nmap -sW") is None)
check("no scaninfo at all is not coverage", technique_from_scan(None, "nmap -sV")
      is None)

# -sV must be a whole token. A path containing it would otherwise
# record a version scan that never ran and suppress the real one.
check("-sV inside a path is not a -sV flag",
      technique_from_scan("syn", "nmap -oX /tmp/out-sV.xml 10.0.0.1") == "syn",
      technique_from_scan("syn", "nmap -oX /tmp/out-sV.xml 10.0.0.1"))

# =====================================================================
# Part 3 — the port list nmap says it covered
# =====================================================================
print("\n--- port specs ---")

check("single", parse_ports("80") == [(80, 80)])
check("list", parse_ports("22,80,443") == [(22, 22), (80, 80), (443, 443)])
check("range", parse_ports("8000-8100") == [(8000, 8100)])
check("mixed", parse_ports("22,80,8000-8100")
      == [(22, 22), (80, 80), (8000, 8100)])
check("overlapping ranges merge", parse_ports("1-100,50-200") == [(1, 200)])
# Touching ranges must join, or "is 1-100 covered" answers no.
check("adjacent ranges join", merge([(1, 79), (80, 100)]) == [(1, 100)])
check("backwards range is repaired", parse_ports("100-1") == [(1, 100)])
check("out-of-band values are clamped", parse_ports("0-70000") == [(1, 65535)])
check("junk is skipped, not fatal", parse_ports("80,abc,443")
      == [(80, 80), (443, 443)])
check("empty", parse_ports("") == [] and parse_ports(None) == [])

# =====================================================================
# Part 4 — the question actually asked at scan time
# =====================================================================
print("\n--- what still needs running ---")

# A full TCP syn sweep has happened.
full_syn = [Range("syn", 1, 65535)]
check("a -sS everywhere does not satisfy a -sT",
      needed([22, 80, 443], full_syn, "connect") == [22, 80, 443])
check("...and does satisfy another -sS",
      needed([22, 80, 443], full_syn, "syn") == [])

# A -sV was run, but only against the web ports.
mixed = [Range("syn", 1, 1024), Range("version", 80, 80), Range("version", 443, 443)]
check("-sV on 80 means no -sS and no -sT there",
      needed([80], mixed, "syn") == [] and needed([80], mixed, "connect") == [])
check("22 had only a -sS, so a -sT is still owed",
      needed([22], mixed, "connect") == [22])
check("8080 was never looked at by anything",
      needed([8080], mixed, "syn") == [8080])
check("a mixed request returns only the uncovered",
      needed([80, 443, 22, 8080], mixed, "connect") == [22, 8080],
      needed([80, 443, 22, 8080], mixed, "connect"))

# Coverage is about what was ATTEMPTED. A port scanned and found
# closed is covered; it must not be rescanned forever just because no
# service row exists for it.
check("a port scanned and found closed is still covered",
      covered([Range("connect", 1, 1024)], 139, "syn"))

check("nothing known means everything is needed",
      needed([1, 2, 3], [], "syn") == [1, 2, 3])

# =====================================================================
# Part 5 — expand is bounded
# =====================================================================
print("\n--- expansion is bounded ---")

check("a full range expands to the cap, not past it",
      len(expand([(1, 65535)])) == 65535)
check("an explicit cap is honoured", len(expand([(1, 65535)], cap=10)) == 10)
check("expansion is correct for small ranges",
      expand([(80, 82), (443, 443)]) == [80, 81, 82, 443])

# =====================================================================
# Part 6 — against real nmap XML, not just the helper
# =====================================================================
print("\n--- read off actual nmap output ---")

from app.importers.nmap import parse  # noqa: E402

# The operator asked for -sS; nmap had no raw sockets, did a connect
# scan, and recorded that. Coverage must follow what happened.
got = parse('''<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"
 args="nmap -sS -oX /tmp/o.xml -p 1-1024 10.0.0.1" start="1760000000">
<scaninfo type="connect" protocol="tcp" numservices="1024" services="1-1024"/>
<host><address addr="10.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http"/></port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>''').coverage
check("asked -sS, nmap did connect -> recorded as connect",
      got == [("connect", "tcp", "1-1024")], got)

# One run, two techniques, two <scaninfo> elements. -sV promotes the
# TCP one; the UDP scan is a different protocol and not TCP coverage.
got = parse('''<?xml version="1.0"?><nmaprun args="nmap -sS -sU -sV -oX /t h">
<scaninfo type="syn" protocol="tcp" services="1-100"/>
<scaninfo type="udp" protocol="udp" services="53,161"/>
<runstats><finished summary="done"/></runstats></nmaprun>''').coverage
check("-sV promotes tcp, and udp is not tcp coverage",
      got == [("version", "tcp", "1-100")], got)

got = parse('''<?xml version="1.0"?><nmaprun args="nmap -sA -oX /t h">
<scaninfo type="ack" protocol="tcp" services="1-1024"/>
<runstats><finished summary="done"/></runstats></nmaprun>''').coverage
check("an ack scan records no coverage", got == [], got)

got = parse('''<?xml version="1.0"?><nmaprun args="nmap -oX /t h">
<runstats><finished summary="done"/></runstats></nmaprun>''').coverage
check("no scaninfo parses cleanly and records nothing", got == [], got)

# =====================================================================
# Part 6b — #534: the gap in ranges agrees with the gap in ports
# =====================================================================
# The router used to expand the ask to individual ports and check each
# one; for `1-65535` over a few thousand targets that froze the event
# loop for ~90 s. It now uses interval arithmetic. These checks hold
# the new form to the old one, which is kept here verbatim as the
# reference rather than trusted from memory.
print("\n--- #534: range gaps agree with the per-port reference ---")
import random  # noqa: E402
import time  # noqa: E402

from app.portcoverage import LEVELS  # noqa: E402


def _old_spec(ports):
    """The router's `_spec`/`_lo`/`_hi` before #534, verbatim in effect."""
    out = []
    for p in sorted(ports):
        if out and p == int(out[-1].split("-")[-1]) + 1:
            out[-1] = f"{int(out[-1].split('-')[0])}-{p}"
        else:
            out.append(str(p))
    return ",".join(out)


def _old_gap(spec_str, existing, want):
    """The router's gap before #534: expand, `needed`, `_spec`."""
    want_ports = [p for lo, hi in parse_ports(spec_str) for p in range(lo, hi + 1)]
    gap = needed(want_ports, existing, want)
    return (_old_spec(gap), len(gap)) if gap else None, len(want_ports)


def _new_gap(spec_str, existing, want):
    wr = parse_ports(spec_str)
    g = gaps(wr, existing, want)
    return (spec(g), span(g)) if g else None, span(wr)


DEFAULT = ("21,22,23,25,53,80,110,111,135,139,143,443,445,"
           "993,995,1723,3306,3389,5900,8080")
TECHS = list(LEVELS) + ["xmas"]          # an unknown one must subsume nothing

fixed = [
    ("1-100", [], "syn"),                                     # empty coverage
    ("1-100", [Range("syn", 1, 79), Range("syn", 80, 100)], "syn"),   # touching
    ("1-100", [Range("syn", 1, 50), Range("connect", 40, 79)], "syn"),  # overlap
    ("1-100", [Range("syn", 1, 79), Range("syn", 81, 81),
               Range("syn", 83, 100)], "connect"),            # weaker: all owed
    ("1-100", [Range("version", 1, 79), Range("syn", 80, 100)], "connect"),
    ("1-100", [Range("connect", 1, 79), Range("connect", 82, 82)], "syn"),
    ("80", [Range("connect", 80, 80)], "connect"),            # single port, done
    ("80", [Range("syn", 80, 80)], "connect"),                # single port, owed
    ("1-65535", [], "version"),
    ("1-65535", [Range("version", 1, 65535)], "syn"),
    ("1-65535", [Range("connect", 1, 1024), Range("version", 1000, 40000),
                 Range("syn", 50000, 65535)], "connect"),
    (DEFAULT, [Range("connect", 1, 1024)], "syn"),
    (DEFAULT, [Range("connect", 1, 1024)], "version"),
    (DEFAULT, [Range("xmas", 1, 65535)], "syn"),             # unknown subsumes nothing
    ("1-100", [Range("syn", 60, 40)], "syn"),                 # inverted: covers nothing
]
bad = []
for sp, ex, w in fixed:
    if _old_gap(sp, ex, w) != _new_gap(sp, ex, w):
        bad.append((sp, ex, w, _old_gap(sp, ex, w), _new_gap(sp, ex, w)))
check("hand-picked cases: same spec, count and ports_asked", not bad, bad[:2])

check("a gap in the middle prints in nmap's form",
      spec(gaps([(1, 100)], [Range("syn", 80, 80), Range("syn", 82, 82)], "syn"))
      == "1-79,81,83-100")

rng = random.Random(534)


def _rand_ranges(n, lo=1, hi=2000):
    out = []
    for _ in range(n):
        a = rng.randint(lo, hi)
        b = a + rng.choice([0, 0, 1, 2, rng.randint(0, 300)])
        out.append((a, min(b, hi)))
    return out


bad = []
for i in range(600):
    # Small universes so overlaps and touching edges are common, plus
    # a full-range ask every so often.
    want_spec = ("1-65535" if i % 50 == 0 else
                 DEFAULT if i % 7 == 0 else
                 ",".join(f"{a}-{b}" if a != b else str(a)
                          for a, b in _rand_ranges(rng.randint(1, 6))))
    ex = [Range(rng.choice(TECHS), a, b)
          for a, b in _rand_ranges(rng.randint(0, 8))]
    w = rng.choice(list(LEVELS))
    if _old_gap(want_spec, ex, w) != _new_gap(want_spec, ex, w):
        bad.append((want_spec, ex, w))
check("600 randomized fixtures: range form == per-port reference",
      not bad, bad[:1])

# The new form must be independent of how many ports the ask spans.
ex = [Range(rng.choice(TECHS), a, b) for a, b in _rand_ranges(20, 1, 65535)]
t0 = time.perf_counter()
for _ in range(3000):
    gaps([(1, 65535)], ex, "connect")
el = time.perf_counter() - t0
check("3,000 full-range gaps in well under a second", el < 0.5, f"{el:.3f}s")


# =====================================================================
# Part 7 — end to end: import a scan, ask what is still owed
# =====================================================================
print("\n--- against a live server ---")

import json  # noqa: E402
import os  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")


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


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "COV", "name": "COV"}, token=admin)

# A syn sweep of 1-1024 against one host.
SYN = '''<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"
 args="nmap -sS -oX /t -p 1-1024 10.9.9.1" start="1760000000">
<scaninfo type="syn" protocol="tcp" numservices="1024" services="1-1024"/>
<host><address addr="10.9.9.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http"/></port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''
st, _ = call("/api/scans/import?project=COV", "POST",
             {"content": SYN, "format": "auto", "mode": "open"}, token=admin)
check("the syn scan imported", st == 200, st)

st, r = call("/api/targets/unscanned?project=COV&technique=syn&ports=80,443", token=admin)
check("after a -sS of 1-1024, 80 needs no further -sS",
      st == 200 and "10.9.9.1" not in r["hosts"]
      # Not vacuous: the host must have been looked at and allowed,
      # or an empty list would pass for the wrong reason.
      and r["considered"] == 1 and r["out_of_scope"] == 0,
      f"hosts={r.get('hosts')} considered={r.get('considered')} "
      f"refused={r.get('out_of_scope')}")

st, r = call("/api/targets/unscanned?project=COV&technique=connect&ports=80,443", token=admin)
by_host = {h["host"]: h for h in r.get("gaps", [])}
check("...but a -sT is still owed on both",
      "10.9.9.1" in by_host and by_host["10.9.9.1"]["ports"] == "80,443",
      by_host.get("10.9.9.1"))

# Now a -sV, but only on 80.
VER = '''<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"
 args="nmap -sT -sV -oX /t -p 80 10.9.9.1" start="1760000100">
<scaninfo type="connect" protocol="tcp" numservices="1" services="80"/>
<host><address addr="10.9.9.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="nginx"/></port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''
st, _ = call("/api/scans/import?project=COV", "POST",
             {"content": VER, "format": "auto", "mode": "open"}, token=admin)
check("the version scan imported", st == 200, st)

st, r = call("/api/targets/unscanned?project=COV&technique=connect&ports=80,443", token=admin)
by_host = {h["host"]: h for h in r.get("gaps", [])}
check("-sV on 80 clears the -sT there, leaving only 443",
      by_host.get("10.9.9.1", {}).get("ports") == "443",
      by_host.get("10.9.9.1"))

st, r = call("/api/targets/unscanned?project=COV&technique=version&ports=80,443", token=admin)
by_host = {h["host"]: h for h in r.get("gaps", [])}
check("a -sV is still owed on 443", by_host.get("10.9.9.1", {}).get("ports") == "443",
      by_host.get("10.9.9.1"))

# A run of ports comes back as a range, not 998 comma-separated numbers.
st, r = call("/api/targets/unscanned?project=COV&technique=version&ports=1-1024", token=admin)
by_host = {h["host"]: h for h in r.get("gaps", [])}
check("the gap is returned as a collapsed spec",
      by_host.get("10.9.9.1", {}).get("ports", "").startswith("1-79,81-"),
      by_host.get("10.9.9.1", {}).get("ports", "")[:24])

st, r = call("/api/targets/unscanned?project=COV&technique=nonsense", token=admin)
check("an unknown technique is refused, not silently ignored", st == 400, st)

# The original behaviour is untouched when no technique is named.
st, r = call("/api/targets/unscanned?project=COV", token=admin)
check("without a technique it still answers the old question",
      st == 200 and "gaps" not in r, sorted(r) if st == 200 else st)


# =====================================================================
# Part 8 — an open port belongs to the address, not to the name
# =====================================================================
print("\n--- ports reach every name at the same address ---")

call("/api/projects", "POST", {"code": "COT", "name": "COT"}, token=admin)
# Scope: two names in, one deliberately out. The out-of-scope one is
# the case that matters -- it is somebody else's host that happens to
# share an IP, and nothing may be written about it.
call("/api/projects/COT/scope", "POST",
     {"lines": ["a.cot.example", "b.cot.example"]}, token=admin)
# The two in-scope names, at one shared address. Addresses live on
# the target, not behind a route of their own. Scoping a name makes it
# a target, so the address is recorded onto that row.
for h in ("a.cot.example", "b.cot.example"):
    call(f"/api/targets/COT/{h}", "PATCH",
         {"ip_address": "198.51.100.7"}, token=admin)

# The out-of-scope neighbour has to be inserted DIRECTLY. The API
# refuses to create it -- 422, because the scope does not cover it --
# and an absent target would make the assertion below pass without
# testing anything: nothing propagates to a host that does not exist.
# Checked by removing the co-tenancy scope gate and watching the whole
# suite still pass, which is what sent me here.
#
# A target that exists and is out of scope is a real state: scope gets
# narrowed after hosts are added, and co-tenants arrive from DNS.
import asyncio  # noqa: E402

from sqlalchemy import select as _select  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.models import Project as _Project  # noqa: E402
from app.models import Target as _Target  # noqa: E402
from app.models import TargetAddress as _Addr  # noqa: E402


async def _plant_stranger():
    async with SessionLocal() as db:
        pr = (await db.execute(
            _select(_Project).where(_Project.code == "COT"))).scalar_one()
        addr = (await db.execute(
            _select(_Addr).where(_Addr.project_id == pr.id,
                                 _Addr.address == "198.51.100.7"))).scalar_one()
        t = _Target(project_id=pr.id, host="stranger.example", kind="host")
        t.addresses.append(addr)
        db.add(t)
        await db.commit()


asyncio.run(_plant_stranger())

SHARED = '''<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"
 args="nmap -sT -sV -oX /t -p 443 a.cot.example" start="1760000200">
<scaninfo type="connect" protocol="tcp" numservices="1" services="443"/>
<host><address addr="198.51.100.7" addrtype="ipv4"/>
<hostnames><hostname name="a.cot.example" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.25"/></port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''
st, r = call("/api/scans/import?project=COT", "POST",
             {"content": SHARED, "format": "auto", "mode": "open"}, token=admin)
check("the shared-address scan imported", st == 200, st)


def ports_of(host):
    st, d = call(f"/api/targets/COT/{host}/detail", token=admin)
    return {s["port"]: s for s in (d or {}).get("services", [])}


a_ports = ports_of("a.cot.example")
b_ports = ports_of("b.cot.example")
stranger = ports_of("stranger.example")

check("the scanned host has 443", 443 in a_ports, sorted(a_ports))
check("the other in-scope name at that address has it too",
      443 in b_ports, sorted(b_ports))

# The out-of-scope neighbour must get nothing. Sharing an address with
# an in-scope name is not inheritance.
check("an out-of-scope co-tenant is left alone",
      443 not in stranger, sorted(stranger))

# What was copied, and what was not. The product came from a request
# for ONE virtual host; claiming it for every name at the address
# would be inventing evidence.
check("the copy carries the port's service type",
      b_ports.get(443, {}).get("name") == "https", b_ports.get(443))
check("...but not the product the scanned vhost returned",
      not b_ports.get(443, {}).get("product"), b_ports.get(443))
check("...and says it was not scanned by name",
      "not scanned by name" in (b_ports.get(443, {}).get("notes") or ""),
      b_ports.get(443, {}).get("notes"))
# The directly-scanned host keeps its full detail.
check("the scanned host keeps the product",
      a_ports.get(443, {}).get("product") == "nginx", a_ports.get(443))

# Coverage must NOT travel. It is what stops a future scan running,
# and claiming a name was covered because its neighbour was would
# suppress a real scan for ever.
st, r = call("/api/targets/unscanned?project=COT&technique=connect&ports=443",
             token=admin)
owed = {h["host"] for h in r.get("gaps", [])}
check("the neighbour still owes its own -sT", "b.cot.example" in owed,
      sorted(owed))
check("...while the scanned host does not", "a.cot.example" not in owed,
      sorted(owed))


# =====================================================================
# Part 9 — #534 over HTTP: same answers, and fast at full scale
# =====================================================================
print("\n--- #534: the endpoint agrees with the per-port reference ---")
from app.models import PortScanCoverage as _Cov  # noqa: E402


async def _plant(code, n, seed, max_ranges):
    """`n` targets in project `code`, each with random tcp coverage.

    Written straight to the database: the point is the shape of the
    coverage, and importing thousands of nmap files to get it would
    test the importer instead. Returns {host: [Range, ...]}.
    """
    r = random.Random(seed)
    planted = {}
    async with SessionLocal() as db:
        pr = (await db.execute(
            _select(_Project).where(_Project.code == code))).scalar_one()
        for i in range(n):
            host = f"h{i:05d}.acme.example"
            t = _Target(project_id=pr.id, host=host, kind="host")
            db.add(t)
            await db.flush()
            rs = []
            for _ in range(r.randint(0, max_ranges)):
                a = r.randint(1, 65535)
                b = min(65535, a + r.choice([0, 1, r.randint(0, 2000),
                                             r.randint(0, 65535)]))
                tech = r.choice(list(LEVELS))
                rs.append(Range(tech, a, b))
                db.add(_Cov(target_id=t.id, protocol="tcp", technique=tech,
                            port_lo=a, port_hi=b))
            # A udp range must never count as tcp coverage.
            if i % 5 == 0:
                db.add(_Cov(target_id=t.id, protocol="udp",
                            technique="version", port_lo=1, port_hi=65535))
            planted[host] = rs
        await db.commit()
    return planted


def _expected(planted, technique, ports):
    hosts, gaps_ = [], []
    asked = 0
    for host in sorted(planted):
        g, asked = _old_gap(ports, planted[host], technique)
        if g:
            hosts.append(host)
            gaps_.append({"host": host, "ports": g[0], "count": g[1]})
    return {"technique": technique, "hosts": hosts, "gaps": gaps_,
            "count": len(hosts), "out_of_scope": 0,
            "considered": len(planted), "ports_asked": asked}


call("/api/projects", "POST", {"code": "ACMEP", "name": "ACMEP"}, token=admin)
small = asyncio.run(_plant("ACMEP", 60, 5340, 6))
mismatch = []
for technique in LEVELS:
    for ports in ("", "1-2000,8000-8100,443", "1-65535", "80"):
        q = f"/api/targets/unscanned?project=ACMEP&technique={technique}"
        if ports:
            q += f"&ports={ports}"
        st, got = call(q, token=admin)
        want = _expected(small, technique, ports or DEFAULT)
        if st != 200 or got != want:
            mismatch.append((technique, ports, st,
                             {k: (got or {}).get(k) for k in
                              ("count", "considered", "ports_asked")}))
check("endpoint == per-port reference for every technique and spec",
      not mismatch, mismatch[:2])

print("\n--- #534: ~3,000 targets, ports=1-65535, well under a second ---")
call("/api/projects", "POST", {"code": "ACMEB", "name": "ACMEB"}, token=admin)
big = asyncio.run(_plant("ACMEB", 3000, 5341, 10))
# Warm once (first-request costs: scope index, connection pool), then
# take the best of three so a busy CI runner measures the code, not
# its neighbours.
call("/api/targets/unscanned?project=ACMEB&technique=connect&ports=1-65535",
     token=admin)
best = None
for _ in range(3):
    t0 = time.perf_counter()
    st, r = call("/api/targets/unscanned?project=ACMEB&technique=connect"
                 "&ports=1-65535", token=admin)
    el = time.perf_counter() - t0
    best = el if best is None else min(best, el)
print(f"  ..  best of three: {best:.3f}s for {r.get('considered')} targets")
check("the full-scale ask answers and considered every target",
      st == 200 and r["considered"] == 3000 and r["ports_asked"] == 65535,
      {k: r.get(k) for k in ("considered", "ports_asked", "count")})
# Spot-check a slice against the reference rather than all 3,000: the
# per-port reference is the very cost this fix removes.
sample = dict(sorted(big.items())[:40])
got_by = {g["host"]: g for g in r.get("gaps", [])}
want_by = {g["host"]: g for g in _expected(sample, "connect", "1-65535")["gaps"]}
check("a 40-target sample matches the per-port reference",
      all(got_by.get(h) == want_by.get(h) for h in sample),
      [h for h in sample if got_by.get(h) != want_by.get(h)][:3])
check("...and the whole request finishes well under a second",
      best < 1.0, f"{best:.3f}s")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
