"""IPv6 as a target's identity and as an address on a host.

Two families of bug, both silent:

- IPv6 has many spellings of one address. A target is keyed on its host
  string, so `2001:DB8:0:0::12` and `2001:db8::12` were two targets --
  the same machine twice, findings split between them.
- `scheme://host:port` is not a URL when the host is an IPv6 literal.
  Every place that glued them together produced nothing for an IPv6
  target: no web target was derived, no proof could be pointed at it.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


print("== one spelling per address ==")
from app.agent.pocworker import _url_for  # noqa: E402
from app.hosts import (  # noqa: E402
    canonical_ip,
    host_port,
    normalise_host,
    url_host,
    validate_host,
)
from app.schemas import clean_ip  # noqa: E402
from app.webtargets import derive_url  # noqa: E402

for raw, want in (("2001:DB8:0:0::12", "2001:db8::12"),
                  ("2001:0db8:0000:0000:0000:0000:0000:0012", "2001:db8::12"),
                  ("[2001:db8::12]", "2001:db8::12"),
                  ("FE80::1%ETH0", "fe80::1%eth0"),
                  ("198.51.100.7", "198.51.100.7"),
                  ("WWW.Acme.Example.", "www.acme.example")):
    check(f"normalise_host({raw!r}) == {want!r}", normalise_host(raw) == want,
          normalise_host(raw))
check("validate_host canonicalises too",
      validate_host("2001:db8:0::0012") == "2001:db8::12", "")
check("clean_ip canonicalises an address value",
      clean_ip(" 2001:DB8::0:1 ") == "2001:db8::1", str(clean_ip(" 2001:DB8::0:1 ")))
check("a name is not an address", canonical_ip("db8.acme.example") is None, "")

print("== IPv6 in a URL is bracketed ==")
check("url_host brackets IPv6", url_host("2001:db8::1") == "[2001:db8::1]", "")
check("...not IPv4 or a name",
      url_host("198.51.100.7") == "198.51.100.7"
      and url_host("a.acme.example") == "a.acme.example", "")
check("...and does not double-bracket", url_host("[2001:db8::1]") == "[2001:db8::1]",
      "")
check("host_port", host_port("2001:db8::1", 8443) == "[2001:db8::1]:8443", "")
d = derive_url("2001:db8::10", 8443, "https", None)
check("web discovery derives a URL for an IPv6 host",
      d is not None and "[2001:db8::10]:8443" in d, str(d))


class _V:
    port = 8443


check("a proof is pointed at a bracketed URL",
      _url_for(_V(), "2001:db8::10") == "https://[2001:db8::10]:8443", _url_for(_V(), "2001:db8::10"))

print("== end to end ==")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST",
     {"code": "SIX", "name": "Six", "scope": ["2001:db8::/32", "six.acme.example"],
      "scope_include_subdomains": True}, token=admin)

st, t = call("/api/targets?project=SIX", "POST", {"host": "2001:DB8:0:0::12"},
             token=admin)
check("an IPv6 target is created", st == 201, f"status={st} {str(t)[:120]}")
check("...under its canonical name", (t or {}).get("host") == "2001:db8::12",
      str((t or {}).get("host")))
st, t2 = call("/api/targets?project=SIX", "POST", {"host": "2001:db8::12"},
              token=admin)
check("the other spelling is the SAME target, not a second one",
      st == 409 or (t2 or {}).get("id") == (t or {}).get("id"),
      f"status={st} {str(t2)[:120]}")

for path_host in ("2001:db8::12", "2001:DB8:0:0::12",
                  urllib.parse.quote("[2001:db8::12]", safe="")):
    st, det = call(f"/api/targets/SIX/{path_host}/detail", token=admin)
    check(f"the detail window opens via {urllib.parse.unquote(path_host)!r}",
          st == 200, f"status={st}")

st, h = call("/api/targets?project=SIX", "POST",
             {"host": "www.six.acme.example",
              "ip_addresses": ["2001:DB8::0:20", "198.51.100.5"]}, token=admin)
check("a hostname carries IPv6 and IPv4 addresses side by side",
      st == 201 and sorted((h or {}).get("ip_addresses", []))
      == ["198.51.100.5", "2001:db8::20"], str((h or {}).get("ip_addresses")))

nmap = """<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -6" start="1760000000" version="7.94">
<host><status state="up"/><address addr="2001:db8:0:0::12" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
<runstats><finished time="1760000030"/></runstats></nmaprun>"""
st, imp = call("/api/scans/nmap?project=SIX&mode=open", "POST", {"xml": nmap},
               token=admin)
check("an nmap -6 import lands", st == 200, f"status={st} {str(imp)[:120]}")
st, lst = call("/api/targets?project=SIX&limit=50", token=admin)
six = [x for x in (lst or {}).get("items", []) if x["host"].startswith("2001:db8::12")]
check("...on the existing target, not a non-canonical twin",
      len(six) == 1 and six[0].get("total_ports") == 1,
      str([(x["host"], x.get("total_ports")) for x in six]))

st, v = call("/api/vulns?project=SIX", "POST",
             {"host": "2001:db8:0::12", "title": "TLS 1.0", "severity": "low"},
             token=admin)
check("a finding filed against any spelling lands on the target", st == 201,
      f"status={st} {str(v)[:120]}")

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
