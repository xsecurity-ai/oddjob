"""Open a target's web servers from the Targets grid.

The grid shows an open-in-new-tab icon on any target with web on it and
asks `/web-origins` where to go: one entry per scheme://host:port/, from
pages already recorded AND open web services nobody has crawled yet.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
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


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "WEB", "name": "Web"}, token=admin)
nm = """<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap" start="1760000000" version="7.94">
<host><status state="up"/><address addr="198.51.100.20" addrtype="ipv4"/>
<hostnames><hostname name="www.acme.example" type="user"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" method="probed"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy" method="probed"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="probed"/></port>
</ports></host>
<host><status state="up"/><address addr="198.51.100.21" addrtype="ipv4"/>
<hostnames><hostname name="ssh.acme.example" type="user"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="probed"/></port>
</ports></host>
<host><status state="up"/><address addr="2001:db8::80" addrtype="ipv6"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" method="probed"/></port>
</ports></host>
<runstats><finished time="1760000030"/></runstats></nmaprun>"""
st, imp = call("/api/scans/nmap?project=WEB&mode=open", "POST", {"xml": nm}, token=admin)
check("the scan imports", st == 200, f"{st} {str(imp)[:120]}")
st, lst = call("/api/targets?project=WEB&limit=50", token=admin)
by = {t["host"]: t for t in (lst or {}).get("items", [])}
check("the list counts open web services per target",
      by.get("www.acme.example", {}).get("web_services") == 2
      and by.get("ssh.acme.example", {}).get("web_services") == 0,
      str({h: t.get("web_services") for h, t in by.items()}))

tid = by.get("www.acme.example", {}).get("id")
st, _ = call("/api/web?project=WEB", "POST",
             {"target_id": tid, "url": "https://www.acme.example/",
              "status_code": 200, "title": "Acme Portal"}, token=admin)
call("/api/web?project=WEB", "POST",
     {"target_id": tid, "url": "https://www.acme.example/login",
      "status_code": 200, "title": "Sign in"}, token=admin)
check("pages are recorded", st in (200, 201), str(st))

st, o = call("/api/targets/WEB/www.acme.example/web-origins", token=admin)
urls = [x["url"] for x in (o or [])]
check("one entry per web server, crawled or not, ssh excluded",
      urls == ["https://www.acme.example/", "http://www.acme.example:8080/"],
      str(urls))
https = (o or [{}])[0]
check("a crawled origin carries its root title and page count",
      https.get("title") == "Acme Portal" and https.get("pages") == 2, str(https))
check("an uncrawled web service still has a URL to open",
      len(o or []) > 1 and o[1].get("pages") == 0, str(o)[:200])

st, o = call("/api/targets/WEB/ssh.acme.example/web-origins", token=admin)
check("a host with no web has nothing to open", st == 200 and o == [], str(o))
st, o = call("/api/targets/WEB/2001:db8::80/web-origins", token=admin)
check("an IPv6 host's URL is bracketed",
      [x["url"] for x in (o or [])] == ["http://[2001:db8::80]/"], str(o))

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
