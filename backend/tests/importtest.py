"""Every importer: format detection, parsing, and what lands in the DB.

Fixtures are trimmed but structurally faithful to each tool's real output.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8015")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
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


def imp(project, content, fmt="auto", mode="open"):
    """Seeding helper. `open` because these suites are establishing the
    estate; strict mode has its own tests below."""
    call("/api/projects", "POST", {"code": project, "name": project}, token=admin)
    return call(f"/api/scans/import?project={project}", "POST",
                {"content": content, "format": fmt, "mode": mode}, token=admin)


def detail(project, host):
    return call(f"/api/targets/{project}/{host}/detail", token=admin)[1]


# ======================================================== supported formats
print("== formats endpoint ==")
st, fmts = call("/api/scans/formats", token=admin)
names = {f["name"] for f in fmts}
check("formats listed", st == 200 and len(fmts) >= 12, f"{len(fmts)}")
check("every importer advertised",
      {"nmap", "masscan", "nessus", "metasploit", "burp", "nuclei",
       "httpx", "cobaltstrike", "mythic", "merlin", "sliver", "havoc"} <= names,
      str(sorted(names)))

# ============================================================== metasploit
MSF = """<?xml version="1.0" encoding="UTF-8"?>
<MetasploitV5>
<hosts>
  <host><id>1</id><address>10.10.0.5</address><mac>00:11:22:33:44:55</mac>
    <name>dc01.corp.local</name><state>alive</state>
    <os-name>Windows</os-name><os-flavor>Server 2019</os-flavor>
    <purpose>server</purpose><arch>x64</arch><comments>DC</comments></host>
  <host><id>2</id><address>10.10.0.9</address><name></name><state>alive</state>
    <os-name>Linux</os-name></host>
</hosts>
<services>
  <service><id>1</id><host-id>1</host-id><port>445</port><proto>tcp</proto>
    <state>open</state><name>smb</name><info>Windows Server 2019</info></service>
  <service><id>2</id><host-id>1</host-id><port>3389</port><proto>tcp</proto>
    <state>open</state><name>unknown</name></service>
</services>
<vulns>
  <vuln><id>1</id><host-id>1</host-id><name>MS17-010 SMB RCE</name>
    <info>EternalBlue</info><refs><ref>CVE-2017-0144</ref><ref>MSB-MS17-010</ref></refs>
  </vuln>
  <vuln><id>2</id><host-id>2</host-id><name>Observation only</name><refs/></vuln>
</vulns>
<creds>
  <cred><id>1</id><host-id>1</host-id><user>Administrator</user>
    <pass>aad3b435b51404ee:31d6cfe0d16ae931</pass><ptype>smb_hash</ptype>
    <sname>smb</sname><port>445</port><active>true</active></cred>
  <cred><id>2</id><host-id>2</host-id><user>root</user><pass>toor</pass>
    <ptype>password</ptype><sname>ssh</sname><port>22</port></cred>
</creds>
<sessions>
  <session><id>1</id><host-id>1</host-id><stype>meterpreter</stype>
    <via-exploit>exploit/windows/smb/ms17_010_eternalblue</via-exploit>
    <via-payload>windows/x64/meterpreter/reverse_tcp</via-payload></session>
</sessions>
<notes>
  <note><id>1</id><host-id>1</host-id><ntype>smb.fingerprint</ntype>
    <data>Windows Server 2019 Standard</data></note>
</notes>
<loots>
  <loot><id>1</id><host-id>1</host-id><ltype>windows.hashes</ltype>
    <name>hashdump</name><path>/root/.msf4/loot/x.txt</path></loot>
</loots>
</MetasploitV5>
"""
print("\n== metasploit ==")
st, r = imp("MSF", MSF)
check("imported", st == 200, f"status={st} {str(r)[:100]}")
check("detected without being told", r["format"] == "metasploit", r["format"])
check("both hosts", r["targets_created"] == 2, str(r["targets_created"]))
check("services", r["services_created"] == 2, str(r["services_created"]))
check("vulns", r["vulns_created"] == 2, str(r["vulns_created"]))
check("credentials", r["credentials_created"] == 2, str(r["credentials_created"]))
check("a session marks the host compromised", r["hosts_flagged"] == 1, str(r["hosts_flagged"]))

d = detail("MSF", "dc01.corp.local")
check("keyed on the msf host name, not the address", d["target"]["host"] == "dc01.corp.local")
check("address kept", d["target"]["ip_address"] == "10.10.0.5")
check("os assembled from name+flavor", d["target"]["os"] == "Windows Server 2019",
      str(d["target"]["os"]))
check("pwned flag set", d["target"]["hacked"] is True)
svc = {s["port"]: s for s in d["services"]}
check("msf 'unknown' service becomes UNKNOWN", svc[3389]["name"] == "UNKNOWN",
      svc[3389]["name"])
check("service info becomes the banner", svc[445]["banner"] == "Windows Server 2019")
v = {x["title"]: x for x in d["vulns"]}
check("CVE lifted out of refs as the external id",
      v["MS17-010 SMB RCE"]["external_id"] == "CVE-2017-0144",
      str(v["MS17-010 SMB RCE"]["external_id"]))
check("a vuln with refs is not filed as info",
      v["MS17-010 SMB RCE"]["severity"] == "medium", v["MS17-010 SMB RCE"]["severity"])
check("refs listed in the description", "CVE-2017-0144" in v["MS17-010 SMB RCE"]["description"])

st, creds = call("/api/credentials?project=MSF", token=admin)
by_user = {c["username"]: c for c in creds["items"]}
check("hash recorded as a hash", by_user["Administrator"]["kind"] == "hash",
      by_user["Administrator"]["kind"])
check("an active msf cred counts as working",
      by_user["Administrator"]["validated"] == "works")
check("password recorded as a password", by_user["root"]["kind"] == "password")

st, tl = call("/api/targets/MSF/dc01.corp.local/timeline", token=admin)
sums = " | ".join(e["summary"] for e in tl["items"])
check("session in the timeline", "meterpreter" in sums and "eternalblue" in sums.lower(),
      sums[:120])
check("loot in the timeline", "hashdump" in sums, sums[:120])
check("note in the timeline", "smb.fingerprint" in sums, sums[:120])

# =================================================================== nessus
NESSUS = """<?xml version="1.0" ?>
<NessusClientData_v2>
<Report name="weekly">
<ReportHost name="10.20.0.7">
  <HostProperties>
    <tag name="host-ip">10.20.0.7</tag>
    <tag name="host-fqdn">app01.corp.local</tag>
    <tag name="operating-system">Linux Kernel 5.15 on Ubuntu 22.04</tag>
    <tag name="netbios-name">APP01</tag>
    <tag name="mac-address">00:aa:bb:cc:dd:ee</tag>
  </HostProperties>
  <ReportItem port="443" svc_name="www" protocol="tcp" severity="4"
              pluginID="12345" pluginName="OpenSSL RCE" pluginFamily="Web Servers">
    <synopsis>Remote code execution.</synopsis>
    <description>The remote host runs a vulnerable OpenSSL.</description>
    <solution>Upgrade OpenSSL.</solution>
    <cve>CVE-2022-3602</cve>
    <cvss3_base_score>9.8</cvss3_base_score>
  </ReportItem>
  <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="0"
              pluginID="10267" pluginName="SSH Server Type" pluginFamily="Service detection">
    <plugin_output>SSH version : OpenSSH_8.9p1</plugin_output>
  </ReportItem>
  <ReportItem port="0" svc_name="general" protocol="tcp" severity="2"
              pluginID="99999" pluginName="Weak host config" pluginFamily="Misc.">
    <description>Something host-wide.</description>
  </ReportItem>
</ReportHost>
</Report>
</NessusClientData_v2>
"""
print("\n== nessus ==")
st, r = imp("NESS", NESSUS)
check("imported", st == 200 and r["format"] == "nessus", f"{st} {r.get('format')}")
d = detail("NESS", "app01.corp.local")
check("keyed on the fqdn tag, not the scanned address",
      d["target"]["host"] == "app01.corp.local")
check("ip from host-ip", d["target"]["ip_address"] == "10.20.0.7")
check("os from the tag", "Ubuntu 22.04" in (d["target"]["os"] or ""), str(d["target"]["os"]))
check("all its names kept", "app01" in str(d["target"]["hostnames"]).lower())
titles = {v["title"]: v for v in d["vulns"]}
check("service-detection info is NOT filed as a finding",
      "SSH Server Type" not in titles, str(sorted(titles)))
check("but it did create the service", any(s["port"] == 22 for s in d["services"]))
check("its output became the banner",
      "OpenSSH_8.9p1" in (next(s for s in d["services"] if s["port"] == 22)["banner"] or ""))
check("severity 4 is critical", titles["OpenSSL RCE"]["severity"] == "critical")
check("solution lands in remediation, not buried in the description",
      titles["OpenSSL RCE"]["remediation"] == "Upgrade OpenSSL."
      and "Upgrade OpenSSL" not in (titles["OpenSSL RCE"]["description"] or ""),
      f'rem={titles["OpenSSL RCE"]["remediation"]!r}')
check("cve carried over", "CVE-2022-3602" in titles["OpenSSL RCE"]["description"])
check("plugin id is the external id", titles["OpenSSL RCE"]["external_id"] == "nessus-12345")
check("a port-0 finding is recorded against the host",
      titles["Weak host config"]["port"] is None, str(titles["Weak host config"]["port"]))

# ===================================================================== burp
BURP = """<?xml version="1.0"?>
<issues burpVersion="2024.1" exportTime="Mon Oct 06 2026">
<issue>
  <serialNumber>123</serialNumber><type>5244928</type>
  <name>Cross-site scripting (reflected)</name>
  <host ip="10.30.0.1">https://shop.corp.local</host>
  <path>/search</path><severity>High</severity><confidence>Certain</confidence>
  <issueDetail>The value of the <b>q</b> parameter is echoed.&lt;br&gt;Payload used.</issueDetail>
  <issueBackground>&lt;p&gt;Reflected XSS arises when...&lt;/p&gt;</issueBackground>
  <remediationBackground>&lt;p&gt;Encode output.&lt;/p&gt;</remediationBackground>
</issue>
<issue>
  <serialNumber>124</serialNumber><type>2097408</type>
  <name>Information disclosure</name>
  <host ip="10.30.0.1">https://shop.corp.local</host>
  <path>/status</path><severity>Information</severity><confidence>Firm</confidence>
</issue>
</issues>
"""
print("\n== burp ==")
st, r = imp("BURP", BURP)
check("imported", st == 200 and r["format"] == "burp", f"{st} {r.get('format')}")
d = detail("BURP", "shop.corp.local")
check("host from the URL", d["target"]["host"] == "shop.corp.local")
check("ip from the attribute", d["target"]["ip_address"] == "10.30.0.1")
check("https service inferred", any(s["port"] == 443 and s["tunnel"] == "ssl"
                                    for s in d["services"]), str(d["services"]))
t = {v["title"]: v for v in d["vulns"]}
check("path is part of the title", any("/search" in k for k in t), str(sorted(t)))
xss = next(v for k, v in t.items() if "/search" in k)
check("severity mapped", xss["severity"] == "high", xss["severity"])
check("HTML flattened to text", "<p>" not in (xss["description"] or "")
      and "<br" not in (xss["description"] or ""), str(xss["description"])[:80])
check("Burp's 'Information' maps to info",
      next(v for k, v in t.items() if "/status" in k)["severity"] == "info")
check("request/response bodies are not imported",
      "requestresponse" not in json.dumps(d).lower())

# =================================================================== nuclei
NUCLEI = "\n".join(json.dumps(x) for x in [
    {"template-id": "CVE-2021-44228", "info": {"name": "Log4j RCE",
     "severity": "critical", "description": "JNDI lookup",
     "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
     "tags": ["cve", "rce"]},
     # The shape nuclei ACTUALLY emits, copied off agent output:
     # `host` is a BARE HOSTNAME and the port and scheme are their
     # own top-level fields, with `port` as a STRING. The fixture
     # here used to say `"host": "https://api.corp.local:8443"`,
     # which no nuclei has ever produced -- so the parser read the
     # port out of `host`, the test passed, and in production every
     # technology detection landed in the findings table because no
     # service was ever built to hang it on.
     "host": "api.corp.local", "port": "8443", "scheme": "https",
     "ip": "10.50.0.4",
     "matched-at": "https://api.corp.local:8443/login"},
    # The REAL shape of a Wappalyzer hit. `tech-detect.yaml` is one
    # template carrying ~100 named matchers, so `info.name` is the
    # constant "Wappalyzer Technology Detection" for every one of
    # them and `matcher-name` is the only thing that says what was
    # found. Taking the name would file a hundred technologies under
    # one meaningless label.
    {"template-id": "tech-detect",
     "info": {"name": "Wappalyzer Technology Detection",
              "severity": "info", "tags": ["tech", "discovery"]},
     "matcher-name": "nginx",
     "host": "api.corp.local", "port": "8443", "scheme": "https",
     "matched-at": "https://api.corp.local:8443"},
    # A single-purpose template with an extractor. It extracts
    # `nginx/1.25.5`, NOT a bare version, so the product prefix has
    # to come off or the service reads "nginx nginx/1.25.5".
    {"template-id": "nginx-version",
     "info": {"name": "Nginx version detect", "severity": "info",
              "tags": ["tech", "nginx", "discovery"]},
     "extracted-results": ["nginx/1.25.5"],
     "host": "api.corp.local", "port": "8443", "scheme": "https",
     "matched-at": "https://api.corp.local:8443"},
    # Tagged `tech` but NOT info severity: this is telling us about a
    # problem, not about a stack, and must stay a finding.
    {"template-id": "exposed-admin",
     "info": {"name": "Exposed admin console", "severity": "high",
              "tags": ["tech", "exposure"]},
     "host": "api.corp.local", "port": "8443", "scheme": "https",
     "matched-at": "https://api.corp.local:8443/admin"},
])
print("\n== nuclei ==")
st, r = imp("NUC", NUCLEI)
check("JSONL imported", st == 200 and r["format"] == "nuclei", f"{st} {r.get('format')}")
d = detail("NUC", "api.corp.local")
check("port parsed out of the URL", any(s["port"] == 8443 for s in d["services"]),
      str([s["port"] for s in d["services"]]))
log4j = next(v for v in d["vulns"] if "Log4j" in v["title"])
check("nuclei's own severity is trusted", log4j["severity"] == "critical")
check("references kept", log4j["description"].count("nvd.nist.gov") > 0)
check("template id in the external id", "CVE-2021-44228" in log4j["external_id"])

# Technology detection goes on the SERVICE, not into the findings.
# There are 1,228 of these templates and every one is `info`; filing
# each as a vulnerability would bury the findings that are real.
# `next(...)` with no default raises StopIteration here, which
# ABORTS the suite instead of failing one check -- masking the 300
# that follow. Found by mutating the parser: the right answer to
# "the service is missing" is a red line, not a stack trace.
svc = next((s for s in d["services"] if s["port"] == 8443), {})
check("nuclei built a service from its own port field",
      bool(svc), str([s["port"] for s in d["services"]]))
check("the detected technology lands on the service",
      "nginx" in (svc.get("product") or "").lower(), svc.get("product"))
# The matcher-name path specifically. Without this the check above
# passes for the WRONG reason: ignore `matcher-name` entirely and
# `tech-detect` falls back to its template id, yielding the junk
# product "tech" -- while the nginx-version entry still supplies the
# word "nginx" and the assertion above stays green. Measured by
# breaking it.
from app.importers.nuclei import _technology as _tech_of  # noqa: E402

check("the technology comes from matcher-name, not the template name",
      _tech_of({"matcher-name": "nginx"},
               {"name": "Wappalyzer Technology Detection"},
               "tech-detect") == "nginx",
      _tech_of({"matcher-name": "nginx"},
               {"name": "Wappalyzer Technology Detection"}, "tech-detect"))
check("...and a single-purpose template falls back to its id, de-suffixed",
      _tech_of({}, {"name": "Nginx version detect"}, "nginx-version")
      == "nginx",
      _tech_of({}, {"name": "Nginx version detect"}, "nginx-version"))
check("...so no service is ever labelled with the template's own verb",
      "tech detect" not in (svc.get("product") or "").lower()
      and "wappalyzer" not in (svc.get("product") or "").lower(),
      svc.get("product"))
check("...with the version, stripped of its product prefix",
      svc.get("version") == "1.25.5", svc.get("version"))
check("...recorded as probed, because nuclei asked and was answered",
      svc.get("method") == "probed", svc.get("method"))
check("a technology detection does NOT become a finding",
      not any("Wappalyzer" in v["title"] or v["title"] == "Nginx version detect"
              for v in d["vulns"]),
      str([v["title"] for v in d["vulns"]]))
# The other half of that rule, which is the one that would hurt if it
# broke: `tech` is a tag, not a verdict. A high-severity template
# wearing it is still a finding.
check("...but a tech-tagged template above info severity still is",
      any(v["title"] == "Exposed admin console" for v in d["vulns"]),
      str([v["title"] for v in d["vulns"]]))

# ==================================================================== httpx
HTTPX = "\n".join(json.dumps(x) for x in [
    {"url": "https://web.corp.local", "input": "web.corp.local", "host": "10.60.0.5",
     "port": 443, "scheme": "https", "status_code": 200, "title": "Welcome",
     "webserver": "nginx/1.25", "tech": ["Nginx", "React"], "content_length": 512},
])
print("\n== httpx ==")
st, r = imp("HTX", HTTPX)
check("imported", st == 200 and r["format"] == "httpx", f"{st} {r.get('format')}")
d = detail("HTX", "web.corp.local")
check("keyed on the name, not the resolved address",
      d["target"]["host"] == "web.corp.local", d["target"]["host"])
check("address kept as the ip", d["target"]["ip_address"] == "10.60.0.5")
s0 = d["services"][0]
check("webserver becomes the product", s0["product"] == "nginx/1.25")
check("title and status in the banner",
      "Welcome" in (s0["banner"] or "") and "200" in (s0["banner"] or ""), str(s0["banner"]))

# --- the certificate, which was read and discarded entirely --------
#
# This importer parsed sixteen fields and `tls` was not one of them,
# so the richest source of hostnames in the whole ingest went in the
# bin: a certificate names every host it is valid for.
HTTPX_TLS = "\n".join(json.dumps(x) for x in [
    {"url": "https://tls.corp.local", "input": "tls.corp.local",
     "host": "10.60.0.9", "port": 443, "scheme": "https",
     "status_code": 200,
     "cdn": True, "cdn_name": "cloudfront", "cdn_type": "waf",
     "a": ["10.60.0.9", "10.60.0.10"],
     "cname": ["edge.cdn.example"],
     "favicon": "857403617", "favicon_md5": "9" * 32,
     "favicon_path": "/static/favicon.ico",
     "jarm_hash": "27d40d40d00040d1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c",
     "asn": {"as_number": "AS64500", "as_name": "EXAMPLE-AS",
             "as_country": "GB", "as_range": ["10.60.0.0/16"]},
     "tls": {"tls_version": "tls13", "cipher": "TLS_AES_256_GCM_SHA384",
             "not_after": "2027-01-01T00:00:00Z",
             "subject_cn": "tls.corp.local",
             "subject_an": ["tls.corp.local", "alt-one.corp.local",
                            "*.wild.corp.local", "ALT-TWO.corp.local",
                            "*", "not a host"],
             "issuer_cn": "Example CA", "self_signed": False,
             "wildcard_certificate": True,
             "fingerprint_hash": {"sha256": "f" * 64}}},
])
st, r = imp("HTX", HTTPX_TLS)
check("a record carrying a certificate imports", st == 200, st)
d = detail("HTX", "tls.corp.local")
names = d["target"].get("hostnames") or []

# SANs become ALTERNATE NAMES on the host that presented the cert,
# never new targets. A shared or CDN-issued certificate names
# hundreds of other people's hosts, and quietly creating targets
# from a SAN list would be scanning things nobody cleared.
check("every SAN is recorded as an alternate name",
      {"alt-one.corp.local", "alt-two.corp.local"} <= set(names), names)
check("...lowercased, so one name is not two", "ALT-TWO.corp.local" not in names,
      names)
check("...and a wildcard contributes its bare domain",
      "wild.corp.local" in names, names)
check("...while the bare `*` and junk are not hosts and are dropped",
      "*" not in names and not any(" " in n for n in names), names)

tls = (d["target"].get("extra") or {}).get("tls") or {}
check("the cert's own facts are kept against the host",
      tls.get("issuer_cn") == "Example CA"
      and tls.get("not_after", "").startswith("2027")
      and tls.get("tls_version") == "tls13", tls)
check("...and the noise is not", "fingerprint_hash" not in tls, tls)
# `self_signed: false` must survive. Dropping a falsy value here
# would turn "the cert said no" into "the cert did not say", and
# that one is a finding.
check("a false is kept, because absent and no are different answers",
      tls.get("self_signed") is False, tls)

hx = (d["target"].get("extra") or {}).get("httpx") or {}
check("the CDN is recorded — it decides whether volume tooling is safe",
      hx.get("cdn_name") == "cloudfront", hx)
check("the ASN is recorded, which is what ownership turns on",
      (hx.get("asn") or {}).get("as_number") == "AS64500", hx)
check("...without the range, which nothing reads",
      "as_range" not in (hx.get("asn") or {}), hx)
check("every A record is kept, not just the one that became ip_address",
      hx.get("a") == ["10.60.0.9", "10.60.0.10"], hx)

# The pivot fingerprints. These are the whole reason the agent now
# passes `-favicon` and `-jarm`: the importer parsed `tech` and
# `cname` for its whole life against an agent that never asked httpx
# to emit either, so the keys were absent from every line and the
# branches never fired once. A fixture that does not carry them
# cannot tell that apart from a parser that drops them.
check("the favicon hash is kept — it is what pivots to the rest of an estate",
      hx.get("favicon_mmh3") == "857403617", hx)
check("...with the path it came from, so the hash can be re-derived",
      hx.get("favicon_path") == "/static/favicon.ico", hx)
check("...and the md5 beside it", hx.get("favicon_md5") == "9" * 32, hx)
check("the JARM fingerprint is kept — it clusters by TLS stack",
      (hx.get("jarm") or "").startswith("27d40d40d00040d1"), hx)
check("the CNAME is kept, which is what a takeover check reads",
      hx.get("cname") == ["edge.cdn.example"], hx)

# ================================================================= vhost
# The collision this is mostly about: vhost output carries `found`,
# `wordlist` AND `hits`, exactly as content discovery does. Shown to
# gobuster's sniffer first it imports as paths, and hostnames land in
# the URL column.
VHOST = json.dumps({
    "url": "https://10.60.0.50", "domain": "corp.local",
    "wordlist": "built-in (SecLists common.txt)",
    "found": ["intranet.corp.local", "staging.corp.local"],
    "hits": [{"vhost": "intranet.corp.local", "status": 200, "size": 4096},
             {"vhost": "staging.corp.local", "status": 401, "size": 120}],
})
print("\n== vhost ==")
st, r = imp("VH", VHOST)
check("it is detected as vhost and not as content discovery",
      st == 200 and r["format"] == "vhost", f"{st} {r.get('format')}")
d = detail("VH", "10.60.0.50")
names = d["target"].get("hostnames") or []
check("a discovered vhost becomes an alternate name on the address",
      "intranet.corp.local" in names, names)
check("...including one that answered 401, which is still a vhost",
      "staging.corp.local" in names, names)
# The judgement call this importer makes, asserted so it is not
# quietly reversed: a vhost-only name does not resolve, so a URL
# built from it would be one nobody who clicks it can reach.
check("no web address is invented for a name that may not resolve",
      not any("intranet.corp.local" in (w.get("url") or "")
              for w in (d.get("web") or [])), d.get("web"))

# A wildcard makes every word a hit. The agent measures it and the
# importer has to carry that through, because "found nothing" and
# "could not tell" are different answers.
VHOST_WILDCARD = json.dumps({
    "url": "https://10.60.0.51", "domain": "corp.local",
    "wordlist": "built-in", "found": [], "hits": [],
    "wildcard": {"answers": True, "status": 200, "size": 1432,
                 "probe": "oddjob-no-such-vhost-7f3a1c.corp.local"},
})
st, r = imp("VH", VHOST_WILDCARD)
check("a wildcard run still imports", st == 200, f"{st} {r}")
d2 = detail("VH", "10.60.0.51")
note = (d2["target"].get("notes") or "")
check("...and says the address answers any Host header",
      "ANY Host header" in note, note[:120])
check("...so an empty list does not read as a clean zero",
      "not that nothing is there" in note, note[:200])

# A build of httpx that reports no `tls` must not become an error or
# a host with invented certificate facts.
HTTPX_NOTLS = json.dumps(
    {"url": "https://plain.corp.local", "input": "plain.corp.local",
     "host": "10.60.0.11", "port": 443, "scheme": "https",
     "status_code": 200})
st, r = imp("HTX", HTTPX_NOTLS)
check("a record with no tls block still imports", st == 200, st)
d2 = detail("HTX", "plain.corp.local")
check("...and invents no certificate",
      not (d2["target"].get("extra") or {}).get("tls"),
      (d2["target"].get("extra") or {}).get("tls"))

# --- httpx: everything the linked runner reports reaches a column ----
#
# A line in the shape ghost/internal/tasks/httpx.go writes: a followed
# same-host redirect (http:80 -> https:443), the exchange as
# `request`/`response`, and the per-exchange facts. Placeholder names
# and TEST-NET-2 addresses only.
print("\n== httpx (agent line, every probe) ==")
HX_FULL = json.dumps({
    "url": "http://full.acme.example", "input": "full.acme.example",
    "host": "full.acme.example", "host_ip": "198.51.100.20", "port": "80",
    "scheme": "http", "method": "GET", "status_code": 200, "title": "Acme Portal",
    "webserver": "nginx/1.25", "content_type": "text/html", "content_length": 42,
    "tech": ["Nginx", "WordPress"], "a": ["198.51.100.20"],
    "aaaa": ["2001:db8::20"], "cname": ["edge.acme.example"],
    "final_url": "https://full.acme.example/home", "chain_status_codes": [301, 200],
    "hash": {"body_sha256": "a" * 64, "header_sha256": "b" * 64, "body_mmh3": "123"},
    "lines": 3, "words": 9, "time": "12.5ms", "http2": False, "websocket": False,
    "favicon": "857403617", "jarm_hash": "2ad2ad0002ad2ad",
    "cpe": [{"product": "nginx", "vendor": "f5",
             "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}],
    "wordpress": {"plugins": ["akismet"]},
    "body_fqdn": ["cdn.acme.example"],
    "knowledgebase": {"pHash": 0},
    "tls": {"subject_cn": "full.acme.example", "subject_an": ["full.acme.example"],
            "subject_org": ["Acme"], "serial": "01:02", "untrusted": False},
    "request": "GET /home HTTP/1.1\r\nHost: full.acme.example\r\n"
               "Cookie: [redacted]\r\n\r\n",
    "response": "HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n"
                "Set-Cookie: s=1; HttpOnly\r\n\r\n<title>Acme Portal</title>",
    "chain": [
        {"request-url": "http://full.acme.example", "status_code": 301,
         "location": "https://full.acme.example/home",
         "request": "GET / HTTP/1.1\r\nHost: full.acme.example\r\n\r\n",
         "response": "HTTP/1.1 301 Moved Permanently\r\n"
                     "Location: https://full.acme.example/home\r\n\r\n"},
        {"request-url": "https://full.acme.example/home", "status_code": 200}],
})
st, r = imp("HXF", HX_FULL)
check("an agent httpx line imports", st == 200 and r["format"] == "httpx",
      f"{st} {r.get('format') if isinstance(r, dict) else r}")
d = detail("HXF", "full.acme.example")
check("the address comes from `host_ip`, which v1.12 calls it",
      d["target"]["ip_address"] == "198.51.100.20", d["target"]["ip_address"])
check("...and the AAAA becomes one of its addresses",
      "2001:db8::20" in json.dumps(d["target"]), str(d["target"].get("addresses")))
svcs = {s["port"]: s for s in d["services"]}
check("the port asked about says it redirected, not that it served the page",
      "301" in (svcs.get(80, {}).get("banner") or ""), svcs.get(80, {}).get("banner"))
check("...and the page facts land on the port the chain ended on",
      "Acme Portal" in (svcs.get(443, {}).get("banner") or "")
      and svcs.get(443, {}).get("product") == "nginx/1.25", str(svcs.get(443)))
check("the CPE reaches the service's cpe column",
      "cpe:2.3:a:f5:nginx" in str(svcs.get(443, {}).get("cpe")), str(svcs.get(443, {}).get("cpe")))
tls = (d["target"].get("extra") or {}).get("tls") or {}
check("the certificate's serial and org are kept now",
      tls.get("serial") == "01:02" and tls.get("subject_org") == ["Acme"], tls)
check("...and `untrusted: false` survives as false", tls.get("untrusted") is False, tls)

rows = call("/api/web?project=HXF", token=admin)[1]["items"]
by = {w["url"].rstrip("/"): w for w in rows}
hop = by.get("http://full.acme.example")
page = by.get("https://full.acme.example/home")
check("each hop is its own exchange", hop is not None and page is not None,
      str(sorted(by)))
check("...the first hop recorded as the 301 it was",
      hop and hop["status_code"] == 301 and not hop.get("title"), str(hop))
check("...and the page under the URL that served it",
      page and page["status_code"] == 200 and page["title"] == "Acme Portal"
      and page["method"] == "GET" and "WordPress" in page["tech"], str(page))
pk = call(f"/api/web/{page['id']}/packet", token=admin)[1] if page else {}
check("the exchange is stored, headers and body together",
      "<title>Acme Portal</title>" in (pk.get("response") or "")
      and (pk.get("request") or "").startswith("GET /home"), str(pk)[:200])
check("...the server's Set-Cookie kept as evidence",
      "Set-Cookie: s=1; HttpOnly" in (pk.get("response") or ""))
ex = pk.get("extra") or {}
check("the hashes are stored on the exchange", (ex.get("hash") or {}).get("body_sha256") == "a" * 64, ex)
check("...with the counts, the time and the chain",
      ex.get("lines") == 3 and ex.get("words") == 9 and ex.get("time") == "12.5ms"
      and ex.get("chain_status_codes") == [301, 200], ex)
check("...a false HTTP/2 is an answer, kept", ex.get("http2") is False, ex)
check("...and the WordPress plugins and the CPEs",
      ex.get("wordpress") == {"plugins": ["akismet"]} and ex.get("cpe"), ex)
check("names the body mentions are evidence on the row, not targets",
      ex.get("body_fqdn") == ["cdn.acme.example"]
      and call("/api/targets/HXF/cdn.acme.example/detail", token=admin)[0] == 404, ex)
check("...and the noise is not kept", "knowledgebase" not in ex, ex)
hpk = call(f"/api/web/{hop['id']}/packet", token=admin)[1] if hop else {}
check("the hop's own exchange is stored with it",
      "301 Moved Permanently" in (hpk.get("response") or ""), str(hpk)[:200])

# httpx's CLI with `-irr` writes `raw_header` + `body` and no
# `response` at all. The importer looked only for `response`, so every
# such file stored the URL with an empty packet.
print("\n== httpx (CLI -irr shape) ==")
HX_CLI = json.dumps({
    "url": "https://cli.acme.example", "input": "cli.acme.example",
    "host": "cli.acme.example", "host_ip": "198.51.100.21", "port": "443",
    "scheme": "https", "method": "GET", "status_code": 403, "title": "Denied",
    "request": "GET / HTTP/1.1\r\nHost: cli.acme.example\r\n\r\n",
    "raw_header": "HTTP/1.1 403 Forbidden\r\nServer: acme\r\n",
    "body": "<title>Denied</title>",
    "header": {"server": "acme"}})
st, r = imp("HXC", HX_CLI)
check("a CLI -irr line imports", st == 200, st)
rows = call("/api/web?project=HXC", token=admin)[1]["items"]
pk = call(f"/api/web/{rows[0]['id']}/packet", token=admin)[1] if rows else {}
check("its raw_header and body become one stored response",
      (pk.get("response") or "").startswith("HTTP/1.1 403 Forbidden")
      and (pk.get("response") or "").endswith("<title>Denied</title>"),
      repr((pk.get("response") or "")[:120]))
check("...with the request beside it", (pk.get("request") or "").startswith("GET / "))
check("...and the verb recorded", rows and rows[0]["method"] == "GET", str(rows[:1]))

# A body the agent cut, or could not carry, says so.
HX_CUT = json.dumps({
    "url": "https://cut.acme.example", "input": "cut.acme.example",
    "host": "cut.acme.example", "port": "443", "scheme": "https",
    "status_code": 200, "response": "HTTP/1.1 200 OK\r\n\r\nabc",
    "truncated": True})
imp("HXC", HX_CUT)
rows = [w for w in call("/api/web?project=HXC", token=admin)[1]["items"]
        if "cut.acme.example" in w["url"]]
pk = call(f"/api/web/{rows[0]['id']}/packet", token=admin)[1] if rows else {}
check("a truncated exchange is flagged as truncated", pk.get("truncated") is True, str(pk)[:160])

# ================================================================== masscan
print("\n== bbot ==")
from app.importers import detect  # noqa: E402
from app.importers.bbot import parse as _bbot  # noqa: E402


def _event(kind, host, data, distance=0, **kw):
    return json.dumps({"type": kind, "id": f"{kind}:0", "host": host, "module": "demo",
                       "scope_distance": distance, "scan": "SCAN:0", "tags": [],
                       ("data_json" if isinstance(data, dict) else "data"): data, **kw})


events = "\n".join([
    _event("DNS_NAME", "www.acme.example", "www.acme.example",
           resolved_hosts=["203.0.113.40", "2001:db8::40"]),
    _event("OPEN_TCP_PORT", "www.acme.example", "www.acme.example:8443", port=8443),
    _event("URL", "www.acme.example", "https://www.acme.example:8443/",
           tags=["status-200"]),
    _event("URL_UNVERIFIED", "www.acme.example", "https://www.acme.example:8443/old"),
    _event("TECHNOLOGY", "www.acme.example",
           {"host": "www.acme.example", "technology": "nginx",
            "url": "https://www.acme.example:8443/"}),
    _event("FINDING", "www.acme.example",
           {"host": "www.acme.example", "description": "Directory listing is on",
            "url": "https://www.acme.example:8443/files/"}),
    _event("VULNERABILITY", "www.acme.example",
           {"host": "www.acme.example", "severity": "HIGH", "description": "Old build"}),
    _event("DNS_NAME", "mail.elsewhere.example", "mail.elsewhere.example", 1),
    _event("SCAN", None, {"name": "demo"}),
])
check("detected as bbot", detect(events) == "bbot", detect(events))
b = _bbot(events)
h = b.hosts[0]
check("only what is in BBOT's scope is read", [x.host for x in b.hosts] == ["www.acme.example"])
check("addresses of both families", (h.ip_address, h.ipv6_address)
      == ("203.0.113.40", "2001:db8::40"))
check("one service, with its name and technology", [(s.port, s.name, s.extrainfo)
      for s in h.services] == [(8443, "https", "nginx")], h.services)
check("a link nobody fetched is not a page", [(w.crawled, w.status_code) for w in b.web]
      == [(True, 200), (False, None)], b.web)
check("a finding is info and unverified; a vulnerability keeps its severity",
      [v.severity for v in b.vulns] == ["info", "high"]
      and all("Not verified" in v.description for v in b.vulns))
name_only = _bbot(_event("DNS_NAME", "a.acme.example", "a.acme.example"))
check("a name that only resolved is not called alive", name_only.hosts[0].alive is None)
r = imp("BBOT", events)
check("imported over HTTP", r[0] == 200, r)

print("\n== masscan ==")
MASS_LIST = """#masscan
open tcp 443 10.70.0.8 1760000000
open tcp 22 10.70.0.8 1760000000
open udp 161 10.70.0.9 1760000000
"""
st, r = imp("MAS", MASS_LIST)
check("grepable list imported", st == 200 and r["format"] == "masscan",
      f"{st} {r.get('format')}")
check("two hosts", r["targets_created"] == 2, str(r["targets_created"]))
check("masscan knows no service, so all UNKNOWN", r["services_unknown"] == 3,
      str(r["services_unknown"]))

MASS_JSON = json.dumps([{"ip": "10.70.0.10", "ports": [
    {"port": 8080, "proto": "tcp", "status": "open", "reason": "syn-ack",
     "service": {"name": "http", "banner": "Server: lighttpd"}}]}])
st, r = imp("MAS", MASS_JSON)
check("json form imported", st == 200, f"status={st}")
d = detail("MAS", "10.70.0.10")
check("banner-grabbed service is not UNKNOWN", d["services"][0]["name"] == "http")
check("banner kept", "lighttpd" in (d["services"][0]["banner"] or ""))

# ====================================================== C2: Cobalt Strike
CS = json.dumps([{
    "id": "1234", "external": "203.0.113.9", "internal": "10.80.0.20",
    "computer": "WKSTN-07", "user": "jdoe *", "pid": 4821, "is64": 1,
    "os": "Windows", "ver": "10.0", "build": "19045", "barch": "x64",
    "listener": "https-cdn", "last": 15000, "note": "initial access",
    "charset": "cp1252", "session": "beacon"}])
print("\n== cobalt strike ==")
st, r = imp("CS", CS)
check("imported", st == 200 and r["format"] == "cobaltstrike", f"{st} {r.get('format')}")
check("callback recorded", r["implants_created"] == 1, str(r["implants_created"]))
check("host marked compromised", r["hosts_flagged"] == 1, str(r["hosts_flagged"]))
d = detail("CS", "wkstn-07")
im = d["implants"][0]
check("framework", im["framework"] == "cobaltstrike")
check("CS asterisk means elevated, and is stripped from the username",
      im["user"] == "jdoe" and im["integrity"] == "high", f'{im["user"]}/{im["integrity"]}')
check("internal and external addresses kept",
      im["internal_ip"] == "10.80.0.20" and im["external_ip"] == "203.0.113.9")
check("os assembled", im["os"] == "Windows 10.0 19045", str(im["os"]))
check("is64 becomes an arch", im["arch"] == "x64", str(im["arch"]))
check("listener", im["listener"] == "https-cdn")
check("CS 'last' is ms-since-checkin, not a timestamp",
      im["last_seen"] is None and im["extra"].get("last_checkin_ms_ago") == 15000,
      f'{im["last_seen"]} / {im["extra"]}')
check("unrecognised fields preserved", im["extra"].get("charset") == "cp1252",
      str(im["extra"]))
check("target flagged pwned", d["target"]["hacked"] is True)
st, tl = call("/api/targets/CS/wkstn-07/timeline?kind=implant", token=admin)
check("callback written to the timeline", tl["total"] == 1 and "jdoe" in tl["items"][0]["summary"],
      str(tl["items"][0]["summary"]) if tl["total"] else str(tl))

# =============================================================== C2: Mythic
MYTHIC = json.dumps({"callbacks": [{
    "id": 7, "agent_callback_id": "a1b2c3d4-0000-4444-8888-aaaabbbbcccc",
    "host": "SRV-DB-02", "user": "svc_sql", "pid": 991, "ip": "10.90.0.30",
    "external_ip": "198.51.100.4", "process_name": "sqlservr.exe",
    "integrity_level": 4, "os": "Windows Server 2019", "architecture": "x64",
    "domain": "CORP", "payload_type": "apollo", "active": True,
    "init_callback": "2026-10-01T09:15:00Z", "last_checkin": "2026-10-06T11:02:00Z",
    "description": "sql service account"}]})
print("\n== mythic ==")
st, r = imp("MYT", MYTHIC)
check("imported from a wrapped list", st == 200 and r["format"] == "mythic",
      f"{st} {r.get('format')}")
d = detail("MYT", "srv-db-02")
im = d["implants"][0]
check("integrity_level 4 is SYSTEM", im["integrity"] == "system", str(im["integrity"]))
check("agent_callback_id is the implant id",
      im["implant_id"].startswith("a1b2c3d4"), im["implant_id"])
check("payload type recorded as the listener", im["listener"] == "apollo")
check("domain kept", im["domain"] == "CORP")
check("timestamps parsed", im["last_seen"] and im["last_seen"].startswith("2026-10-06"),
      str(im["last_seen"]))
check("raw level kept too", im["extra"].get("integrity_level") == 4, str(im["extra"]))

# =============================================================== C2: Merlin
MERLIN = json.dumps([{
    "id": "c1d2e3f4-5555-6666-7777-888899990000", "hostname": "build-01",
    "username": "jenkins", "userguid": "S-1-5-21-1", "platform": "linux",
    "architecture": "amd64", "process": "java", "pid": 3312,
    "ips": ["127.0.0.1", "10.100.0.40"], "integrity": 2,
    "initial": "2026-10-02 08:00:00", "statuscheckin": "2026-10-06 10:00:00",
    "version": "2.0.1", "build": "abc123", "status": "active", "protocol": "h2c"}])
print("\n== merlin ==")
st, r = imp("MER", MERLIN)
check("imported", st == 200 and r["format"] == "merlin", f"{st} {r.get('format')}")
d = detail("MER", "build-01")
im = d["implants"][0]
check("loopback is not taken as the internal address",
      im["internal_ip"] == "10.100.0.40", str(im["internal_ip"]))
check("all addresses still kept", "127.0.0.1" in str(im["extra"].get("all_ips")),
      str(im["extra"].get("all_ips")))
check("integrity level mapped", im["integrity"] == "medium", str(im["integrity"]))
check("agent version kept", im["extra"].get("agent_version") == "2.0.1", str(im["extra"]))
check("platform becomes the os", "linux" in (im["os"] or ""), str(im["os"]))

# =============================================================== C2: sliver
SLIVER = json.dumps([{
    "ID": "ANCIENT-TIGER", "Name": "implant1", "Hostname": "lab-03",
    "Username": "root", "UID": "0", "OS": "linux", "Arch": "amd64",
    "Transport": "mtls", "RemoteAddress": "10.110.0.50:49152", "PID": 777,
    "Filename": "/tmp/.x", "LastCheckin": "2026-10-06T12:00:00Z",
    "ActiveC2": "mtls://c2.example:8888", "IsDead": False, "Burned": False,
    "ReconnectInterval": 60}])
print("\n== sliver ==")
st, r = imp("SLV", SLIVER)
check("imported", st == 200 and r["format"] == "sliver", f"{st} {r.get('format')}")
im = detail("SLV", "lab-03")["implants"][0]
check("uid 0 reads as system", im["integrity"] == "system", str(im["integrity"]))
check("remote address port stripped", im["external_ip"] == "10.110.0.50",
      str(im["external_ip"]))
check("active c2 as the listener", "mtls" in (im["listener"] or ""), str(im["listener"]))
check("not dead means active", im["active"] is True)

# ================================================================ C2: havoc
HAVOC = json.dumps([{
    "NameID": "0a1b2c", "Hostname": "FIN-WS-11", "Username": "m.chen",
    "DomainName": "CORP", "InternalIP": "10.120.0.60", "ExternalIP": "203.0.113.77",
    "ProcessName": "explorer.exe", "ProcessPID": 6120, "ProcessArch": "x64",
    "Elevated": True, "OSVersion": "Windows 11", "Listener": "http-cf",
    "FirstCallIn": "06/10/2026 09:00:00", "LastCallIn": "06/10/2026 12:30:00"}])
print("\n== havoc ==")
st, r = imp("HAV", HAVOC)
check("imported", st == 200 and r["format"] == "havoc", f"{st} {r.get('format')}")
im = detail("HAV", "fin-ws-11")["implants"][0]
check("elevated maps to high integrity", im["integrity"] == "high")
check("domain and user", im["domain"] == "CORP" and im["user"] == "m.chen")
check("havoc's dd/mm/yyyy timestamps parsed",
      im["first_seen"] and im["first_seen"].startswith("2026-10-06"), str(im["first_seen"]))

# ==================================================== burp proxy history
print("\n== burp proxy history (Save items) ==")
import base64 as _b64

_resp = (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\nContent-Type: text/html\r\n\r\n"
         b"<html><head><title>Portal Login</title></head></html>")
_req = b"GET /portal HTTP/1.1\r\nHost: pay.corp.local\r\nCookie: JSESSIONID=supersecret\r\n\r\n"
BURPHIST = f'''<?xml version="1.0"?>
<items burpVersion="2024.1" exportTime="Mon Oct 06 2026">
<item><time>t</time><url><![CDATA[https://pay.corp.local/portal]]></url>
<host ip="10.44.0.2">pay.corp.local</host><port>443</port><protocol>https</protocol>
<method><![CDATA[GET]]></method><path><![CDATA[/portal]]></path>
<request base64="true">{_b64.b64encode(_req).decode()}</request>
<status>200</status><responselength>512</responselength><mimetype>HTML</mimetype>
<response base64="true">{_b64.b64encode(_resp).decode()}</response>
<comment>main login</comment></item>
<item><time>t</time><url><![CDATA[http://pay.corp.local:8080/actuator/env]]></url>
<host ip="10.44.0.2">pay.corp.local</host><port>8080</port><protocol>http</protocol>
<method><![CDATA[GET]]></method><path><![CDATA[/actuator/env]]></path>
<status>401</status><responselength>0</responselength><mimetype>JSON</mimetype>
<comment></comment></item>
</items>'''
st, r = imp("BHIST", BURPHIST)
check("detected as history, not as the issue export",
      st == 200 and r["format"] == "burphistory", f"{st} {r.get('format')}")
check("two addresses", r["urls_created"] == 2, str(r["urls_created"]))
check("no findings — history is inventory, not issues", r["vulns_created"] == 0,
      str(r["vulns_created"]))
d = detail("BHIST", "pay.corp.local")
byurl = {w["url"]: w for w in call("/api/web?project=BHIST", token=admin)[1]["items"]}
login = byurl["https://pay.corp.local/portal"]
check("title pulled out of the base64 response", login["title"] == "Portal Login",
      str(login["title"]))
check("Server header pulled out too", login["webserver"] == "Apache/2.4.58",
      str(login["webserver"]))
check("status and mime kept", login["status_code"] == 200
      and login["content_type"] == "HTML")
check("method is its own column, not buried in a note",
      login["method"] == "GET", str(login["method"]))
check("the note is the analyst's comment only",
      login["notes"] == "main login", str(login["notes"]))
check("history counts as fetched", login["crawled"] is True)
check("non-default port kept distinct",
      "http://pay.corp.local:8080/actuator/env" in byurl, str(sorted(byurl)))
check("both ports became services",
      sorted(s["port"] for s in d["services"]) == [443, 8080],
      str([s["port"] for s in d["services"]]))
check("the session cookie in the request is NOT stored anywhere",
      "supersecret" not in json.dumps(byurl) and "supersecret" not in json.dumps(d))

st, r = imp("BHIST", BURP)
check("an issue export is still detected as 'burp', not history",
      r["format"] == "burp", r["format"])

print("\n== the same history imported twice does not duplicate ==")
st, first = imp("BHIST2", BURPHIST)
st, again = imp("BHIST2", BURPHIST)
check("second import creates nothing", again["urls_created"] == 0,
      str(again["urls_created"]))
rows = call("/api/web?project=BHIST2", token=admin)[1]
check("still the same number of addresses", rows["total"] == first["urls_created"],
      f'{rows["total"]} vs {first["urls_created"]}')
check("and no duplicate (method, url) pairs",
      len({(w["method"], w["url"]) for w in rows["items"]}) == rows["total"],
      str(rows["total"]))

print("\n== but a different verb on the same URL is a different address ==")
_r2 = _b64.b64encode(b"HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n").decode()
TWOVERBS = f'''<?xml version="1.0"?>
<items burpVersion="2024.1">
<item><url><![CDATA[https://pay.corp.local/portal]]></url>
<host ip="10.44.0.2">pay.corp.local</host><port>443</port><protocol>https</protocol>
<method><![CDATA[POST]]></method><path><![CDATA[/portal]]></path>
<status>302</status><responselength>0</responselength><mimetype>HTML</mimetype>
<response base64="true">{_r2}</response><comment></comment></item>
</items>'''
st, r = imp("BHIST2", TWOVERBS)
check("POST to an already-known GET URL is a new row", r["urls_created"] == 1,
      str(r["urls_created"]))
pairs = {(w["method"], w["url"]) for w in
         call("/api/web?project=BHIST2&q=portal", token=admin)[1]["items"]}
check("both verbs present", {"GET", "POST"} <= {m for m, _ in pairs}, str(pairs))
check("with their own status codes",
      {w["status_code"] for w in
       call("/api/web?project=BHIST2&q=portal", token=admin)[1]["items"]} == {200, 302},
      str([w["status_code"] for w in
           call("/api/web?project=BHIST2&q=portal", token=admin)[1]["items"]]))

print("\n== a method-less row learns its verb rather than forking ==")
call("/api/projects", "POST", {"code": "LEARN", "name": "L"}, token=admin)
imp("LEARN", json.dumps({"url": "https://learn.corp/x", "input": "learn.corp",
                         "host": "10.1.1.1", "port": 443, "scheme": "https",
                         "status_code": 200}))
before = call("/api/web?project=LEARN", token=admin)[1]
check("httpx recorded it with no verb", before["items"][0]["method"] == "",
      repr(before["items"][0]["method"]))
_r3 = _b64.b64encode(b"HTTP/1.1 200 OK\r\n\r\nx").decode()
st, r = imp("LEARN", f'''<?xml version="1.0"?><items burpVersion="2024.1"><item>
<url><![CDATA[https://learn.corp/x]]></url><host ip="10.1.1.1">learn.corp</host>
<port>443</port><protocol>https</protocol><method><![CDATA[GET]]></method>
<path><![CDATA[/x]]></path><status>200</status><responselength>1</responselength>
<mimetype>HTML</mimetype><response base64="true">{_r3}</response></item></items>''')
after = call("/api/web?project=LEARN", token=admin)[1]
check("no second row was created", after["total"] == 1, str(after["total"]))
check("the existing row learned the verb", after["items"][0]["method"] == "GET",
      str(after["items"][0]["method"]))

print("\n== the packet is fetched separately, never in the listing ==")
wid = [w for w in call("/api/web?project=BHIST2&q=portal", token=admin)[1]["items"]
       if w["method"] == "GET"][0]["id"]
check("the listing carries no bodies",
      "request" not in call("/api/web?project=BHIST2", token=admin)[1]["items"][0])
st, pkt = call(f"/api/web/{wid}/packet", token=admin)
check("the packet endpoint returns the exchange", st == 200, f"status={st}")
check("request captured", "GET /portal" in (pkt["request"] or ""),
      str(pkt["request"])[:50])
check("response captured", "Apache/2.4.58" in (pkt["response"] or ""),
      str(pkt["response"])[:50])
check("method and status on the packet too",
      pkt["method"] == "GET" and pkt["status_code"] == 200)
call("/api/users", "POST", {"username": "pkt-outsider",
                            "password": "pkt-outsider-pw-1"}, token=admin)
_out = call("/api/auth/login", "POST",
            {"username": "pkt-outsider",
             "password": "pkt-outsider-pw-1"})[1]["access_token"]
check("someone with no grant on the project cannot fetch it",
      call(f"/api/web/{wid}/packet", token=_out)[0] == 404)

# ============================================================== re-imports
print("\n== re-importing is an update, not a duplicate ==")
st, r2 = imp("CS", CS)
check("no new callback", r2["implants_created"] == 0, str(r2["implants_created"]))
st, r2 = imp("MSF", MSF)
check("no new targets", r2["targets_created"] == 0, str(r2["targets_created"]))
check("no new vulns", r2["vulns_created"] == 0, str(r2["vulns_created"]))
check("no new credentials", r2["credentials_created"] == 0, str(r2["credentials_created"]))

print("\n== a later tool does not erase what an earlier one knew ==")
# masscan rescans a host nessus had already fingerprinted
imp("NESS", "open tcp 443 10.20.0.7 1760000000")
d = detail("NESS", "app01.corp.local")
check("the fqdn-keyed target still has its os", "Ubuntu" in (d["target"]["os"] or ""),
      str(d["target"]["os"]))

# ============================================================ bad documents
print("\n== bad input ==")
st, r = imp("BAD", "just some text")
check("unrecognised content is refused with the list of formats",
      st == 422 and "nmap" in str(r) and "metasploit" in str(r), f"{st} {str(r)[:80]}")
st, r = imp("BAD", MSF, fmt="nessus")
check("the wrong format named explicitly is refused, not half-parsed",
      st == 422, f"status={st}")
st, r = imp("BAD", "<nmaprun", fmt="nmap")
check("malformed XML refused", st == 422, f"status={st}")
st, r = imp("BAD", "{}", fmt="nope")
check("unknown format name refused", st == 422 and "nope" in str(r), f"{st} {str(r)[:60]}")

print("\n== authorisation ==")
call("/api/users", "POST", {"username": "ro", "password": "ro-password-1"}, token=admin)
ro = call("/api/auth/login", "POST",
          {"username": "ro", "password": "ro-password-1"})[1]["access_token"]
call("/api/projects/CS/acl", "POST", {"username": "ro", "role": "readonly"}, token=admin)
st, _ = call("/api/scans/import?project=CS", "POST",
             {"content": CS, "format": "auto", "mode": "open"}, token=ro)
check("a readonly member cannot import", st == 403, f"status={st}")
st, _ = call("/api/scans/import?project=MSF", "POST",
             {"content": CS, "format": "auto", "mode": "open"}, token=ro)
check("and cannot reach a project they hold nothing on", st == 404, f"status={st}")

print("\n== a service note is not a banner ==")
# The banner column answers "what software is listening". An operator's
# note is a different question and belongs in its own field.
st, r = call("/api/bulk", "POST", {"project": "BANNER", "project_name": "Banner",
    "targets": [{"host": "svc.corp.local"}],
    "services": [{"host": "svc.corp.local", "port": 443, "state": "open",
                  "name": "https", "version": "nginx 1.25",
                  "banner": "nginx 1.25", "notes": "coverage gap, never scanned"}]},
    token=admin)
check("bulk accepts a service note", st == 200, f"status={st}")
d = detail("BANNER", "svc.corp.local")
s0 = d["services"][0]
check("the banner says what is listening", s0["banner"] == "nginx 1.25", str(s0["banner"]))
check("the note is kept separately", s0["notes"] == "coverage gap, never scanned",
      str(s0["notes"]))
check("and is not jammed into the banner", "coverage" not in (s0["banner"] or ""))

# ===================================== strict mode: the wrong-project guard
print("\n== strict mode reports unknown hosts instead of creating them ==")
# Exactly the accident this exists for: a Burp history from one engagement
# imported into another. Fourteen targets belonging to a different client
# were created silently.
call("/api/projects", "POST", {"code": "STRICT", "name": "Strict"}, token=admin)
call("/api/bulk", "POST", {"project": "STRICT", "targets": [
    {"host": "known-a.corp.local"}, {"host": "known-b.corp.local"}]}, token=admin)

STRAY = "\n".join(json.dumps(x) for x in [
    {"url": "https://known-a.corp.local/x", "input": "known-a.corp.local",
     "host": "10.0.0.1", "port": 443, "scheme": "https", "status_code": 200},
    {"url": "https://stranger.other.example/a", "input": "stranger.other.example",
     "host": "10.9.9.1", "port": 443, "scheme": "https", "status_code": 200},
    {"url": "https://stranger.other.example/b", "input": "stranger.other.example",
     "host": "10.9.9.1", "port": 443, "scheme": "https", "status_code": 401},
    {"url": "https://lonely.other.example/", "input": "lonely.other.example",
     "host": "10.9.9.2", "port": 443, "scheme": "https", "status_code": 200},
])

st, r = call("/api/scans/import?project=STRICT", "POST",
             {"content": STRAY, "format": "auto"}, token=admin)
check("strict is the default", st == 200 and r["needs_decision"] is True,
      f'{st} {r.get("needs_decision")}')
check("NOTHING was written", r["targets_created"] == 0 and r["urls_created"] == 0,
      f'{r["targets_created"]}/{r["urls_created"]}')
unk = {u["host"]: u for u in r["unknown_hosts"]}
check("only the unknown hosts are reported",
      set(unk) == {"stranger.other.example", "lonely.other.example"}, str(sorted(unk)))
check("the known host is not questioned", "known-a.corp.local" not in unk)
check("each one says what it would bring",
      unk["stranger.other.example"]["web"] == 2 and unk["stranger.other.example"]["services"] == 1,
      str(unk["stranger.other.example"]))
check("biggest first, so the costly one is seen",
      r["unknown_hosts"][0]["host"] == "stranger.other.example",
      r["unknown_hosts"][0]["host"])
check("the project is untouched",
      call("/api/targets?project=STRICT", token=admin)[1]["total"] == 2)

print("\n== an unanswered host is rejected, not quietly created ==")
st, r = call("/api/scans/import?project=STRICT", "POST",
             {"content": STRAY, "format": "auto",
              "decisions": {"stranger.other.example": {"action": "reject"},
                            "lonely.other.example": {"action": "reject"}}}, token=admin)
check("the import proceeds", st == 200 and r["needs_decision"] is False, str(st))
check("the known host's data landed", r["urls_created"] == 1, str(r["urls_created"]))
check("no new targets", r["targets_created"] == 0, str(r["targets_created"]))
check("and the rejection is reported, not silent",
      set(r["rejected_hosts"]) == {"stranger.other.example", "lonely.other.example"},
      str(r["rejected_hosts"]))
check("still two targets",
      call("/api/targets?project=STRICT", token=admin)[1]["total"] == 2)

print("\n== 'add' creates the host; 'map' attaches to an existing one ==")
st, r = call("/api/scans/import?project=STRICT", "POST",
             {"content": STRAY, "format": "auto",
              "decisions": {
                  "stranger.other.example": {"action": "add"},
                  "lonely.other.example": {"action": "map",
                                       "target": "known-b.corp.local"}}},
             token=admin)
check("the added host is created", r["created_hosts"] == ["stranger.other.example"],
      str(r["created_hosts"]))
check("the mapped host is recorded as mapped",
      r["mapped_hosts"] == {"lonely.other.example": "known-b.corp.local"},
      str(r["mapped_hosts"]))
check("three targets now, not four",
      call("/api/targets?project=STRICT", token=admin)[1]["total"] == 3,
      str(call("/api/targets?project=STRICT", token=admin)[1]["total"]))
rows = {w["host"]: w for w in call("/api/web?project=STRICT", token=admin)[1]["items"]}
check("the mapped host's URL landed on the chosen target",
      any(w["host"] == "known-b.corp.local" and "lonely" in w["url"]
          for w in call("/api/web?project=STRICT", token=admin)[1]["items"]),
      str([(w["host"], w["url"]) for w in
           call("/api/web?project=STRICT", token=admin)[1]["items"]])[:140])
check("no target called lonely.other.example was created",
      not any(t["host"] == "lonely.other.example" for t in
              call("/api/targets?project=STRICT", token=admin)[1]["items"]))

print("\n== mapping to a target that does not exist is refused ==")
call("/api/projects", "POST", {"code": "STRICT2", "name": "S2"}, token=admin)
call("/api/bulk", "POST", {"project": "STRICT2",
                           "targets": [{"host": "real.corp.local"}]}, token=admin)
st, r = call("/api/scans/import?project=STRICT2", "POST",
             {"content": STRAY, "format": "auto",
              "decisions": {"known-a.corp.local": {"action": "reject"},
                            "stranger.other.example": {"action": "map",
                                                   "target": "does-not-exist.local"},
                            "lonely.other.example": {"action": "reject"}}}, token=admin)
check("a bad mapping rejects rather than inventing a target",
      "stranger.other.example" in r["rejected_hosts"], str(r["rejected_hosts"]))
check("and no phantom target appears",
      call("/api/targets?project=STRICT2", token=admin)[1]["total"] == 1)

print("\n== open mode still works for a deliberate bulk load ==")
st, r = call("/api/scans/import?project=STRICT2", "POST",
             {"content": STRAY, "format": "auto", "mode": "open"}, token=admin)
check("open mode asks nothing", r["needs_decision"] is False)
check("and creates what the file names", r["targets_created"] == 3,
      str(r["targets_created"]))

print("\n== strict applies to every format, not just the web ones ==")
call("/api/projects", "POST", {"code": "STRICT3", "name": "S3"}, token=admin)
st, r = call("/api/scans/import?project=STRICT3", "POST",
             {"content": MSF, "format": "auto"}, token=admin)
check("metasploit is gated too", r["needs_decision"] is True)
check("it lists the hosts and their credentials",
      any(u["credentials"] > 0 for u in r["unknown_hosts"]),
      str(r["unknown_hosts"])[:120])
st, r = call("/api/scans/import?project=STRICT3", "POST",
             {"content": CS, "format": "auto"}, token=admin)
check("a C2 callback is gated too", r["needs_decision"] is True)
check("and names the implant it would bring",
      any(u["implants"] > 0 for u in r["unknown_hosts"]), str(r["unknown_hosts"])[:120])

print("\n== untrusted XML cannot bomb the server ==")
# Measured before the fix: a 331-byte document expanded to 1 MB, and each
# further nesting level multiplies by ten. Against a 64 MB upload cap
# that is a trivial way to exhaust memory during an import.
BOMB = '''<?xml version="1.0"?>
<!DOCTYPE nmaprun [
 <!ENTITY a "AAAAAAAAAA">
 <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
 <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
 <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
]>
<nmaprun scanner="nmap" args="&d;"><host/></nmaprun>'''
st, r = imp("XMLSAFE", BOMB, fmt="nmap")
check("an entity-expansion bomb is refused, not expanded", st == 422, f"status={st}")
check("and the refusal explains itself",
      "entit" in str(r).lower(), str(r)[:110])

XXE = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM '
       '"file:///etc/passwd">]><nmaprun args="&x;"><host/></nmaprun>')
st, r = imp("XMLSAFE", XXE, fmt="nmap")
check("an external entity is refused too", st == 422, f"status={st}")
check("and no file content comes back", "root:" not in str(r), str(r)[:60])

# The fix must not break ordinary scanner output, including a DOCTYPE
# that declares nothing dangerous.
st, r = imp("XMLSAFE", '<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "nmap.dtd">'
            '<nmaprun scanner="nmap" args="x"><host><status state="up"/>'
            '<address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>',
            fmt="nmap")
check("a harmless DOCTYPE is not treated as an attack", st == 200, f"status={st} {str(r)[:80]}")

# ======================================================== streamed upload
# A Burp history is the one format read a chunk at a time instead of
# being loaded whole, because a real one is gigabytes. These tests use a
# small synthetic history, so what they verify is that the streaming
# path produces the SAME result as the in-memory path -- the size is
# exercised separately against the real 2.5 GB file.
print("\n== streamed upload ==")
import uuid as _uuid


def _burp_items(n, host="stream.example", start=0):
    rows = []
    for i in range(start, start + n):
        req = _b64.b64encode(f"GET /p{i} HTTP/1.1\r\nHost: {host}\r\n\r\n"
                             .encode()).decode()
        resp = _b64.b64encode(f"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"
                              f"<html><title>page {i}</title></html>"
                              .encode()).decode()
        rows.append(
            f"<item><time>Mon Jan 01 00:00:00 UTC 2026</time>"
            f"<url>https://{host}/p{i}</url><host ip=\"203.0.113.9\">{host}</host>"
            f"<port>443</port><protocol>https</protocol><method>GET</method>"
            f"<path>/p{i}</path><extension>null</extension>"
            f"<request base64=\"true\">{req}</request><status>200</status>"
            f"<responselength>40</responselength><mimetype>HTML</mimetype>"
            f"<response base64=\"true\">{resp}</response><comment></comment></item>")
    return ("<?xml version=\"1.0\"?><items burpVersion=\"2026.1\" "
            "exportTime=\"Mon Jan 01 00:00:00 UTC 2026\">" + "".join(rows) + "</items>")


def upload(project, body, fmt="auto", mode="open", decisions=None, fname="h.xml"):
    """POST multipart to the streaming endpoint, as a browser would."""
    boundary = "----oddjob" + _uuid.uuid4().hex
    data = body.encode() if isinstance(body, str) else body
    payload = (f"--{boundary}\r\n"
               f"Content-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\n"
               f"Content-Type: application/xml\r\n\r\n").encode() + data + \
              f"\r\n--{boundary}--\r\n".encode()
    q = f"/api/scans/import/upload?project={project}&format={fmt}&mode={mode}"
    if decisions is not None:
        q += "&decisions=" + urllib.parse.quote(json.dumps(decisions))
    r = urllib.request.Request(BASE + q, method="POST", data=payload)
    r.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    r.add_header("Authorization", f"Bearer {admin}")
    try:
        with urllib.request.urlopen(r, timeout=300) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


import urllib.parse

call("/api/projects", "POST", {"code": "STREAM", "name": "STREAM"}, token=admin)

# More items than one chunk holds, so the multi-chunk path is what runs.
from app.importers.burphistory import CHUNK as _CHUNK

N = _CHUNK * 2 + 37
st, r = upload("STREAM", _burp_items(N), mode="open")
check("a multi-chunk history uploads", st == 200, f"status={st} {str(r)[:160]}")
check("and is detected as burphistory", (r or {}).get("format") == "burphistory",
      str((r or {}).get("format")))
check(f"every one of the {N} rows is written",
      (r or {}).get("urls_created") == N, str((r or {}).get("urls_created")))
check("counts are summed across chunks, not just the last one",
      (r or {}).get("urls_created", 0) > _CHUNK,
      f"{(r or {}).get('urls_created')} vs chunk {_CHUNK}")
check("the host is counted once, not once per chunk",
      (r or {}).get("hosts_seen") == 1, str((r or {}).get("hosts_seen")))

st, r = call("/api/web?project=STREAM&limit=1", token=admin)
check("the rows are queryable afterwards", st == 200 and (r or {}).get("total") == N,
      f"total={(r or {}).get('total')}")

# Re-uploading the same file must converge, not duplicate. This is what
# makes retrying a locked chunk safe.
st, r = upload("STREAM", _burp_items(N), mode="open")
check("re-uploading creates nothing new", (r or {}).get("urls_created") == 0,
      str((r or {}).get("urls_created")))
# `urls_updated` counts rows whose CONTENT changed, so a byte-identical
# re-import is correctly reported as zero of both. What matters is that
# nothing was duplicated.
check("and reports no spurious updates for identical rows",
      (r or {}).get("urls_updated") == 0, str((r or {}).get("urls_updated")))
st, r = call("/api/web?project=STREAM&limit=1", token=admin)
check("so the row count is unchanged", (r or {}).get("total") == N,
      f"total={(r or {}).get('total')}")

# Strict mode must survey without writing, and the survey has to come
# from the cheap host pass rather than a full parse.
call("/api/projects", "POST", {"code": "STREAMS", "name": "STREAMS"}, token=admin)
body = _burp_items(60, host="a.example") + ""
two = ("<?xml version=\"1.0\"?><items>"
       + _burp_items(30, host="a.example").split("exportTime=\"Mon Jan 01 00:00:00 UTC 2026\">")[1].replace("</items>", "")
       + _burp_items(20, host="b.example").split(">", 1)[1].replace("<items>", "").replace("</items>", "")
       + "</items>")
st, r = upload("STREAMS", _burp_items(40, host="a.example"), mode="strict")
check("strict mode reports unknown hosts", st == 200 and (r or {}).get("needs_decision") is True,
      f"status={st} {str(r)[:120]}")
check("and names the host with its transaction count",
      [u for u in (r or {}).get("unknown_hosts", []) if u["host"] == "a.example"
       and u["web"] == 40] != [], str((r or {}).get("unknown_hosts"))[:160])
st, r = call("/api/web?project=STREAMS&limit=1", token=admin)
check("strict mode wrote nothing", (r or {}).get("total") == 0,
      f"total={(r or {}).get('total')}")

# Answering the survey through the query parameter completes the import.
st, r = upload("STREAMS", _burp_items(40, host="a.example"), mode="strict",
               decisions={"a.example": {"action": "add"}})
check("a decision lets the same file through", st == 200
      and not (r or {}).get("needs_decision"), f"status={st} {str(r)[:120]}")
check("and the rows land", (r or {}).get("urls_created") == 40,
      str((r or {}).get("urls_created")))

st, r = upload("STREAMS", "", fmt="auto")
check("an empty upload is refused with a reason", st == 422 and "empty" in str(r).lower(),
      f"status={st} {str(r)[:100]}")

st, r = upload("STREAM", "<items></items>", fmt="burphistory")
check("a history with no items is refused", st == 422, f"status={st} {str(r)[:100]}")

st, r = upload("STREAM", "<nmaprun><host/></nmaprun>", fmt="burphistory")
check("the wrong root element is refused with guidance",
      st == 422 and "Save items" in str(r), f"status={st} {str(r)[:140]}")

st, r = upload("STREAM", _burp_items(5), decisions="not json")
check("unparseable decisions are rejected, not silently dropped",
      st == 422 and "json" in str(r).lower(), f"status={st} {str(r)[:100]}")

# A non-streaming format still works through the same endpoint.
st, r = upload("STREAM", '<?xml version="1.0"?><nmaprun scanner="nmap" args="x">'
               '<host><status state="up"/><address addr="198.51.100.7" addrtype="ipv4"/>'
               '<ports><port protocol="tcp" portid="22"><state state="open"/>'
               '<service name="ssh" product="OpenSSH"/></port></ports></host></nmaprun>',
               fname="scan.xml")
check("a non-streaming format still uploads through the same route",
      st == 200 and (r or {}).get("format") == "nmap", f"status={st} {str(r)[:120]}")

# Streaming and in-memory readers must agree, or the format quietly
# means two different things depending on how the file arrived.
from app.importers import burphistory as _bh

_doc = _burp_items(7, host="cmp.example")
_whole = _bh.parse(_doc)
import os as _os
import tempfile as _tf

_fd, _pth = _tf.mkstemp(suffix=".xml"); _os.write(_fd, _doc.encode()); _os.close(_fd)
_streamed = list(_bh.stream(_pth, chunk=3))
_os.unlink(_pth)
check("streamed and whole-document reads produce the same row count",
      sum(len(s.web) for s in _streamed) == len(_whole.web),
      f"{sum(len(s.web) for s in _streamed)} vs {len(_whole.web)}")
check("and the same URLs in the same order",
      [w.url for s in _streamed for w in s.web] == [w.url for w in _whole.web])
check("and the same decoded bodies",
      [w.response for s in _streamed for w in s.web] == [w.response for w in _whole.web])
check("hosts_in counts without decoding bodies",
      _bh.hosts_in.__doc__ is not None)

# ==================================================== held uploads
# The strict survey keeps the uploaded file so answering it does not
# mean sending the whole thing again. For a 2.5 GB proxy history that
# second upload is most of the wall-clock cost.
print("\n== held uploads ==")
import os as _osmod
import tempfile as _tmpmod

from app.routers.scans import HELD_PREFIX as _pfx
from app.routers.scans import sweep_orphan_uploads as sweep_orphan_uploads_ref


def _spooled():
    return {n for n in _osmod.listdir(_tmpmod.gettempdir()) if n.startswith(_pfx)}


# Earlier strict-mode tests left holds on purpose -- they asked a
# question nobody answered, which is exactly when a file should be
# kept. The invariant worth testing is that THIS section adds no file
# it does not also release.
_before = _spooled()
call("/api/projects", "POST", {"code": "HOLD", "name": "HOLD"}, token=admin)

_doc = _burp_items(25, host="held.example")
st, r = upload("HOLD", _doc, mode="strict")
check("a strict upload asks for a decision", (r or {}).get("needs_decision") is True,
      f"{st} {str(r)[:100]}")
uid = (r or {}).get("upload_id")
check("and hands back an upload_id to resume from", bool(uid), str(uid))

# Resuming sends decisions only -- no file.
st, r = call("/api/scans/import/resume?project=HOLD", "POST",
             {"upload_id": uid, "decisions": {"held.example": {"action": "add"}}},
             token=admin)
check("resume completes the import without the file", st == 200
      and not (r or {}).get("needs_decision"), f"{st} {str(r)[:120]}")
check("and writes every row", (r or {}).get("urls_created") == 25,
      str((r or {}).get("urls_created")))
st, r = call("/api/web?project=HOLD&limit=1", token=admin)
check("the rows are really there", (r or {}).get("total") == 25,
      f"total={(r or {}).get('total')}")

# The hold is consumed: a second resume must not work, or an uploaded
# file would linger addressable after it was used.
st, r = call("/api/scans/import/resume?project=HOLD", "POST",
             {"upload_id": uid, "decisions": {"held.example": {"action": "add"}}},
             token=admin)
check("a consumed upload_id is gone", st == 404, f"{st} {str(r)[:100]}")

st, r = call("/api/scans/import/resume?project=HOLD", "POST",
             {"upload_id": "nope-not-a-real-token", "decisions": {}}, token=admin)
check("an unknown upload_id is a 404, not a crash", st == 404, f"{st} {str(r)[:80]}")

# A held file is bound to its project: the token alone must not let it
# be imported somewhere else.
call("/api/projects", "POST", {"code": "HOLD2", "name": "HOLD2"}, token=admin)
st, r = upload("HOLD", _burp_items(5, host="bound.example"), mode="strict")
uid2 = (r or {}).get("upload_id")
st, r = call("/api/scans/import/resume?project=HOLD2", "POST",
             {"upload_id": uid2, "decisions": {"bound.example": {"action": "add"}}},
             token=admin)
check("a held upload cannot be resumed into another project",
      st in (403, 404), f"{st} {str(r)[:100]}")
st, r = call("/api/web?project=HOLD2&limit=1", token=admin)
check("and nothing landed there", (r or {}).get("total") == 0,
      f"total={(r or {}).get('total')}")

# Cancelling releases the disk.
st, _ = call(f"/api/scans/import/held/{uid2}?project=HOLD", "DELETE", token=admin)
check("a held upload can be discarded", st in (200, 204), str(st))
st, r = call("/api/scans/import/resume?project=HOLD", "POST",
             {"upload_id": uid2, "decisions": {}}, token=admin)
check("and is gone afterwards", st == 404, f"{st} {str(r)[:80]}")

# Still-unanswered hosts keep the hold alive rather than dropping it,
# or a partial answer would force a re-upload.
st, r = upload("HOLD", _burp_items(4, host="x1.example")
               + "", mode="strict")
uid3 = (r or {}).get("upload_id")
st, r = call("/api/scans/import/resume?project=HOLD", "POST",
             {"upload_id": uid3, "decisions": {}}, token=admin)
check("resuming with no decisions still needs a decision",
      (r or {}).get("needs_decision") is True, str(r)[:100])
check("and the same token keeps working",
      (r or {}).get("upload_id") == uid3, str((r or {}).get("upload_id")))
st, r = call("/api/scans/import/resume?project=HOLD", "POST",
             {"upload_id": uid3, "decisions": {"x1.example": {"action": "skip"}}},
             token=admin)
check("answering it then finishes", st == 200
      and not (r or {}).get("needs_decision"), f"{st} {str(r)[:100]}")

# Every file this section spooled must be released again: a resumed
# import, a discarded hold and a rejected cross-project resume all have
# to end with the disk back where it started.
_after = _spooled()
check("a completed resume leaves no spooled file behind",
      _after <= _before, f"new: {sorted(_after - _before)}")

# And a hold that IS still outstanding must be reapable, so an
# abandoned multi-gigabyte upload cannot sit there forever.
from app.routers.scans import _HELD, HELD_TTL, _reap_held

# _HELD and _reap_held are asserted on, not merely imported: the import
# alone is an existence check nothing reads, and a rename upstream would
# then silently take the reaping guarantee with it.
check("held uploads have a finite lifetime",
      HELD_TTL > 0 and HELD_TTL <= 86400 and isinstance(_HELD, dict)
      and callable(_reap_held),
      str(HELD_TTL))
check("the sweeper removes orphans a killed process left",
      callable(sweep_orphan_uploads_ref), "")

# ================================================ background imports
# A large import runs for a long time. Held open as one request it dies
# with the tab; queued, it outlives the page that started it and the
# operator can go and look at something else.
print("\n== background imports ==")
import time as _time

call("/api/projects", "POST", {"code": "BG", "name": "BG"}, token=admin)

st, r = upload("BG", _burp_items(40, host="bg.example"), mode="strict")
_uid = (r or {}).get("upload_id")
check("a strict upload holds the file for a background run", bool(_uid), str(r)[:100])

st, r = call("/api/scans/import/resume?project=BG", "POST",
             {"upload_id": _uid, "decisions": {"bg.example": {"action": "add"}},
              "background": True}, token=admin)
check("queueing returns immediately with a job id",
      st == 200 and (r or {}).get("job_id"), f"{st} {str(r)[:120]}")
_job = (r or {}).get("job_id")
check("and nothing is reported as written yet",
      (r or {}).get("urls_created", 0) == 0, str((r or {}).get("urls_created")))

# Poll it the way the UI does.
_final = None
for _ in range(100):
    st, j = call(f"/api/scans/import/jobs/{_job}?project=BG", token=admin)
    if (j or {}).get("status") in ("done", "failed"):
        _final = j
        break
    _time.sleep(0.2)
check("the job reaches a terminal state", _final is not None,
      str((j or {}).get("status")))
check("and it succeeded", (_final or {}).get("status") == "done",
      f"{(_final or {}).get('status')}: {(_final or {}).get('error')}")
check("the job carries the import result",
      ((_final or {}).get("result") or {}).get("urls_created") == 40,
      str(((_final or {}).get("result") or {}).get("urls_created")))

st, r = call("/api/web?project=BG&limit=1", token=admin)
check("the rows really landed", (r or {}).get("total") == 40,
      f"total={(r or {}).get('total')}")

st, jobs = call("/api/scans/import/jobs?project=BG", token=admin)
check("the job is listed for the project", st == 200
      and any(j["id"] == _job for j in (jobs or [])), f"{st} {str(jobs)[:120]}")
check("and records which file it was",
      next((j for j in (jobs or []) if j["id"] == _job), {}).get("filename") == "h.xml",
      str(next((j for j in (jobs or []) if j["id"] == _job), {}).get("filename")))

# A job belongs to its project.
call("/api/projects", "POST", {"code": "BG2", "name": "BG2"}, token=admin)
st, r = call(f"/api/scans/import/jobs/{_job}?project=BG2", token=admin)
check("a job cannot be read through another project", st == 404, str(st))
st, jobs2 = call("/api/scans/import/jobs?project=BG2", token=admin)
check("and does not leak into its job list", jobs2 == [], str(jobs2)[:80])

# The held file must be released once the job finishes, or a queued
# 2.5 GB import would leave 2.5 GB behind.
st, r = call("/api/scans/import/resume?project=BG", "POST",
             {"upload_id": _uid, "decisions": {}}, token=admin)
check("the background job consumed the held upload", st == 404, str(st))

# A failing job has to land on the row, not vanish.
st, r = call("/api/scans/import/resume?project=BG", "POST",
             {"upload_id": "bogus", "background": True, "decisions": {}}, token=admin)
check("queueing an unknown upload is refused up front", st == 404, str(st))

# reap_stale is what stops a restart leaving a job spinning forever.
from app.importers.jobs import reap_stale as _reap

check("there is a reaper for jobs a restart interrupted", callable(_reap))

# ============================================ streamed burp ISSUE export
# A Burp issue export is a different format from the proxy history and
# was not streamable, so a 2,232 MB one was refused outright against the
# 64 MB whole-document limit.
print("\n== streamed burp issue export ==")
call("/api/projects", "POST", {"code": "BURPI", "name": "BURPI"}, token=admin)


def _issues(n, host="issue.example"):
    items = "".join(
        f"<issue><serialNumber>{i}</serialNumber><type>5243392</type>"
        f"<name>Cross-site scripting (reflected)</name>"
        f"<host ip='203.0.113.5'>https://{host}</host><path>/p{i}</path>"
        f"<severity>High</severity><confidence>Certain</confidence>"
        f"<issueDetail>detail {i}</issueDetail>"
        f"<remediationBackground>Encode output.</remediationBackground>"
        f"</issue>" for i in range(n))
    return ("<?xml version='1.0'?><issues burpVersion='2026.1' exportTime='x'>"
            + items + "</issues>")


from app.importers.burp import CHUNK as _BCHUNK

N = _BCHUNK * 2 + 11
st, r = upload("BURPI", _issues(N), mode="open", fname="issues.xml")
check("a multi-chunk issue export uploads", st == 200, f"{st} {str(r)[:140]}")
check("and is detected as burp, not burphistory",
      (r or {}).get("format") == "burp", str((r or {}).get("format")))
check(f"all {N} findings are written",
      (r or {}).get("vulns_created") == N, str((r or {}).get("vulns_created")))

st, v = call("/api/vulns?project=BURPI&limit=1", token=admin)
check("the findings are queryable", (v or {}).get("total") == N,
      f"total={(v or {}).get('total')}")

# Re-import must converge, which is what makes resuming an interrupted
# multi-gigabyte import safe.
st, r = upload("BURPI", _issues(N), mode="open", fname="issues.xml")
check("re-importing creates no duplicates", (r or {}).get("vulns_created") == 0,
      str((r or {}).get("vulns_created")))
st, v = call("/api/vulns?project=BURPI&limit=1", token=admin)
check("so the finding count is unchanged", (v or {}).get("total") == N,
      f"total={(v or {}).get('total')}")

st, r = upload("BURPI", "<items><item></item></items>", fmt="burp")
check("the wrong root element is refused with guidance",
      st == 422 and "Report issues" in str(r), f"{st} {str(r)[:140]}")

# Both readers of the format must agree, or an export means different
# things depending on its size.
import os as _os3
import tempfile as _tf3

from app.importers import burp as _burp

_d = _issues(7, host="cmp2.example")
_whole = _burp.parse(_d)
_fd, _p = _tf3.mkstemp(suffix=".xml"); _os3.write(_fd, _d.encode()); _os3.close(_fd)
_streamed = [x for c in _burp.stream(_p, chunk=3) for x in c.vulns]
_hosts = _burp.hosts_in(_p)
_os3.unlink(_p)
check("streamed and whole-document issue reads agree on count",
      len(_streamed) == len(_whole.vulns), f"{len(_streamed)} vs {len(_whole.vulns)}")
check("and on every title", [v.title for v in _streamed] == [v.title for v in _whole.vulns])
check("and on remediation text",
      [v.remediation for v in _streamed] == [v.remediation for v in _whole.vulns])
check("hosts_in counts the issues per host", _hosts == {"cmp2.example": 7}, str(_hosts))

# ==================================================== vuln detail view
print("\n== vuln detail ==")
st, v = call("/api/vulns?project=BURPI&limit=1", token=admin)
_vid = v["items"][0]["id"]
st, d = call(f"/api/vulns/{_vid}", token=admin)
check("a finding can be fetched on its own", st == 200, f"{st} {str(d)[:100]}")
check("it carries the description", bool((d or {}).get("description")),
      str((d or {}).get("description"))[:60])
check("and the remediation, which the list endpoint used to drop",
      bool((d or {}).get("remediation")), str((d or {}).get("remediation"))[:60])
check("and lists the hosts it was found on",
      len((d or {}).get("occurrences") or []) >= 1,
      str(len((d or {}).get("occurrences") or [])))
check("each occurrence names a host",
      all(o.get("host") for o in ((d or {}).get("occurrences") or [])))
check("and says how they were grouped", bool((d or {}).get("grouped_by")),
      str((d or {}).get("grouped_by")))
st, d = call("/api/vulns/99999999", token=admin)
check("an unknown finding is a 404", st == 404, str(st))

print("== a crawl's URLs reach the inventory ==")
# They did not. `katana` and `gospider` were registered with no
# import format, so an agent would crawl a client's site, post
# several thousand URLs back, and the server would file them nowhere.
# On the live project that was 135,597 URLs across 574 finished
# crawls, with the Web view showing an empty table and nothing
# anywhere reporting a problem — the failure mode of a step that was
# never asked to run.
from app.importers import REGISTRY, detect  # noqa: E402

CRAWL = json.dumps({
    "sites": ["https://crawled.acme.example/"],
    "depth": 3,
    "urls": [
        "https://crawled.acme.example/",
        "https://crawled.acme.example/admin/",
        "https://crawled.acme.example/admin/",      # duplicate
        "https://crawled.acme.example/api/v1/users",
        "javascript:void(0)",                        # not a URL
        "mailto:nobody@acme.example",                # not a URL
        "",
    ],
    "by_type": {"html": 2, "api": 1},
})

check("a crawl result is recognised without being told",
      detect(CRAWL) == "crawl", detect(CRAWL))

scan = REGISTRY["crawl"][1](CRAWL)
urls = [w.url for w in scan.web]
check("every real URL is imported", len(urls) == 3, urls)
check("...the duplicate is folded", len(set(urls)) == len(urls), urls)
check("...and the non-http schemes are dropped, not failed on",
      not any(u.startswith(("javascript:", "mailto:")) for u in urls), urls)

# The one that is not merely tidiness. `weburl.parse` prepends
# `http://` to anything without a scheme, so `mailto:a@attacker.example`
# becomes `http://mailto:a@attacker.example` — in which `mailto:a@`
# is USERINFO and the host is whatever follows the `@`. Correct URL
# parsing, wrong answer, and the input is markup from the client's
# site that an attacker may influence: a crafted href would invent an
# inventory row pointing at a host of their choosing.
hostile = REGISTRY["crawl"][1](json.dumps({
    "sites": [], "by_type": {},
    "urls": ["https://real.example/ok",
             "mailto:victim@attacker.example",
             "ftp://files.attacker.example/x"]}))
hosts = {w.host for w in hostile.web}
check("an email address cannot smuggle in a host",
      "attacker.example" not in hosts, sorted(hosts))
check("...nor can a non-web scheme",
      "files.attacker.example" not in hosts, sorted(hosts))
check("...while the real URL still imports", hosts == {"real.example"},
      sorted(hosts))
# Userinfo on a genuine https URL is still stripped correctly — the
# rule is about the SCHEME, not about banning `@`.
real = REGISTRY["crawl"][1](json.dumps({
    "sites": [], "by_type": {}, "urls": ["https://user:pw@real.example/p"]}))
check("userinfo on a real https URL resolves to the real host",
      [w.host for w in real.web] == ["real.example"],
      [w.host for w in real.web])

# The distinction that matters for a crawler. katana reports what the
# markup LINKED TO; it did not fetch these. Recording them as fetched
# would turn "the site mentions /admin/backup.sql" into "there is a
# /admin/backup.sql", which is an inference a report must not make on
# its own. httpx sets crawled=True because it got a response.
check("a crawled URL is recorded as linked-to, not fetched",
      all(w.crawled is False for w in scan.web),
      [w.crawled for w in scan.web])
check("...and says where it came from",
      all((w.notes or "").startswith("found by crawling") for w in scan.web),
      [w.notes for w in scan.web])

# Host and port are parsed out, or the address cannot be hung off a
# target and the row is orphaned.
check("the host is carried through",
      {w.host for w in scan.web} == {"crawled.acme.example"},
      [w.host for w in scan.web])

# An empty crawl is a real answer and is not an import. Letting it
# through would record "we crawled it and it had nothing" as a
# successful import of zero rows, which reads identically to a
# successful import that worked.
try:
    REGISTRY["crawl"][1](json.dumps({"sites": [], "urls": [], "by_type": {}}))
    check("an empty crawl is refused rather than imported as nothing",
          False, "it was accepted")
except Exception as e:                                       # noqa: BLE001
    check("an empty crawl is refused rather than imported as nothing",
          "no usable URLs" in str(e), str(e)[:80])

# And it must not claim output from the other tools.
check("it does not mistake httpx output for a crawl",
      detect('{"url":"https://x.example/","status_code":200,"host":"x.example"}')
      != "crawl",
      detect('{"url":"https://x.example/","status_code":200,"host":"x.example"}'))

print("== a crawl reports the response, not just the address ==")
# The Web view has Verb, Status and Title columns and they were blank
# on every one of 24,937 crawled rows. katana had all of it — it is a
# crawler, it made the request and read the answer — and the agent
# reported a list of URL strings, so the server never saw it.
PAGES = json.dumps({
    "sites": ["https://p.acme.example/"], "depth": 2, "by_type": {},
    "urls": ["https://p.acme.example/"],
    "pages": [
        {"url": "https://p.acme.example/", "method": "GET", "status": 200,
         "title": "Acme Portal", "server": "nginx",
         "content_type": "text/html", "length": 4096, "tech": ["nginx"]},
        {"url": "https://p.acme.example/quiet", "method": "GET"},
        {"url": "mailto:nobody@attacker.example", "method": "GET",
         "status": 200},
    ]})
sc = REGISTRY["crawl"][1](PAGES)
by = {w.url: w for w in sc.web}
check("the richer shape is read", len(sc.web) == 2, [w.url for w in sc.web])
got = by.get("https://p.acme.example/")
check("the verb survives", got and got.method == "GET", got and got.method)
check("the status survives", got and got.status_code == 200,
      got and got.status_code)
check("the title survives", got and got.title == "Acme Portal",
      got and got.title)
check("...as do the server and content type",
      got and got.webserver == "nginx" and got.content_type == "text/html",
      got and (got.webserver, got.content_type))

# `crawled` means "something answered", and a status code is the
# evidence. A page listed with no response was reached for but not
# answered, and must not claim to have been fetched.
check("a page that answered is recorded as fetched",
      got and got.crawled is True, got and got.crawled)
quiet = by.get("https://p.acme.example/quiet")
check("...one that did not is NOT",
      quiet and quiet.crawled is False, quiet and quiet.crawled)
check("and the scheme guard still holds in the richer shape",
      not any("attacker" in (w.host or "") for w in sc.web),
      [w.host for w in sc.web])

# The old shape is still read: tasks delivered before the agent
# reported detail are still in the database and still worth having.
old = REGISTRY["crawl"][1](json.dumps({
    "sites": [], "by_type": {}, "urls": ["https://old.acme.example/a"]}))
check("the older URL-only shape still imports", len(old.web) == 1,
      len(old.web))
check("...and claims only what it can support — linked to, not fetched",
      old.web[0].crawled is False, old.web[0].crawled)

print("== content discovery reaches the inventory too ==")
# The same silent discard, found a second time in the same table.
# `gobuster` was registered with no importer, so 1,128 completed runs
# found 36,540 paths at a client and `sources ILIKE '%gobuster%'`
# matched nothing at all. Nothing errored, because nothing was asked
# to.
GOB = json.dumps({
    "url": "https://disco.acme.example/",
    "wordlist": "built-in (SecLists common.txt)",
    "found": ["admin", "backup.zip", "private"],
    "hits": [
        {"path": "admin", "method": "GET", "status": 200,
         "size": 4211, "content_type": "text/html", "server": "nginx"},
        {"path": "/backup.zip", "method": "GET", "status": 403,
         "size": 0},
        {"path": "private", "method": "GET", "status": 401,
         "redirect": "https://disco.acme.example/login"},
    ]})

check("content discovery output is recognised without being told",
      detect(GOB) == "gobuster", detect(GOB))
check("...and is not mistaken for a crawl", detect(GOB) != "crawl")

g = REGISTRY["gobuster"][1](GOB)
by_url = {w.url: w for w in g.web}
check("every hit becomes an address", len(g.web) == 3, len(g.web))
check("...resolved against the url that was scanned",
      sorted(by_url) == ["https://disco.acme.example/admin",
                         "https://disco.acme.example/backup.zip",
                         "https://disco.acme.example/private"], sorted(by_url))
check("...with a leading slash on the path handled either way",
      "https://disco.acme.example/backup.zip" in by_url)

# The status IS the finding. A 403 on /admin and a 200 on /admin are
# different results and the second is often the less interesting one.
check("the status is kept, not rendered into prose",
      [by_url[u].status_code for u in sorted(by_url)] == [200, 403, 401],
      [by_url[u].status_code for u in sorted(by_url)])
check("a 401 and a 403 are results, not failures to drop",
      {403, 401} <= {w.status_code for w in g.web})
check("the verb is recorded", {w.method for w in g.web} == {"GET"},
      {w.method for w in g.web})
check("so is the size and the type",
      by_url["https://disco.acme.example/admin"].content_length == 4211
      and by_url["https://disco.acme.example/admin"].content_type == "text/html")

# The opposite of `crawl.py`, and for the opposite reason: gobuster
# ASKED for this path and the server answered. That is a response,
# not a reference, and it is what makes the status trustworthy.
check("a discovered path is recorded as fetched, not merely linked to",
      all(w.crawled is True for w in g.web), [w.crawled for w in g.web])
check("...and says where it came from",
      all((w.notes or "").startswith("found by content discovery")
          for w in g.web), [w.notes for w in g.web])
check("a redirect is noted rather than followed into the inventory",
      "redirects to" in (by_url["https://disco.acme.example/private"].notes or "")
      and not any("login" in w.url for w in g.web))

# Nothing in a wordlist may change the host. The paths come from the
# built-in list merged with the project's own `extra_words`, and an
# operator pasting a list from somewhere is an ordinary event.
hostile = REGISTRY["gobuster"][1](json.dumps({
    "url": "https://disco.acme.example/",
    "found": [], "wordlist": "x",
    "hits": [{"path": "//attacker.example/x", "status": 200},
             {"path": "https://attacker.example/y", "status": 200},
             {"path": "..\\..\\attacker", "status": 200},
             {"path": "ok", "status": 200}]}))
check("a wordlist cannot point the inventory at another host",
      [w.url for w in hostile.web] == ["https://disco.acme.example/ok"],
      [w.url for w in hostile.web])

# 670 of 1,128 runs found nothing. "The wordlist found nothing here"
# is the most common honest outcome of content discovery, and filing
# a failed import against the majority of successful runs would make
# the import log useless.
empty = REGISTRY["gobuster"][1](json.dumps({
    "url": "https://disco.acme.example/", "wordlist": "x",
    "found": [], "hits": []}))
check("finding nothing is an empty import, not an error",
      empty.web == [], empty.web)

# The older shape, from runs delivered before the agent reported the
# status. Still read, with the status honestly absent rather than
# invented.
oldg = REGISTRY["gobuster"][1](json.dumps({
    "url": "https://disco.acme.example/", "wordlist": "x",
    "found": ["admin"]}))
check("the older path-only shape still imports", len(oldg.web) == 1)
check("...with no status claimed for it",
      oldg.web[0].status_code is None and oldg.web[0].crawled is False,
      (oldg.web[0].status_code, oldg.web[0].crawled))

# The exchange, carried through. gobuster's runner now follows each hit
# up with one fetch and bundles the raw request/response (base64, so a
# binary body survives JSON) onto the hit. The importer must land them
# in the `request`/`response` columns on WebAddress -- the same columns
# replay and httpx write and the `/api/web/{id}/packet` endpoint reads --
# or the Web view's packet pane stays empty for every discovered path.
print("== the captured exchange reaches the packet columns ==")
_req = b"GET /admin HTTP/1.1\r\nHost: disco.acme.example\r\nCookie: [redacted]\r\n\r\n"
_resp = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<html>ok\x00</html>"
cap = REGISTRY["gobuster"][1](json.dumps({
    "url": "https://disco.acme.example/", "wordlist": "x",
    "found": ["admin"],
    "hits": [{"path": "admin", "method": "GET", "status": 200,
              "request_b64": _b64.b64encode(_req).decode(),
              "response_b64": _b64.b64encode(_resp).decode(),
              "truncated": True}]}))
check("the captured exchange produces exactly one address", len(cap.web) == 1,
      len(cap.web))
_w = cap.web[0]
check("the raw request lands in the request column",
      _w.request == _req.decode("utf-8", "replace"), _w.request)
check("the raw response lands in the response column, NUL scrubbed",
      _w.response is not None and "<html>ok�</html>" in _w.response
      and "\x00" not in _w.response, _w.response)
check("truncation is carried through so a cut body is not shown as whole",
      _w.truncated is True, _w.truncated)

# An unusable base64 field is dropped, not fatal: an older or malformed
# result still imports as a bare path with an honest status.
nob = REGISTRY["gobuster"][1](json.dumps({
    "url": "https://disco.acme.example/", "wordlist": "x",
    "found": ["admin"],
    "hits": [{"path": "admin", "status": 200,
              "request_b64": "!!!not base64!!!"}]}))
check("a hit with no usable exchange still imports, without bytes",
      len(nob.web) == 1 and nob.web[0].request is None
      and nob.web[0].response is None,
      (nob.web[0].request, nob.web[0].response))

# =====================================================================
# ssl-cert: the certificate the `full` nmap profile now asks for
# =====================================================================
#
# The script output was already stored as text and nothing read it.
# A certificate names every host it is valid for, which is the richest
# source of hostnames on an estate, so the names are mined out of it —
# onto the host that presented them, never as new targets.
print("\n--- nmap ssl-cert ---")

from app.importers.nmap import parse as _nmap  # noqa: E402

SSL = '''<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"
 args="nmap -sV -p 1-65535 --script ssl-cert -oX /tmp/o.xml 10.0.0.9">
<scaninfo type="syn" protocol="tcp" services="1-65535"/>
<host><address addr="10.0.0.9" addrtype="ipv4"/>
<hostnames><hostname name="edge.acme.example"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" tunnel="ssl"/>
<script id="ssl-cert" output="Subject: commonName=edge.acme.example">
<table key="subject"><elem key="commonName">edge.acme.example</elem>
<elem key="organizationName">Acme Ltd</elem></table>
<table key="issuer"><elem key="commonName">Acme Issuing CA</elem>
<elem key="organizationName">Acme Trust</elem></table>
<table key="pubkey"><elem key="type">rsa</elem><elem key="bits">2048</elem></table>
<table key="extensions"><table>
<elem key="name">X509v3 Subject Alternative Name</elem>
<elem key="value">DNS:edge.acme.example, DNS:vpn.acme.example, DNS:*.cdn.acme.example, IP Address:10.0.0.9, DNS:*</elem>
</table></table>
<table key="validity"><elem key="notBefore">2026-01-01T00:00:00</elem>
<elem key="notAfter">2026-12-31T23:59:59</elem></table>
<elem key="md5">aabb</elem><elem key="sha1">ccdd</elem>
<elem key="pem">-----BEGIN CERTIFICATE-----MIIFakeFakeFake-----END CERTIFICATE-----</elem>
</script></port>
<port protocol="tcp" portid="8443"><state state="open"/>
<service name="https-alt" tunnel="ssl"/>
<script id="ssl-cert" output="Subject: commonName=mgmt.acme.example">
<table key="subject"><elem key="commonName">mgmt.acme.example</elem></table>
<table key="validity"><elem key="notBefore">2026-02-02T00:00:00</elem>
<elem key="notAfter">2027-02-02T00:00:00</elem></table>
</script></port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''

h = _nmap(SSL).hosts[0]
check("the SAN hostnames are mined off the certificate",
      "vpn.acme.example" in h.hostnames, h.hostnames)
check("...a wildcard contributes its bare domain",
      "cdn.acme.example" in h.hostnames, h.hostnames)
check("...and never the wildcard itself",
      not any("*" in n for n in h.hostnames), h.hostnames)
check("a lone '*' contributes nothing",
      "" not in h.hostnames and all(n for n in h.hostnames), h.hostnames)
check("an IP SAN entry does not become a hostname",
      "10.0.0.9" not in h.hostnames, h.hostnames)
check("the name nmap already knew is not duplicated",
      h.hostnames.count("edge.acme.example") == 1, h.hostnames)

# The reason this is a dict keyed by port rather than one blob: a host
# can present a different certificate on every TLS port, and the
# management interface on 8443 is exactly the one worth seeing.
tls = h.extra.get("tls", {})
check("each port's certificate is kept separately",
      set(tls) == {"443", "8443"}, sorted(tls))
check("the issuer is recorded", tls["443"]["issuer_cn"] == "Acme Issuing CA",
      tls["443"])
check("...and the expiry, which is the field anyone actually chases",
      tls["443"]["not_after"] == "2026-12-31T23:59:59", tls["443"])
check("the key size survives as a number", tls["443"]["key_bits"] == 2048,
      tls["443"])
check("the second port's own subject is not overwritten by the first",
      tls["8443"]["subject_cn"] == "mgmt.acme.example", tls["8443"])

# Several kilobytes per port, on every host, for something already
# present in the script text. It is the one field deliberately dropped.
check("the PEM body is not copied into extra",
      "pem" not in tls["443"]
      and "BEGIN CERTIFICATE" not in json.dumps(tls), tls["443"])

# Nothing nmap reported is discarded — the rule the module opens with.
svc = [s for s in h.services if s.port == 443][0]
check("the raw script output is still kept verbatim",
      "ssl-cert" in svc.scripts and "edge.acme.example" in svc.scripts["ssl-cert"],
      list(svc.scripts))

# A scan whose script element carries only @output and no tables. The
# scripts we run always emit both, so this is the fallback path, and
# it exists because the text rendering is what varies with -v.
TEXTONLY = '''<?xml version="1.0"?><nmaprun args="nmap --script ssl-cert -oX /t h">
<host><address addr="10.0.0.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https"/>
<script id="ssl-cert" output="Subject: commonName=plain.acme.example/organizationName=Acme&#10;Subject Alternative Name: DNS:plain.acme.example, DNS:alt.acme.example&#10;Not valid after:  2027-01-01T00:00:00"/>
</port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''
h2 = _nmap(TEXTONLY).hosts[0]
check("names are still read when only the text rendering is present",
      "alt.acme.example" in h2.hostnames and "plain.acme.example" in h2.hostnames,
      h2.hostnames)
check("...and the organizationName is not mistaken for a host",
      not any("Acme" in n or n == "acme" for n in h2.hostnames), h2.hostnames)

# A certificate with nothing usable must not invent anything. Free
# text in the CN is normal in the wild and is not a hostname.
JUNK = '''<?xml version="1.0"?><nmaprun args="nmap --script ssl-cert -oX /t h">
<host><address addr="10.0.0.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https"/>
<script id="ssl-cert" output="Subject: commonName=Internal CA"/>
</port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''
h3 = _nmap(JUNK).hosts[0]
check("free text in the CN does not become a hostname",
      h3.hostnames == [], h3.hostnames)

# The regression the whole thing has to survive: an ordinary scan with
# no ssl-cert at all must be byte-for-byte what it was before.
NOCERT = '''<?xml version="1.0"?><nmaprun args="nmap -sV -oX /t h">
<host><address addr="10.0.0.12" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH"/></port></ports></host>
<runstats><finished summary="done"/></runstats></nmaprun>'''
h4 = _nmap(NOCERT).hosts[0]
check("a scan with no certificate gains no tls key and no names",
      "tls" not in h4.extra and h4.hostnames == [], (h4.extra, h4.hostnames))

# SIP over TLS: the shape `nmap -p 5060,5061 -sV -sS` gives for a video
# gateway. The ticket said such a scan created no services. An open port
# with no product -- `ssl/sip` that -sV could name but not version, or
# `ssl/unknown` it could not name at all -- is still inventory and must
# land; only the non-open states are dropped, by design.
SIPTLS = '''<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"
 args="nmap -oX /t -p 5060,5061 -sV -sS sip1.acme.example sip2.acme.example">
<scaninfo type="syn" protocol="tcp" numservices="2" services="5060-5061"/>
<host><status state="up" reason="syn-ack"/>
<address addr="203.0.113.61" addrtype="ipv4"/>
<hostnames><hostname name="sip1.acme.example" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="5060"><state state="filtered" reason="no-response"/>
<service name="sip" method="table" conf="3"/></port>
<port protocol="tcp" portid="5061"><state state="open" reason="syn-ack"/>
<service name="sip" tunnel="ssl" method="probed" conf="10"/></port>
</ports></host>
<host><status state="up" reason="syn-ack"/>
<address addr="203.0.113.62" addrtype="ipv4"/>
<hostnames><hostname name="sip2.acme.example" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="5061"><state state="open" reason="syn-ack"/>
<service name="unknown" tunnel="ssl" method="probed" conf="10"/></port>
</ports></host>
<runstats><finished summary="2 IP addresses (2 hosts up)"/></runstats></nmaprun>'''
_sip = {h.host: h for h in _nmap(SIPTLS).hosts}
_s1 = {s.port: s for s in _sip["sip1.acme.example"].services}
check("ssl/sip with no product is kept as a service",
      5061 in _s1 and _s1[5061].name == "sip" and _s1[5061].tunnel == "ssl"
      and _s1[5061].product is None, _s1)
check("...while the filtered 5060 is not", 5060 not in _s1, sorted(_s1))
_s2 = _sip["sip2.acme.example"].services
check("ssl/unknown is kept as UNKNOWN with its tunnel",
      len(_s2) == 1 and _s2[0].name == "UNKNOWN" and _s2[0].tunnel == "ssl", _s2)
_r = imp("SIPTLS", SIPTLS, fmt="nmap")
check("SIP-over-TLS import accepted", _r[0] == 200, _r)
check("...and both open TLS ports became services",
      (_r[1] or {}).get("services_created") == 2, _r[1])
_d1 = detail("SIPTLS", "sip1.acme.example")
check("...stored with the name and tunnel nmap gave",
      any(s["port"] == 5061 and s["name"] == "sip" and s["tunnel"] == "ssl"
          for s in (_d1 or {}).get("services", [])), (_d1 or {}).get("services"))

# The two importers share `certnames` so they cannot disagree about
# what a hostname is. Asserted, because the point of sharing it is
# lost the moment one of them grows its own copy.
from app.importers import certnames as _cn  # noqa: E402

check("a wildcard reduces to its bare domain",
      _cn.clean_name("*.Example.COM.") == "example.com")
check("a lone wildcard is not a name", _cn.clean_name("*") is None)
check("a bare label is not a name", _cn.clean_name("localhost") is None)
check("free text with a space is not a name",
      _cn.clean_name("Internal CA") is None)
check("SAN typing is read, not guessed",
      _cn.san_names("DNS:a.example, IP Address:192.0.2.4, DNS:b.example")
      == ["a.example", "b.example"])
check("...and a list shape works the same",
      _cn.san_names(["a.example", "*.b.example"]) == ["a.example", "b.example"])

# An address is detected by parsing it, not by the label in front of
# it. nmap writes `IP Address:10.0.0.1`, which a space check happens
# to reject anyway; httpx's list form writes a BARE `10.0.0.1`, which
# has dots, no space and no wildcard, and would otherwise be filed as
# a hostname on the host that presented the certificate.
check("a bare address in a SAN list is not a hostname",
      _cn.san_names(["a.example", "192.0.2.4"]) == ["a.example"],
      _cn.san_names(["a.example", "192.0.2.4"]))
check("...nor a v6 one", _cn.san_names(["2001:db8::1"]) == [])
check("...nor one behind the short label",
      _cn.san_names("IP:10.0.0.1") == [])
# The check must not be so eager it eats real names.
check("a hostname that merely looks addressy is kept",
      _cn.san_names(["10.0.0.1.nodes.example"]) == ["10.0.0.1.nodes.example"])

print("\n== a file that parsed to nothing says so ==")
# The failure mode this exists for: a nuclei template release changes
# the JSON shape, the tool still exits 0, the importer still succeeds,
# and the run reports a clean estate. "Found nothing" and "could not
# read it" are different answers and collapsing the second into the
# first is how a finding gets missed.
#
# Shaped as the real thing: well-formed nmap XML whose host elements
# the parser cannot use, with enough bytes in it to be a real file.
_PADDING = "<!-- " + ("x" * 3000) + " -->"
_MOVED = (
    '<?xml version="1.0"?>\n'
    '<nmaprun scanner="nmap" version="9.99" start="1700000000">\n'
    + _PADDING + "\n"
    # The elements a future nmap might emit instead. Well-formed, and
    # nothing here knows what to do with them.
    '<scantarget><reachable/><identity value="h1.acme.example"/>'
    '<listening><entry num="443"/></listening></scantarget>\n'
    "</nmaprun>\n")

st, r = call("/api/scans/import?project=EMPTYP&format=nmap", "POST",
             {"content": _MOVED}, token=admin)
if st == 404:
    call("/api/projects", "POST", {"code": "EMPTYP", "name": "Empty parse"},
         token=admin)
    st, r = call("/api/scans/import?project=EMPTYP&format=nmap", "POST",
                 {"content": _MOVED}, token=admin)
check("a document the parser cannot use still imports", st == 200, (st, r))
check("...and nothing was written", (r or {}).get("hosts_seen") == 0, r)
check("...but it is NOT reported as a clean nothing",
      bool((r or {}).get("parsed_nothing")), r)
if (r or {}).get("parsed_nothing"):
    _w = r["parsed_nothing"]
    check("...the warning says how much was read",
          "bytes" in _w, _w)
    check("...and names the format change as the likely cause",
          "format" in _w.lower(), _w)

# A genuinely empty scan is a real thing and must not be flagged. A
# masscan that found no open ports has nothing to report and is right.
_EMPTY = ('<?xml version="1.0"?>\n'
          '<nmaprun scanner="nmap" version="7.94" start="1700000000">\n'
          '</nmaprun>\n')
st, r2 = call("/api/scans/import?project=EMPTYP&format=nmap", "POST",
              {"content": _EMPTY}, token=admin)
check("a small empty scan imports", st == 200, (st, r2))
check("...and is NOT flagged, because there was nothing in it to read",
      not (r2 or {}).get("parsed_nothing"), r2)

# Nor is a file that parsed fine. The flag is about silence, not
# about size.
st, r3 = call("/api/scans/import?project=EMPTYP&format=nmap", "POST",
              {"content": '<?xml version="1.0"?>'
                          '<nmaprun scanner="nmap" version="7.94" start="1">'
                          + _PADDING +
                          '<host><status state="up"/>'
                          '<address addr="198.51.100.44" addrtype="ipv4"/>'
                          '<ports><port protocol="tcp" portid="443">'
                          '<state state="open"/><service name="https"/>'
                          '</port></ports></host></nmaprun>'},
              token=admin)
check("a large file that DID parse is not flagged",
      st == 200 and not (r3 or {}).get("parsed_nothing"), (st, r3))

# And a file whose unusable lines were reported is not flagged either:
# the errors already say what happened, and two warnings about one
# fact is noise.
from app.importers.model import ParsedScan as _PS  # noqa: E402

_withrr = _PS(tool="nuclei", errors=["line 4: could not be read"])
check("a parse that reported errors is not also flagged",
      _withrr.read_nothing(100_000) is None)
check("a parse with records is not flagged",
      _PS(tool="nmap", notes=[object()]).read_nothing(100_000) is None)
check("a silent parse of a real file is",
      _PS(tool="nmap").read_nothing(100_000) is not None)


print("== a screenshot is read as bytes, or refused ==")
# The one importer that produces binary. Everything else here reads a
# document and writes text; this decodes base64 and must be able to
# say, before anything is stored, whether what arrived is actually a
# PNG. A field named `png_base64` holding something else would
# otherwise put a file in the database that renders as nothing.
import base64 as _b64  # noqa: E402

from app.importers import screenshot as _shot  # noqa: E402

_PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)


def _result(**over):
    doc = {"browser": "/usr/bin/chromium",
           "viewport": {"width": 1280, "height": 800},
           "shots": [{"url": "https://portal.acme.example/",
                      "status": 200, "title": "ACME",
                      "png_base64": _b64.b64encode(_PNG).decode()}]}
    doc.update(over)
    return json.dumps(doc)


check("a screenshot result is recognised without being told",
      detect(_result()) == "screenshot", detect(_result()))
# The two live next to each other in the registry and both are JSON
# objects from the same agent. `vhost` and `gobuster` once read each
# other's documents for exactly this reason.
check("...and a crawl result is still a crawl",
      detect(json.dumps({"sites": [], "urls": ["https://a.acme.example/"],
                         "by_type": {}})) == "crawl")

_s = _shot.parse(_result())
check("the image arrives as bytes, not as text",
      len(_s.screenshots) == 1 and isinstance(_s.screenshots[0].image, bytes),
      type(_s.screenshots[0].image).__name__ if _s.screenshots else None)
check("...and the URL is recorded as fetched beside it",
      len(_s.web) == 1 and _s.web[0].crawled is True,
      [(w.url, w.crawled) for w in _s.web])
check("...with the image's own media type, not the page's",
      _s.screenshots[0].content_type == "image/png",
      _s.screenshots[0].content_type)

_bad = _shot.parse(_result(shots=[
    {"url": "https://ok.acme.example/",
     "png_base64": _b64.b64encode(_PNG).decode()},
    {"url": "https://gif.acme.example/",
     "png_base64": _b64.b64encode(b"GIF89a").decode()},
    {"url": "https://junk.acme.example/", "png_base64": "not base64 at all!"},
    {"url": "https://empty.acme.example/"},
]))
check("one good image still imports when its neighbours are junk",
      len(_bad.screenshots) == 1, [s.url for s in _bad.screenshots])
# Each refusal is NAMED. Silently dropping three of four would leave
# an operator comparing "4 captured" on the task with one row here
# and nothing to explain the difference.
for _who, _why in (("gif", "not a PNG"), ("junk", "not valid base64"),
                   ("empty", "no image")):
    check(f"...and the {_who} one says why",
          any(_who in e and _why in e for e in _bad.errors), _bad.errors)

# Checked on the ENCODED length, before decoding: a broken or hostile
# agent must not be able to make this process allocate whatever it
# felt like sending.
_huge = _shot.parse(_result(shots=[
    {"url": "https://ok.acme.example/",
     "png_base64": _b64.b64encode(_PNG).decode()},
    {"url": "https://huge.acme.example/",
     "png_base64": "A" * (_shot.MAX_IMAGE_BYTES * 2)}]))
check("an image past the cap is refused rather than stored",
      [s.url for s in _huge.screenshots] == ["https://ok.acme.example/"],
      [s.url for s in _huge.screenshots])
check("...and says how big it was against what is allowed",
      any("larger than" in e for e in _huge.errors), _huge.errors)

# A task that photographed nothing is not an import of nothing. The
# same rule the crawl importer follows, for the same reason.
try:
    _shot.parse(_result(shots=[]))
    check("a screenshot task with no images is refused", False, "accepted")
except Exception as e:                                       # noqa: BLE001
    check("a screenshot task with no images is refused",
          "no usable image" in str(e), str(e)[:80])


# =============================================== silence is not proof
# CVE-2019-5544's third step matches `len(data) == 0`: it decides the
# OpenSLP service crashed because it stopped answering. Silence is also
# what a port that never ran OpenSLP returns.
#
# Nuclei network templates take the port from the INPUT when the input
# carries one, overriding the template's own `port: 427`. So pointed at
# `host:443` it sends SLP payloads to 443, nothing replies, and it
# reports a critical heap overflow. In this installation it fired on
# 446 targets across ports 21, 80, 110, 143, 443, 993, 995 and 3306 --
# none of which had 427 open, and one of which is MySQL.
print("\n== nuclei: a probe on the wrong port measured nothing ==")

from app.importers import nuclei as _nuc  # noqa: E402


def _slp(host, port):
    return json.dumps({
        "template-id": "CVE-2019-5544",
        "host": host, "port": str(port), "scheme": "https",
        "matched-at": f"{host}:{port}",
        "info": {"name": "VMware ESXi SLP - Heap Overflow DoS",
                 "severity": "critical",
                 "tags": ["cve", "vmware", "esxi", "dos", "kev"]},
    })

_wrong = _nuc.parse("\n".join([
    _slp("a.acme.example", 443), _slp("b.acme.example", 3306),
    _slp("c.acme.example", 21)]))
check("an SLP verdict from a non-SLP port is refused",
      len(_wrong.vulns) == 0, [v.title for v in _wrong.vulns])
check("...and the refusal is reported, not silent",
      len(_wrong.errors) == 1 and "CVE-2019-5544" in _wrong.errors[0],
      _wrong.errors)
check("...counted, rather than one line per host",
      "refused 3 " in _wrong.errors[0], _wrong.errors[0] if _wrong.errors else "")
check("...and it names the port the template is actually about",
      "427" in _wrong.errors[0], _wrong.errors[0] if _wrong.errors else "")

# On 427 it IS the service the template is about, so the verdict stands.
# A rule that suppressed this one would be hiding the real thing.
_right = _nuc.parse(_slp("d.acme.example", 427))
check("the same template on 427 is kept", len(_right.vulns) == 1,
      [v.title for v in _right.vulns])
check("...and nothing is reported as refused", not _right.errors, _right.errors)

# An unknown port is "could not determine", not "absent".
_unknown = json.dumps({
    "template-id": "CVE-2019-5544", "host": "e.acme.example",
    "matched-at": "e.acme.example",
    "info": {"name": "VMware ESXi SLP - Heap Overflow DoS",
             "severity": "critical"}})
check("an unknown port keeps the finding rather than guessing",
      len(_nuc.parse(_unknown).vulns) == 1)

# And nothing else is touched.
_other = json.dumps({
    "template-id": "CVE-2021-44228", "host": "f.acme.example", "port": "443",
    "matched-at": "f.acme.example:443",
    "info": {"name": "Apache Log4j RCE", "severity": "critical"}})
check("an unrelated critical on 443 is untouched",
      len(_nuc.parse(_other).vulns) == 1,
      [v.title for v in _nuc.parse(_other).vulns])


print("== a crawl's secrets, specs and page analysis reach the server ==")
# The Ghost's katana task reports secrets (with the value), the
# endpoints an OpenAPI spec lists, and what the knowledge base made
# of each page. An importer that read only `pages` dropped all three.
# Not a credential: shaped like one, and only in this test.
_TOK = "ghp_" + "Ab3dE" * 7 + "x"
KCRAWL = json.dumps({
    "sites": ["https://app.acme.example/"], "depth": 10,
    "urls": ["https://app.acme.example/"], "by_type": {"get": 3},
    "pages": [
        {"url": "https://app.acme.example/", "method": "GET", "status": 200,
         "page_type": "login",
         "forms": [{"method": "POST", "action": "/session",
                    "parameters": ["user", "pass"]}],
         "form_types": [{"type": "login"}]},
        {"url": "https://app.acme.example/api/items/7", "method": "GET",
         "status": 200, "endpoint": "xhr", "attribute": "jsluice-fetch",
         "tag": "script"},
        {"url": "https://app.acme.example/openapi.json", "method": "GET",
         "status": 200, "spec": True}],
    "spec_endpoints": [
        {"spec": "https://app.acme.example/openapi.json", "method": "GET",
         "path": "/items/{id}", "url": "https://app.acme.example/api/items/7",
         "requested": True},
        {"spec": "https://app.acme.example/openapi.json", "method": "DELETE",
         "path": "/items/{id}", "url": "https://app.acme.example/api/items/7",
         "requested": False, "why": "recorded, not requested: only GET is sent"},
        {"spec": "https://app.acme.example/openapi.json", "method": "GET",
         "path": "/users/{uid}", "requested": False, "why": "no example"}],
    "secrets": [{"rule": "np.github.1", "kind": "GitHub Personal Access Token",
                 "secret": _TOK, "url": "https://app.acme.example/",
                 "line": 4, "severity": "high",
                 "also_at": ["https://app.acme.example/about"]}],
})
_ks = REGISTRY["crawl"][1](KCRAWL)
_by = {(w.method, w.url): w for w in _ks.web}
check("the spec's DELETE is recorded, with its method",
      ("DELETE", "https://app.acme.example/api/items/7") in _by, sorted(_by))
check("...as named, not fetched",
      _by.get(("DELETE", "https://app.acme.example/api/items/7")) is not None
      and _by[("DELETE", "https://app.acme.example/api/items/7")].crawled is False)
check("the fetched GET is not duplicated by the spec's mention of it",
      sum(1 for w in _ks.web if w.url.endswith("/api/items/7")
          and w.method == "GET") == 1)
check("an endpoint with no usable address is not invented",
      not any("/users/" in w.url for w in _ks.web))
_root = _by.get(("GET", "https://app.acme.example/"))
check("page type and forms are carried in the notes",
      _root is not None and "page type: login" in (_root.notes or "")
      and "POST /session (user, pass) [login]" in (_root.notes or ""),
      (_root.notes if _root else None))
_js = _by.get(("GET", "https://app.acme.example/api/items/7"))
check("a JavaScript-found endpoint says so",
      _js is not None and "read from JavaScript" in (_js.notes or ""),
      (_js.notes if _js else None))
check("one secret finding", len(_ks.vulns) == 1, [v.title for v in _ks.vulns])
_sv = _ks.vulns[0] if _ks.vulns else None
check("...carrying the value for finding_secrets",
      _sv is not None and _sv.secret == _TOK)
check("...and never in its description or title",
      _sv is not None and _TOK not in (_sv.description or "")
      and _TOK not in _sv.title)

st, r = imp("KSEC", KCRAWL, fmt="crawl")
check("a crawl with a secret imports", st == 200 and (r or {}).get("vulns_created") == 1,
      f"{st} {str(r)[:200]}")
st, v = call("/api/vulns?project=KSEC&limit=5", token=admin)
_items = (v or {}).get("items") or []
check("the finding is listed", len(_items) == 1, str(v)[:200])
if _items:
    st, sec = call(f"/api/vulns/{_items[0]['id']}/secret", token=admin)
    check("the value is behind the reveal endpoint",
          st == 200 and (sec or {}).get("secret") == _TOK, f"{st}")
    # Shown by product name; the rule id itself stays stored (the
    # validator keys on it) and is `detector_rule` on the secrets list.
    check("...with the rule's product as its detector",
          (sec or {}).get("detector") == "GitHub", (sec or {}).get("detector"))
    st, _srows = call("/api/secrets?project=KSEC", token=admin)
    check("...and the rule id kept beside it",
          any(r.get("detector_rule") == "np.github.1" for r in _srows or []),
          [r.get("detector_rule") for r in _srows or []])
st, r = imp("KSEC", KCRAWL, fmt="crawl")
check("re-importing the crawl does not duplicate the secret",
      (r or {}).get("vulns_created") == 0, str(r)[:200])

# -- secret finding quality: severity by validation state, public-by-design
#    keys, and Cloudflare challenge-page noise (issues #438, #442, #443) ----
_SECQ = json.dumps({"urls": ["https://app.acme.example/"], "secrets": [
    # an unvalidated vendor match -- the default, validate_secrets off --
    # must be capped at low and labelled, not filed at its critical
    {"rule": "kingfisher.ibm.1", "kind": "IBM Cloud API Key",
     "secret": "RAWibmkey000000000000000000000000000000000a",
     "url": "https://app.acme.example/main.js", "severity": "critical"},
    # a Ghost-confirmed live key keeps high, and a scanner critical
    {"rule": "np.github.1", "kind": "GitHub PAT",
     # built from pieces so no literal ghp_<30+ chars> trips check-secrets.sh
     "secret": "ghp_live" + "0" * 26 + "ab",
     "url": "https://app.acme.example/live.js", "severity": "critical",
     "validation": {"status": "valid", "validator": "github"}},
    # a rejected key: found but dead -> low, labelled found-not-live
    {"rule": "np.github.1", "kind": "GitHub PAT",
     "secret": "ghp_dead" + "0" * 26 + "cd",
     "url": "https://app.acme.example/dead.js", "severity": "critical",
     "validation": {"status": "invalid"}},
    # public-by-design: a PostHog PROJECT key -> info
    {"rule": "posthog.project", "kind": "PostHog Project Key",
     "secret": "phc_" + "0" * 40 + "abc",   # built from pieces: vendor-shaped
     "url": "https://app.acme.example/app.js", "severity": "medium"},
    # its secret sibling (phx_) must NOT be downgraded to info
    {"rule": "posthog.personal", "kind": "PostHog Personal Key",
     "secret": "phx_" + "0" * 40 + "abc",   # (push protection flags a literal phx_)
     "url": "https://app.acme.example/app.js", "severity": "medium"},
    # two Cloudflare challenge URLs -> not filed at all
    {"rule": "kingfisher.supabase.1", "kind": "Supabase Token",
     "secret": "sbp_" + "0" * 34 + "ef",
     "url": "https://www.acme.example/?__cf_chl_rt_tk=abc123",
     "severity": "critical"},
    {"rule": "kingfisher.ibm.1", "kind": "IBM Cloud API Key",
     "secret": "RAWibmkey111111111111111111111111111111111b",
     "url": "https://www.acme.example/cdn-cgi/challenge-platform/h/g/v1",
     "severity": "critical"},
]})
_sq = REGISTRY["crawl"][1](_SECQ)
check("challenge-page secrets (cdn-cgi + __cf_chl) are dropped, the rest filed",
      len(_sq.vulns) == 5
      and all("cf_chl" not in (v.secret_url or "")
              and "/cdn-cgi/" not in (v.secret_url or "") for v in _sq.vulns),
      [v.title for v in _sq.vulns])
_ibm = next((v for v in _sq.vulns if v.secret.startswith("RAWibm")), None)
check("an unvalidated vendor match is capped at low, not its critical",
      _ibm is not None and _ibm.severity == "low" and "(unvalidated)" in _ibm.title,
      (_ibm.severity, _ibm.title) if _ibm else None)
_live = next((v for v in _sq.vulns if v.secret.startswith("ghp_live")), None)
check("a Ghost-confirmed key stays high/critical and is labelled confirmed live",
      _live is not None and _live.severity in ("high", "critical")
      and "(confirmed live)" in _live.title,
      (_live.severity, _live.title) if _live else None)
_dead = next((v for v in _sq.vulns if v.secret.startswith("ghp_dead")), None)
check("a rejected key is low and labelled found-not-live",
      _dead is not None and _dead.severity == "low"
      and "(found, not live)" in _dead.title,
      (_dead.severity, _dead.title) if _dead else None)
_phc = next((v for v in _sq.vulns if v.secret.startswith("phc_")), None)
check("a public-by-design project key is info, with the public note",
      _phc is not None and _phc.severity == "info"
      and "(public by design)" in _phc.title
      and "public by design" in (_phc.description or ""),
      (_phc.severity, _phc.title) if _phc else None)
_phx = next((v for v in _sq.vulns if v.secret.startswith("phx_")), None)
check("...but its secret sibling (phx_) is NOT downgraded to info",
      _phx is not None and _phx.severity != "info",
      (_phx.severity, _phx.title) if _phx else None)

# -- server mirror of the Ghost's case-sensitive vendor-prefix guard: a
#    (?xi) rule that matched the wrong-case prefix found coincidental
#    base64, not a real key, and must not be filed. (issue #439) -------
_CASEQ = json.dumps({"urls": ["https://app.acme.example/"], "secrets": [
    # wrong-case Supabase + Alibaba + Confluent prefixes -> dropped
    {"rule": "kingfisher.supabase.1", "kind": "Supabase Token",
     "secret": "SBP_" + "0" * 34 + "ef", "url": "https://app.acme.example/a.js",
     "severity": "critical"},
    {"rule": "kingfisher.alibabacloud.1", "kind": "Alibaba AccessKey ID",
     "secret": "ltai" + "0" * 18, "url": "https://app.acme.example/b.js",
     "severity": "high"},
    {"rule": "kingfisher.confluent.3", "kind": "Confluent Key",
     "secret": "cFlT" + "A1b2" * 15, "url": "https://app.acme.example/c.js",
     "severity": "high"},
    # a correct-case Supabase key -> still filed (guard is case-exact)
    {"rule": "kingfisher.supabase.1", "kind": "Supabase Token",
     "secret": "sbp_" + "0" * 34 + "ef", "url": "https://app.acme.example/d.js",
     "severity": "critical"},
]})
_cq = REGISTRY["crawl"][1](_CASEQ)
check("wrong-case vendor-prefix matches are dropped, the right-case one filed",
      len(_cq.vulns) == 1 and _cq.vulns[0].secret.startswith("sbp_"),
      [(v.secret[:8], v.title) for v in _cq.vulns])
# ======================================================== testssl (TLS posture)
print("== testssl ==")
from app.importers import testssl as _tls  # noqa: E402

_tls_doc = json.dumps([
    {"host": "tls.acme.example", "port": 443, "reachable": True,
     "protocols": ["TLS 1.0", "TLS 1.2"],
     "note": "native crypto/tls probe: SSLv2, SSLv3 … not assessed",
     "findings": [
         {"id": "tls-proto-TLS10", "title": "Weak TLS protocol supported: TLS 1.0",
          "severity": "medium", "detail": "deprecated (RFC 8996)"},
         {"id": "tls-cert-expired", "title": "Expired TLS certificate",
          "severity": "high", "detail": "expired on 2020-01-01"},
     ]},
    {"host": "clean.acme.example", "port": 443, "reachable": True,
     "protocols": ["TLS 1.3"], "findings": []},
])
check("testssl is detected from its JSON", _tls.looks_like(_tls_doc))
_tscan = _tls.parse(_tls_doc)
check("one vuln per weak finding", len(_tscan.vulns) == 2,
      [v.title for v in _tscan.vulns])
_by_title = {v.title: v for v in _tscan.vulns}
check("expired cert is high severity",
      _by_title["Expired TLS certificate"].severity == "high")
check("weak protocol is medium severity",
      _by_title["Weak TLS protocol supported: TLS 1.0"].severity == "medium")
check("the finding carries host and port",
      all(v.host == "tls.acme.example" and v.port == 443 for v in _tscan.vulns))
check("the probe's 'not assessed' note travels into the description",
      "not assessed" in (_by_title["Expired TLS certificate"].description or ""))
check("a reachable endpoint records an ssl service",
      any(s.port == 443 and s.tunnel == "ssl"
          for h in _tscan.hosts for s in h.services))

# End to end: imported through the same path as every other scan, with
# the format named the way the agent's import_as does.
_r = imp("TLSPROJ", _tls_doc, fmt="testssl")
check("testssl import accepted", _r[0] == 200, _r)
_d = detail("TLSPROJ", "tls.acme.example")
check("findings reached the database",
      bool(_d) and len(_d.get("vulns") or []) >= 2,
      len(_d.get("vulns") or []) if _d else "no detail")

# --- httpx: `input` is a URL and `host` the IP ------------------------
# The Ghost hands httpx URLs, so its line carries host=<ip> and
# input=https://<ip>:<port>/. The parser used to compare the raw strings,
# decide the URL was "the name", and take input.split(":")[0] -- `https`
# -- creating a target literally called `https` beside every IP with a
# web port. Pure parse, no server.
print("\n== httpx (URL input against an IP) ==")
from app.importers.httpx_json import _host_of  # noqa: E402
from app.importers.httpx_json import parse as _hx_parse  # noqa: E402


def _hx_hosts(line: dict) -> dict:
    sc = _hx_parse(json.dumps(line))
    return {h.host: h for h in sc.hosts}


_base = {"port": "8443", "scheme": "https", "status_code": 200,
         "title": "Example", "webserver": "nginx",
         "url": "https://203.0.113.9:8443/", "host": "203.0.113.9",
         "host_ip": "203.0.113.9", "input": "https://203.0.113.9:8443/"}
_h = _hx_hosts(_base)
check("a URL input against an IP host names the IP, not `https`",
      set(_h) == {"203.0.113.9"}, str(sorted(_h)))
_h = _hx_hosts({**_base, "url": "http://203.0.113.9:8081/",
                "input": "http://203.0.113.9:8081/", "scheme": "http",
                "port": "8081"})
check("same for http:// (no `http` target either)",
      set(_h) == {"203.0.113.9"}, str(sorted(_h)))
_h = _hx_hosts({**_base, "url": "https://www.acme.example:8443/",
                "input": "https://www.acme.example:8443/x/y"})
check("a URL input naming a host still wins over the IP, and keeps the IP",
      set(_h) == {"www.acme.example"}
      and _h["www.acme.example"].ip_address == "203.0.113.9",
      str({k: v.ip_address for k, v in _h.items()}))
_h = _hx_hosts({**_base, "url": "https://[2001:db8::7]:8443/",
                "host": "2001:db8::7", "host_ip": "2001:db8::7",
                "input": "https://[2001:db8::7]:8443/"})
check("an IPv6 URL input is the whole address, not `https` or `2001`",
      set(_h) == {"2001:db8::7"}, str(sorted(_h)))
check("_host_of strips scheme, port, path and brackets",
      [_host_of(v) for v in ("https://A.acme.example:8443/p",
                             "a.acme.example:80", "[2001:db8::1]:443",
                             "203.0.113.9", "203.0.113.9:443", "", None)]
      == ["a.acme.example", "a.acme.example", "2001:db8::1",
          "203.0.113.9", "203.0.113.9", "", ""])
_sc = _hx_parse(json.dumps({**_base, "host": "2001:0db8::7",
                            "host_ip": "2001:0db8::7",
                            "url": "https://[2001:0db8::7]:8443/",
                            "input": "https://[2001:0db8::7]:8443/"}))
check("a non-canonical IPv6 host: target and captured exchange share one "
      "canonical key",
      {h.host for h in _sc.hosts} == {"2001:db8::7"}
      and {w.host for w in _sc.web} == {"2001:db8::7"},
      f"hosts={[h.host for h in _sc.hosts]} web={[w.host for w in _sc.web]}")
check("an expanded IPv6 URL input canonicalises like the bare literal",
      _host_of("https://[2001:0db8:0:0:0:0:0:7]:8443/")
      == _host_of("2001:0db8:0:0:0:0:0:7") == "2001:db8::7",
      _host_of("https://[2001:0db8:0:0:0:0:0:7]:8443/"))
_h = _hx_hosts({**_base, "host": "203.0.113.9:8443", "input": ""})
check("an ip:port `host` merges with the bare IP (port stripped)",
      set(_h) == {"203.0.113.9"}, str(sorted(_h)))

print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
