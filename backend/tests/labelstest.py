"""Names people read: every shipped skill and every tool.

The rule is in docs/reference.md, "Naming a skill". This suite holds the
whole tree to it, so a new skill or tool cannot arrive with a slug for a
name, a fragment for a description, or no name at all.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import re  # noqa: E402

from app import skillindex, skills  # noqa: E402
from app.agent.missions import _own_packets  # noqa: E402
from app.agent.tools import Tool  # noqa: E402
from app.routers.toolcatalog import catalog  # noqa: E402

ok = fail = 0


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


#: Words with one right spelling, wherever they stand in a name.
ACRONYMS = {w.lower(): w for w in """
    AATMF AD AI API AS-REP AWS BACnet C2 CI CI/CD CIP CMS CORS CS CSRF CTF CVE CVEs DAO
    DCSync DDS DNP3 DNS DOM EtherNet/IP FastAPI GATT GCP GitHub GraphQL HTTP IAM ID IDOR
    IL2CPP IOC IoT IP JavaScript JWT KRACK LAPS LDAP LLM LoRaWAN MCP MEV MFA ML NestJS NoSQL
    NTLM OAuth OIDC OPC OS OSINT OWASP PDF PHP PLC PMF PROFINET QR RAG RBAC RCE ROP ROS
    S3 SAML SOAP SQL SSRF SSTI SSO TCP TLS UA URL URLs VMProtect WAF WebSocket Wi-Fi WSDL
    XPath XSLT XSS XXE YARA gRPC iOS macOS npx""".split()}
#: Names of products, groups and standards: the only capitals a name has
#: after its first word. A new one is added here on purpose.
PROPER = set("""
    .NET Access Actions Active Agrius AI-enabled Android ANY.RUN APT10 APT28 APT29 APT33
    APT34 APT36 APT37 APT41 Auth0 Azure Bear Boot Caracal Carbanak Certipy Conditional
    Cozy Dark Directory Django Double Dragon Dropping Electron Elephant Elfin Energy
    Entra ESC1 Fancy FIN7 Firebase Flutter FragAttacks Ghidra Ghost Ghosts Grafana Group
    Havoc Kubernetes Linux Low Microsoft Modbus MuddyWater Mythic NetExec Next.js Nmap
    Nuclei Oddjob OilRig Panda PassRole Prometheus Reaper S7 Sandstorm SideWinder Spider
    Spring Stone Sub-GHz Supabase Task Tasks Team Terraform Themida Touchlink
    Transparent Tribe Typhoon U-Boot Unicode Windows WPA-Enterprise WPA2-PSK WPA3-SAE
    Z-Wave Zigbee""".split())
FILLER = re.compile(r"\b(playbooks?|hunting|operator|overview|methodolog\w+|deep dive)\b", re.I)
DASHES = re.compile("[\u2013\u2014]")


def words(name):
    return re.findall(r"[^\s(),]+", name)


def bad_name(name):
    """Why a name breaks the rule, or ""."""
    if not 2 <= len(name.split()) <= 6 or len(name) > 60:
        return "not 2 to 6 words"
    if DASHES.search(name):
        return "has a dash"
    if FILLER.search(name):
        return "has a filler word"
    if re.fullmatch(r"[a-z0-9]+([-_][a-z0-9]+)+", name):
        return "looks like a slug"
    if not (name[0].isupper() or words(name)[0] in {*ACRONYMS.values(), *PROPER}):
        return "does not start with a capital"
    for i, w in enumerate(words(name)):
        right = ACRONYMS.get(w.lower())
        if right and w != right:
            return f"{w} should be {right}"
        if i and not right and w != w.lower() and w not in PROPER \
                and not re.fullmatch(r"(LLM|T)\d+", w):
            return f"{w} is capitalized: lower case, or add it to PROPER"
    return ""


def bad_description(name, text):
    if not 60 <= len(text) <= 180:
        return f"{len(text)} characters, not 60 to 180"
    if DASHES.search(text) or "\n" in text:
        return "has a dash or a line break"
    if not text.endswith("."):
        return "does not end with a full stop"
    if text.lower().startswith(name.lower()):
        return "repeats the name"
    if len(re.findall(r"[.!?](?:\s|$)", re.sub(r"e\.g\.|i\.e\.", "", text))) > 2:
        return "more than two sentences"
    return ""


def repeats(values):
    seen = {}
    for key, v in values:
        seen.setdefault(v.casefold(), []).append(key)
    return [k for k in seen.values() if len(k) > 1]


print("== the rule itself ==")
for name, why in (("Llm evasion tests", "LLM"), ("SQL Injection Tests", "Injection"),
                  ("oddjob-reports", "2 to 6"), ("Emulation \u2014 index", "dash"),
                  ("SQL injection hunting", "filler"), ("web flaws", "capital")):
    check(f"refuses {name!r}", why in bad_name(name), bad_name(name))
check("accepts a plain name", bad_name("SQL injection (web)") == "")
check("refuses a fragment", bad_description("X", "Some notes") != "")

print("\n== every shipped skill ==")
tree = skills.load_all()
bad = [(s.slug, why) for s in tree if (why := bad_name(s.name))]
check("names follow the rule", not bad, bad)
bad = [(s.slug, why) for s in tree if (why := bad_description(s.name, s.description))]
check("descriptions follow the rule", not bad, bad)
check("no two share a name", not repeats((s.slug, s.name) for s in tree),
      repeats((s.slug, s.name) for s in tree))
check("no two share a description", not repeats((s.slug, s.description) for s in tree))
bad = [(s.slug, s.category) for s in tree if s.category not in skills.CATEGORIES]
check("each has a known category", not bad, bad)
check("every category is used", {s.category for s in tree} == set(skills.CATEGORIES),
      set(skills.CATEGORIES) - {s.category for s in tree})
bad = [s.slug for s in tree
       if s.body.startswith("# ") and s.body.split("\n", 1)[0] != f"# {s.name}"]
check("the first heading is the name", not bad, bad)

print("\n== a search finds what the name leaves out ==")


def found(q):
    return {s.slug for s in skillindex.search(tree, q)}


for q, slug in (("sqli", "dcp-web-sqli"), ("Cozy Bear", "dcp-actor-apt29-cozy-bear"),
                ("midnight blizzard", "dcp-actor-apt29-cozy-bear"),
                ("$ne", "dcp-web-nosqli"), ("BFLA", "dcp-web-bfla"),
                ("injection sql", "dcp-web-sqli"), ("CVE-2021-43798", "stx-grafana-prometheus"),
                ("port:443", "weak-tls"), ("Smart contracts", "dcp-contract-reentrancy")):
    check(f"{q!r} finds {slug}", slug in found(q), sorted(found(q))[:5])
check("every word has to match", not found("sql zzznothing"))
check("no words is everything", len(found(" ")) == len(tree))
row = skillindex.index_row(skillindex.pick(tree, "dcp-web-nosqli"))
check("a row carries its category and leaves keywords out of a model's context",
      row["category"] == "Web" and "keywords" not in row, row)

print("\n== category and keywords are optional, and checked ==")
HEAD = "---\nname: X\ndescription: d\n{}---\n\nbody"
s = skills.parse("x", HEAD.format(""))
check("a skill without them loads", s.category == "" and s.keywords == [])
for line, word in (("keywords: nope\n", "keywords"), ("category: [a]\n", "category")):
    try:
        skills.parse("x", HEAD.format(line))
        check(f"refuses {line.strip()!r}", False, "it loaded")
    except skills.SkillRejected as e:
        check(f"refuses {line.strip()!r}", word in str(e), e)

print("\n== every tool ==")
import oddjob_mcp  # noqa: E402

rows = catalog()
bad = [(t["name"], why) for t in rows if (why := bad_name(t["title"]))]
check("titles follow the same rule", not bad, bad)
check("no two share a title", not repeats((t["name"], t["title"]) for t in rows),
      repeats((t["name"], t["title"]) for t in rows))
bad = [(t["name"], t["summary"]) for t in rows
       if not 20 <= len(t["summary"]) <= 100 or not t["summary"].endswith(".")
       or DASHES.search(t["summary"]) or ". " in t["summary"]]
check("each has a one-sentence summary", not bad, bad)
check("the model still gets the full description",
      all(t["description"] and t["description"] != t["summary"] for t in rows))
titles = {t["name"]: t["title"] for t in rows}
bad = [(m.name, m.title) for m in oddjob_mcp.MANIFEST.values()
       if m.title != titles[m.agent_equivalent or m.name]]
check("MCP gives a shared tool the agent's title", not bad, bad)
listed = asyncio.run(oddjob_mcp.mcp.list_tools())
bad = [t.name for t in listed if t.title != oddjob_mcp.MANIFEST[t.name].title]
check("an MCP client is sent the title", listed and not bad, bad)

src = "\n".join(p.read_text(encoding="utf-8") for p in
                (_pathlib.Path(__file__).resolve().parents[1] / "app").rglob("*.py"))
check("no tool in the app is built without a title",
      len(re.findall(r"(?<![\w.])Tool\(\s*\"", src)) == len(re.findall(r"\btitle=\"[^\"]+\",\s*summary=", src)),
      "a Tool(...) needs title= and summary=")
t = _own_packets(None, Tool("n", "d", {}, None, title="T", summary="S."), None)
check("a mission's copy of a tool keeps both", (t.title, t.summary) == ("T", "S."))

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
