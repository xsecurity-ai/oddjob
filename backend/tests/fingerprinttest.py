"""Oddjob's fingerprint rules, nuclei detections, and the automatic refresh.

Three halves of one ticket: a product no scanner labels (WebFOCUS) has
to reach Known Software deterministically, with evidence that says why;
nuclei's technology templates have to count as observations; and it all
has to arrive without anybody pressing Import inventory.

Part 1 is the rule engine as pure functions. Part 2 drives a server with
the refresh switched on (runtests SUITE_ENV sets a one-second quiet), so
the import -> fingerprint -> inventory chain is watched happening rather
than called by hand.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

import httpx  # noqa: E402

from app import fingerprints as F  # noqa: E402
from app.softwarework import plan  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8014")
ok = fail = 0


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


# The ticket's page, on a placeholder host. Entities as a browser receives
# them, a static bundle token carrying series 9 and a unix build time.
WEBFOCUS = (
    "HTTP/1.1 200 OK\r\nContent-Type: text/html;charset=UTF-8\r\n"
    "Set-Cookie: JSESSIONID=0123ABCD; Path=/ibi_apps; HttpOnly\r\n\r\n"
    "<!DOCTYPE html><html><head><title>ibi&trade; WebFOCUS&reg; Login Page</title>"
    '<link rel="stylesheet" href="/ibi_apps/ibxtools/shared_resources/S9_17411160771F/ibx.css">'
    '<script src="/ibi_apps/ibxtools/ibx/resources/S9_17411160771F/ibx.js"></script>'
    "</head><body><form method=\"post\" action=\"/ibi_apps/service/wf_security_check.jsp\">"
    "<input name=\"IBIB_username\"><input type=\"password\" name=\"IBIB_password\"></form>"
    "<footer>Copyright &copy; 2019-2025. Cloud Software Group</footer></body></html>")
URL = "https://bi.acme.example/ibi_apps/signin"

print("\n--- the rules load and describe themselves ---")
ids = {r.rule.id for r in F.RULES}
check("the WebFOCUS rules ship", {"webfocus-login-page", "webfocus-paths"} <= ids, ids)
check("every rule has a tier and a description",
      all(r.rule.tier in ("strong", "weak") and r.rule.description for r in F.RULES))
check("the revision is stable for the same file", F.REVISION == F.REVISION and len(F.REVISION) == 16)
check("catalog is plain data", json.loads(json.dumps(F.catalog()))[0]["id"])

print("\n--- WebFOCUS ---")
found = F.evaluate(F.exchange(URL, None, WEBFOCUS))
wf = next((m for m in found if m.product == "WebFOCUS"), None)
check("the sign-in page is WebFOCUS", wf is not None, found)
if wf:
    check("...by the strong rule, the weak path rule superseded",
          wf.rule == "webfocus-login-page" and wf.tier == "strong"
          and sum(m.product == "WebFOCUS" for m in found) == 1)
    check("...series 9 is the version, as a family", wf.version == "9"
          and wf.version_kind == "family", (wf.version, wf.version_kind))
    check("...the epoch is a build date beside it, not the version",
          wf.facts.get("build_date") == "2025-03-04"
          and wf.facts.get("build_date_source") == "1741116077", wf.facts)
    check("...the label is Product:version", wf.label == "WebFOCUS:9")
    fields = {e["field"] for e in wf.evidence}
    check("...evidence names what matched", "title" in fields
          and any("S9_17411160771F" in e["snippet"] for e in wf.evidence), wf.evidence)
    check("...the title is read with entities decoded",
          any(e["field"] == "title" and "WebFOCUS® Login Page" in e["snippet"]
              for e in wf.evidence), wf.evidence)
    check("...snippets are truncated",
          all(len(e["snippet"]) <= F.SNIPPET_CAP + 2 for e in wf.evidence))
check("the stored title column is used when a tool reported one",
      any(m.product == "WebFOCUS" for m in F.evaluate(F.exchange(
          URL, "WebFOCUS Login Page", "<html>nothing</html>"))))

# Near misses. Each is one ingredient short of the rule.
mention = "HTTP/1.1 200 OK\r\n\r\n<html><title>Release notes</title>WebFOCUS reports</html>"
check("a page that merely mentions WebFOCUS is not WebFOCUS",
      not F.evaluate(F.exchange("https://www.acme.example/news", None, mention)))
check("a login page for something else is not WebFOCUS",
      not F.evaluate(F.exchange("https://sso.acme.example/", None,
                                "HTTP/1.1 200 OK\r\n\r\n<title>Acme Login Page</title>")))
weak = F.evaluate(F.exchange("https://bi.acme.example/ibi_apps/WFServlet", None,
                             "HTTP/1.1 302 Found\r\nLocation: /ibi_apps/signin\r\n\r\n"))
check("the /ibi_apps/ path alone is only a weak WebFOCUS signal",
      [(m.rule, m.tier, m.version) for m in weak] == [("webfocus-paths", "weak", None)], weak)
bad_epoch = WEBFOCUS.replace("S9_17411160771F", "S9_00000000011F")
m = next(m for m in F.evaluate(F.exchange(URL, None, bad_epoch)) if m.product == "WebFOCUS")
check("an implausible epoch records no build date", "build_date" not in m.facts
      and m.version == "9", m.facts)
check("epoch_to_date bounds", F.epoch_to_date("1741116077") == "2025-03-04"
      and F.epoch_to_date("12") is None and F.epoch_to_date("x") is None)
check("no response, no title, unrelated path: nothing",
      not F.evaluate(F.exchange("https://www.acme.example/", None, None)))

print("\n--- the other shipped rules, and their near misses ---")


def products(url, response, title=None):
    return {(m.product, m.version) for m in F.evaluate(F.exchange(url, title, response))}


tomcat = ("HTTP/1.1 404 \r\nContent-Type: text/html\r\n\r\n<html><head><title>HTTP Status 404 – "
          "Not Found</title></head><body><h3>Apache Tomcat/9.0.65</h3></body></html>")
check("Tomcat error page", products("https://app.acme.example/x", tomcat)
      == {("Apache Tomcat", "9.0.65")})
check("'Tomcat' without the banner is not Tomcat",
      not products("https://app.acme.example/", "HTTP/1.1 200 OK\r\n\r\nApache Tomcat docs"))
check("Jenkins header", products("https://ci.acme.example/login",
      "HTTP/1.1 200 OK\r\nX-Jenkins: 2.426.1\r\nX-Hudson: 1.395\r\n\r\n")
      == {("Jenkins", "2.426.1")})
check("a header that only starts with X-Jenkins is not it",
      not products("https://ci.acme.example/", "HTTP/1.1 200 OK\r\nX-Jenkins-Session: abc\r\n\r\n"))
check("Exchange OWA build header", products("https://mail.acme.example/owa/",
      "HTTP/1.1 200 OK\r\nX-OWA-Version: 15.2.1118.7\r\n\r\n")
      == {("Microsoft Exchange", "15.2.1118.7")})
check("BIG-IP persistence cookie", products("https://www.acme.example/",
      "HTTP/1.1 200 OK\r\nSet-Cookie: BIGipServerpool_web=1677787402.36895.0000; path=/\r\n\r\n")
      == {("F5 BIG-IP", None)})
check("a cookie VALUE mentioning BIGipServer is not the cookie",
      not products("https://www.acme.example/",
                   "HTTP/1.1 200 OK\r\nSet-Cookie: pref=BIGipServer; path=/\r\n\r\n"))
whitelabel = ("HTTP/1.1 404 \r\n\r\n<html><body><h1>Whitelabel Error Page</h1><p>This application "
              "has no explicit mapping for /error, so you are seeing this as a fallback.</p>")
check("Spring Boot whitelabel page", products("https://api.acme.example/", whitelabel)
      == {("Spring Boot", None)})
check("the heading alone is not enough", not products(
    "https://api.acme.example/", "HTTP/1.1 200 OK\r\n\r\n<h1>Whitelabel Error Page</h1>"))
check("a body with no status line is still read",
      products("https://app.acme.example/x", "<h3>Apache Tomcat/10.1.0-M17</h3>")
      == {("Apache Tomcat", "10.1.0-M17")})

print("\n--- a broken rule fails at load, not mid-scan ---")
for why, doc in (
        ("bad regex", [{"id": "x-1", "product": "X", "tier": "strong", "description": "d",
                        "any": [{"field": "body", "pattern": "("}]}]),
        ("colon in product", [{"id": "x-1", "product": "X:1", "tier": "strong",
                               "description": "d", "any": [{"field": "body", "pattern": "x"}]}]),
        ("no matchers", [{"id": "x-1", "product": "X", "tier": "strong", "description": "d"}]),
        ("header without name", [{"id": "x-1", "product": "X", "tier": "strong",
                                  "description": "d",
                                  "any": [{"field": "header", "pattern": "x"}]}]),
        ("transform producing the version", [{
            "id": "x-1", "product": "X", "tier": "strong", "description": "d",
            "any": [{"field": "body", "pattern": "x"}],
            "versions": [{"field": "body", "pattern": "(\\d+)", "transform": "epoch_to_date"}]}]),
        ("missing group", [{"id": "x-1", "product": "X", "tier": "strong", "description": "d",
                            "any": [{"field": "body", "pattern": "x"}],
                            "versions": [{"field": "body", "pattern": "x", "group": 1}]}]),
        ("duplicate id", [{"id": "x-1", "product": "X", "tier": "strong", "description": "d",
                           "any": [{"field": "body", "pattern": "x"}]}] * 2),
        ("unknown key", [{"id": "x-1", "product": "X", "tier": "strong", "description": "d",
                          "any": [{"field": "body", "pattern": "x"}], "severity": "high"}])):
    try:
        F.load(json.dumps(doc))
        check(f"refused: {why}", False)
    except ValueError:
        check(f"refused: {why}", True)

print("\n--- storing a result is idempotent and only ever takes back its own ---")
t1, e1 = plan(json.dumps(["Nginx"]), json.dumps({"hash": {"body_md5": "x"}}), found)
check("labels are added beside other tools'", json.loads(t1)[0] == "Nginx"
      and "WebFOCUS:9" in json.loads(t1))
check("evidence rides in extra, other keys kept", json.loads(e1)["hash"] == {"body_md5": "x"}
      and json.loads(e1)["fingerprints"]["matches"][0]["rule"] == "webfocus-login-page")
t2, e2 = plan(t1, e1, found)
check("the same rules over the same response store the same thing", (t2, e2) == (t1, e1))
t3, e3 = plan(t1, e1, [])
check("a rule that stops matching takes its label, not anyone else's",
      json.loads(t3) == ["Nginx"] and "fingerprints" not in json.loads(e3))
t4, _ = plan(json.dumps(["WebFOCUS:9"]), None, found)
_, e4 = plan(json.dumps(["WebFOCUS:9"]), None, found)
t5, _ = plan(t4, e4, [])
check("a label another tool reported is never removed", json.loads(t5) == ["WebFOCUS:9"])
check("nothing to store stays nothing", plan(None, None, []) == (None, None))


# =====================================================================
# Part 2 -- a live server with the refresh switched on.
# =====================================================================
client = httpx.Client(base_url=BASE, timeout=60)


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


print("\n--- server, users, projects ---")
admin = call("/api/auth/setup", "POST", {"username": "root", "password": "fingerprint-pass-1"}
             ).json()["access_token"]
for name in ("writer", "reader", "outsider"):
    call("/api/users", "POST", {"username": name, "password": "fingerprint-pass-1"}, admin)
tok = {n: call("/api/auth/login", "POST", {"username": n, "password": "fingerprint-pass-1"}
               ).json()["access_token"] for n in ("writer", "reader", "outsider")}
for code in ("ACME", "FALCON"):
    call("/api/projects", "POST", {"code": code, "name": code, "members": [
        {"username": "writer", "role": "user"}, {"username": "reader", "role": "readonly"}]
        if code == "ACME" else []}, admin)

r = call("/api/software/fingerprints")
check("rules need a login", r.status_code in (401, 403), r.status_code)
r = call("/api/software/fingerprints", token=tok["reader"])
body = r.json()
check("any signed-in user can list the rules", r.status_code == 200
      and body["revision"] == F.REVISION and body["total"] == len(F.RULES)
      and any(x["id"] == "webfocus-login-page" for x in body["rules"]), r.text[:200])


def wait_for(fn, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.5)
    return None


def deployments(project="ACME", search=""):
    return call(f"/api/software/deployments?project={project}&search={search}",
                token=admin).json()["items"]


print("\n--- an httpx import reaches Known Software on its own ---")
line = {"url": URL, "input": "bi.acme.example", "host": "bi.acme.example", "port": "443",
        "scheme": "https", "status_code": 200, "title": "ibi™ WebFOCUS® Login Page",
        "webserver": "BigIP", "tech": ["Java"], "method": "GET",
        "request": "GET /ibi_apps/signin HTTP/1.1\r\nHost: bi.acme.example\r\n\r\n",
        "response": WEBFOCUS}
r = call("/api/scans/import?project=ACME", "POST",
         {"content": json.dumps(line), "format": "httpx", "mode": "open"}, admin)
check("httpx exchange imported", r.status_code == 200 and r.json()["urls_created"] >= 1, r.text[:300])
row = wait_for(lambda: next((d for d in deployments(search="WebFOCUS")
                             if d["software"] == "WebFOCUS"), None))
check("WebFOCUS appears in Known Software without anyone importing", row is not None)
if row:
    intel = call(f"/api/software/{row['software_id']}/intel?deployment_id={row['deployment_id']}",
                 token=tok["reader"]).json()
    ev = next((e for e in intel["evidence"] if "webfocus-login-page" in e["source"]), None)
    check("...on the exchange's URL", row["target"] == URL, row["target"])
    check("...with an observation naming the rule", ev is not None, intel["evidence"])
    check("...whose claim keeps the version unverified", ev and "9" in ev["claim"]
          and "Not independently verified" in ev["claim"], ev)
    check("...and no confidence is invented", intel["confidence"] is None)
    if ev:
        detail = call(f"/api/software/{row['software_id']}/artifacts/evidence/{ev['id']}"
                      f"?deployment_id={row['deployment_id']}", token=tok["reader"]
                      ).json()["artifact"]["detail"]
        check("...detail says WHY: rule, tier, snippets", "webfocus-login-page" in detail
              and "strong" in detail and "S9_17411160771F" in detail, detail)
        check("...the build date is a separate fact, not the version",
              "Build date: 2025-03-04" in detail and "not the version" in detail
              and "release family" in detail, detail)
web = call("/api/web?project=ACME&host=bi.acme.example", token=admin).json()["items"]
labelled = [w for w in web if "WebFOCUS:9" in (w.get("tech") or [])]
check("the exchange carries the label beside httpx's own", labelled
      and "Java" in labelled[0]["tech"], [w.get("tech") for w in web])
names = {d["software"] for d in deployments()}
check("the httpx label is still imported on its own", "Java" in names, names)

print("\n--- idempotent ---")
again = call("/api/software/import-inventory?project=ACME", "POST", token=admin).json()
check("a manual import after the refresh adds nothing", again == {
    "created": 0, "updated": 0, "observations": 0}, again)
applied = call("/api/software/fingerprints/run?project=ACME&dry_run=false", "POST",
               token=tok["writer"]).json()
# `evaluated` may not be 0: the page sweep stamps `scanned_at` on the
# row, which is a change and is read again. Reading it again must change
# nothing, which is the claim.
check("applying again changes nothing",
      applied.get("labels_changed") == 0
      and applied.get("inventory", {}).get("observations") == 0, applied)
wf_rows = [d for d in deployments(search="WebFOCUS") if d["software"] == "WebFOCUS"]
check("one deployment, not one per refresh", len(wf_rows) == 1, wf_rows)

print("\n--- the run endpoint and its ACL ---")
dry = call("/api/software/fingerprints/run?project=ACME", "POST", token=tok["reader"])
dj = dry.json()
check("a reader may preview (dry run is the default)", dry.status_code == 200
      and dj["dry_run"] is True and dj["evaluated"] >= 1
      and any(m["rule"] == "webfocus-login-page" and m["url"] == URL for m in dj["matches"]), dj)
check("...and a preview reports the build date", any(
    m.get("facts", {}).get("build_date") == "2025-03-04" for m in dj["matches"]))
check("a reader may not apply", call("/api/software/fingerprints/run?project=ACME&dry_run=false",
      "POST", token=tok["reader"]).status_code == 403)
check("an outsider cannot see the project", call("/api/software/fingerprints/run?project=ACME",
      "POST", token=tok["outsider"]).status_code == 404)
check("nor another project's exchanges", call("/api/software/fingerprints/run?project=FALCON",
      "POST", token=tok["writer"]).status_code == 404)
falcon = call("/api/software/fingerprints/run?project=FALCON", "POST", token=admin).json()
check("matches do not leak across projects", falcon["evaluated"] == 0 and not falcon["matches"])
small = call("/api/software/fingerprints/run?project=ACME&limit=1", "POST", token=admin).json()
check("a preview that read everything says there is no more",
      small["evaluated"] == 1 and small["more"] is False, small)

print("\n--- nuclei technology templates are observations too ---")
nuc = "\n".join(json.dumps(o) for o in (
    {"template-id": "tomcat-detect", "info": {"name": "Apache Tomcat - Detect",
     "severity": "info", "tags": ["tech", "tomcat", "apache"]},
     "host": "app.acme.example", "port": "443", "scheme": "https",
     "matched-at": "https://app.acme.example/", "extracted-results": ["9.0.65"], "type": "http"},
    {"template-id": "tech-detect", "info": {"name": "Wappalyzer Technology Detection",
     "severity": "info", "tags": ["tech"]}, "matcher-name": "nginx",
     "host": "app.acme.example", "port": "443", "scheme": "https",
     "matched-at": "https://app.acme.example/", "type": "http"},
    {"template-id": "CVE-2099-0001", "info": {"name": "Not a technology",
     "severity": "high", "tags": ["cve"]}, "host": "app.acme.example", "port": "443",
     "scheme": "https", "matched-at": "https://app.acme.example/admin", "type": "http"}))
r = call("/api/scans/import?project=ACME", "POST",
         {"content": nuc, "format": "nuclei", "mode": "open"}, admin)
check("nuclei results imported", r.status_code == 200, r.text[:300])
tc = wait_for(lambda: next((d for d in deployments(search="app.acme.example")
                            if d["software"] == "Apache Tomcat" and "://" in d["target"]), None))
check("a tech template's product reaches Known Software", tc is not None,
      [d["software"] for d in deployments()])
if tc:
    intel = call(f"/api/software/{tc['software_id']}/intel?deployment_id={tc['deployment_id']}",
                 token=admin).json()
    ev = next((e for e in intel["evidence"] if "tomcat-detect" in e["source"]), None)
    check("...as a nuclei observation with the extracted version", ev and "9.0.65" in ev["claim"]
          and "Not independently verified" in ev["claim"], intel["evidence"])
    if ev:
        detail = call(f"/api/software/{tc['software_id']}/artifacts/evidence/{ev['id']}"
                      f"?deployment_id={tc['deployment_id']}", token=admin
                      ).json()["artifact"]["detail"]
        check("...marked as the scanner's claim", "Scanner observation" in detail
              and "tomcat-detect" in detail and "not verified" in detail, detail)
ng = wait_for(lambda: next((d for d in deployments(search="app.acme.example")
                            if d["software"].lower() == "nginx" and "://" in d["target"]), None))
check("tech-detect's matcher name is the product", ng is not None)
if ng:
    intel = call(f"/api/software/{ng['software_id']}/intel?deployment_id={ng['deployment_id']}",
                 token=admin).json()
    ev = next((e for e in intel["evidence"] if "tech-detect" in e["source"]), None)
    check("...with no version when the template extracts none",
          ev and "version unknown" in ev["claim"], intel["evidence"])
check("a vulnerability template is not inventory",
      not any("Not a technology" in d["software"] for d in deployments()))
r = call("/api/scans/import?project=ACME", "POST", {"content": json.dumps(
    {"template-id": "jenkins-detect", "info": {"name": "Jenkins Detection", "severity": "info",
     "tags": ["tech", "jenkins"]}, "host": "app.acme.example", "port": "443",
     "scheme": "https", "matched-at": "https://app.acme.example/", "type": "http"}),
    "format": "nuclei", "mode": "open"}, admin)
web = call("/api/web?project=ACME&host=app.acme.example", token=admin).json()["items"]
root = next((w for w in web if w["url"] == "https://app.acme.example/"), None)
check("a later nuclei import adds to the URL's detections rather than replacing them",
      root and {"Apache Tomcat:9.0.65", "nginx", "Jenkins"} <= set(root.get("tech") or []),
      root and root.get("tech"))
# Case-insensitive: the service line may have created "jenkins" first,
# and Known Software groups names without regard to case.
check("...and reaches Known Software too", wait_for(lambda: any(
    d["software"].casefold() == "jenkins" for d in deployments(search="app.acme.example"))))
small = call("/api/software/fingerprints/run?project=ACME&limit=1", "POST", token=admin).json()
check("a capped preview says there is more", small["evaluated"] == 1 and small["more"] is True,
      small)

print("\n--- MCP and the in-product agent ---")
import oddjob_mcp as M  # noqa: E402

os.environ["ODDJOB_URL"] = BASE
os.environ["ODDJOB_API_KEY"] = call("/api/auth/keys?name=fp", "POST", token=admin).json()["key"]
rules = asyncio.run(M.list_fingerprint_rules())
check("MCP lists the rules", rules.get("revision") == F.REVISION, str(rules)[:200])
prev = asyncio.run(M.run_fingerprints("ACME"))
check("MCP previews by default", prev.get("dry_run") is True
      and any(m["product"] == "WebFOCUS" for m in prev["matches"]), str(prev)[:300])
app_ = asyncio.run(M.run_fingerprints("ACME", dry_run=False))
check("MCP applies when asked, idempotently", app_.get("dry_run") is False
      and app_.get("labels_changed") == 0, str(app_)[:300])
check("the MCP apply tool is annotated as a write",
      M.MANIFEST["run_fingerprints"].writes and not M.MANIFEST["list_fingerprint_rules"].writes)


async def in_product():
    from sqlalchemy import select

    from app.agent.tools import build
    from app.db import SessionLocal, engine
    from app.models import Project, User
    async with SessionLocal() as s:
        user = await s.scalar(select(User).where(User.username == "root"))
        acme = await s.scalar(select(Project).where(Project.code == "ACME"))
        reads = {t.name: t for t in build(s, acme, user, False, role="readonly")}
        check("the agent can list rules read-only", "list_fingerprint_rules" in reads
              and "run_fingerprints" not in reads)
        listed = await reads["list_fingerprint_rules"].fn()
        check("...and gets the same catalog", listed.get("revision") == F.REVISION)
        tools = {t.name: t for t in build(s, acme, user, True, role="admin")}
        out = await tools["run_fingerprints"].fn(dry_run=True)
        check("the agent previews through the same handler",
              any(m["product"] == "WebFOCUS" for m in out.get("matches", [])), str(out)[:200])
        ro = {t.name: t for t in build(s, acme, user, True, role="readonly")}
        denied = await ro["run_fingerprints"].fn(dry_run=False)
        check("the agent's apply enforces the project role", denied.get("status") == 403)

        # Several refreshes at once -- the live worker is also running --
        # over a product none of them has created yet. Creating the same
        # dossier twice collides on the unique name; the loser retries,
        # nobody raises, and there is one dossier with one observation.
        from app import softwarework
        r = call("/api/scans/import?project=ACME", "POST", {"content": json.dumps({
            "url": "https://ci.acme.example/login", "host": "ci.acme.example", "port": "443",
            "scheme": "https", "status_code": 200, "method": "GET",
            "response": "HTTP/1.1 200 OK\r\nX-Jenkins: 2.426.1\r\n\r\n<html></html>"}),
            "format": "httpx", "mode": "open"}, admin)
        check("a Jenkins exchange imported", r.status_code == 200, r.text[:200])
        results = await asyncio.gather(*(softwarework.refresh(acme.id) for _ in range(4)),
                                       return_exceptions=True)
        check("concurrent refreshes never raise",
              not any(isinstance(x, BaseException) for x in results), results)
    await engine.dispose()


asyncio.run(in_product())
rows = [d for d in deployments(search="ci.acme.example") if d["software"].casefold() == "jenkins"]
check("...and leave one deployment", len(rows) == 1, rows)
if rows:
    intel = call(f"/api/software/{rows[0]['software_id']}/intel?deployment_id="
                 f"{rows[0]['deployment_id']}", token=admin).json()
    rule_ev = [e for e in intel["evidence"] if "jenkins-header" in e["source"]]
    check("...with the rule's observation recorded once", len(rule_ev) == 1
          and "2.426.1" in rule_ev[0]["claim"], intel["evidence"])

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
