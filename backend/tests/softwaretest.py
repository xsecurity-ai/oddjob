"""Dossier persistence, project isolation, uncertainty, inventory, and handoff."""
import asyncio
import copy
import json
import os
import sys
from pathlib import Path

import httpx

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8011")
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)


def check(label, condition):
    global ok, fail
    if condition: ok += 1; print(f"  PASS  {label}")
    else: fail += 1; print(f"  FAIL  {label}")


def call(path, method="GET", body=None, token=None):
    # No cookie jar: an admin cookie must not mask a missing bearer token.
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


admin = call("/api/auth/setup", "POST", {
    "username": "root", "password": "software-test-password"}).json()["access_token"]
for name in ("writer", "reader", "outsider"):
    call("/api/users", "POST", {"username": name, "password": "software-test-password"}, admin)
tokens = {name: call("/api/auth/login", "POST", {
    "username": name, "password": "software-test-password"}).json()["access_token"]
    for name in ("writer", "reader", "outsider")}
for code in ("ACME", "FALCON"):
    call("/api/projects", "POST", {"code": code, "name": code, "members": [
        {"username": "writer", "role": "user"}, {"username": "reader", "role": "readonly"}
    ] if code == "ACME" else []}, admin)

schema = call("/openapi.json", token=admin).json()
for endpoint in ("/api/software", "/api/software/register", "/api/software/import-inventory"):
    check(f"OpenAPI declares required project for {endpoint}", any(
        p["name"] == "project" and p["in"] == "query" and p.get("required")
        for p in schema["paths"][endpoint]["post"].get("parameters", [])))

doc = {
    "name": "F5 BIG-IP", "vendor": "F5", "summary": "Illustrative research record",
    "evidence": [{"id": "EV-1", "title": "Response comparison", "kind": "inference",
                  "detail": "Two release families match; controls not tested."}],
    "deployments": [
        {"id": "D-1", "endpoint": "gateway.acme.example:443", "version": "15.1.x–16.1.x",
         "confidence": 50, "evidence_ids": ["EV-1"]},
        {"id": "D-2", "endpoint": "sso.acme.example:443", "version": "Unknown"}],
    "attempts": [{"id": "A-1", "method": "Version probe", "outcome": "refused",
                  "result": "403; did not rule out any release", "evidence_ids": ["EV-1"]}],
    "fingerprints": [{"id": "F-1", "name": "Family signature", "revision": "v2",
                      "validation": "2 fixtures, no negative controls", "gaps": "17.x untested"}],
}
check("unauthenticated catalog refused", call("/api/software").status_code in (401, 403))
r = call("/api/software?project=ACME", "POST", doc, tokens["writer"])
check("project writer creates a dossier", r.status_code == 201)
record = r.json(); sid = record["id"]; path = f"/api/software/{sid}"
check("case-insensitive duplicate refused", call("/api/software?project=ACME", "POST",
      {"name": " f5   big-ip "}, admin).status_code == 409)
other = call("/api/software?project=FALCON", "POST", doc, admin).json()
check("same product is independent in another project", other["id"] != sid)
for suffix in ("", "/handoff"):
    check("outsider cannot read dossier" + suffix, call(path + suffix, token=tokens["outsider"]).status_code == 404)
check("all-project catalog is scoped", call("/api/software", token=tokens["reader"]).json()["total"] == 1)
rows = call("/api/software/deployments?project=ACME", token=tokens["reader"]).json()["items"]
check("one line per software deployment", len(rows) == 2 and
      {r["target"] for r in rows} == {"gateway.acme.example:443", "sso.acme.example:443"})
check("inventory text is not presented as a Nuclei-generated version",
      rows[0]["software"] == "F5 BIG-IP" and rows[0]["version"] == "Not established"
      and rows[1]["version"] == "Not established")
check("missing template is explicit", rows[0]["template_id"] is None)
check("new folders always have a blank README entrypoint", record["dossier"]["deployments"][0]
      ["intelligence"]["artifacts"][0]["filename"] == "README.md" and
      record["dossier"]["deployments"][0]["intelligence"]["artifacts"][0]["content"] == "")
check("deployment list respects project access", call("/api/software/deployments", token=tokens["outsider"]).json()["total"] == 0)
check("invisible project catalog refused", call("/api/software?project=FALCON", token=tokens["reader"]).status_code == 404)
check("reader cannot create", call("/api/software?project=ACME", "POST", {"name": "nginx"}, tokens["reader"]).status_code == 403)
check("reader cannot edit", call(path, "PUT", {"revision": 1, "dossier": doc}, tokens["reader"]).status_code == 403)
check("reader cannot delete", call(path + "?revision=1", "DELETE", token=tokens["reader"]).status_code == 403)
for value in (-1, 101, 50.5):
    invalid = copy.deepcopy(doc); invalid["deployments"][0]["confidence"] = value
    check(f"invalid confidence {value} refused", call(path, "PUT", {"revision": 1, "dossier": invalid}, admin).status_code == 422)
invalid = copy.deepcopy(doc); invalid["deployments"][0]["evidence_ids"] = ["missing"]
check("dangling evidence refused", call(path, "PUT", {"revision": 1, "dossier": invalid}, admin).status_code == 422)
check("NUL refused consistently with Postgres", call("/api/software?project=ACME", "POST", {"name": "bad\u0000name"}, admin).status_code == 422)
doc["summary"] = "Research updated"
r = call(path, "PUT", {"revision": 1, "dossier": doc}, tokens["writer"])
check("edit increments revision and persists", r.status_code == 200 and r.json()["revision"] == 2 and call(path, token=admin).json()["dossier"]["summary"] == "Research updated")
check("stale writer cannot overwrite evidence", call(path, "PUT", {"revision": 1, "dossier": doc}, admin).status_code == 409)
check("stale delete cannot remove newer work", call(path + "?revision=1", "DELETE", token=admin).status_code == 409)
h = call(path + "/handoff", token=tokens["reader"]).json()
check("handoff is software target with current revision", h["target_type"] == "software" and h["software"]["revision"] == 2)
saved = h["software"]["dossier"]
check("range and uncertainty survive handoff", saved["deployments"][0]["confidence"] == 50 and saved["deployments"][1]["confidence"] is None)
check("failed methods and validation gaps survive handoff", saved["attempts"][0]["outcome"] == "refused" and saved["fingerprints"][0]["gaps"] == "17.x untested")

call("/api/targets?project=ACME", "POST", {"host": "api.acme.example"}, admin)
service = call("/api/services?project=ACME", "POST", {
    "host": "api.acme.example", "port": 443, "product": "nginx", "version": "1.24.0",
    "confidence": 10, "method": "probed"}, admin).json()
check("reader cannot import inventory", call("/api/software/import-inventory?project=ACME", "POST", token=tokens["reader"]).status_code == 403)
imp = call("/api/software/import-inventory?project=ACME", "POST", token=admin)
check("inventory creates product and evidence", imp.status_code == 200 and imp.json()["created"] == 1 and imp.json()["observations"] == 1)
again = call("/api/software/import-inventory?project=ACME", "POST", token=admin).json()
check("reimport is idempotent", again == {"created": 0, "updated": 0, "observations": 0})
nginx = next(x for x in call("/api/software?project=ACME", token=admin).json()["items"] if x["name"] == "nginx")
ngpath = f"/api/software/{nginx['id']}"
ng = call(ngpath, token=admin).json()
check("scanner confidence is not version confidence", ng["dossier"]["deployments"][0]["confidence"] is None)
ng["dossier"]["deployments"][0]["version"] = "1.24.x–1.26.x"
ng["dossier"]["deployments"][0]["confidence"] = 50
call(ngpath, "PUT", {"revision": ng["revision"], "dossier": ng["dossier"]}, admin)
call(f"/api/services/{service['id']}", "PATCH", {"version": "1.26.2"}, admin)
call("/api/software/import-inventory?project=ACME", "POST", token=admin)
ng = call(ngpath, token=admin).json()
check("new observations preserve research assessment", ng["dossier"]["deployments"][0]["version"] == "1.24.x–1.26.x" and len(ng["dossier"]["evidence"]) == 2)
# Registration and inventory import use the same endpoint identity, regardless of ID format.
manual = call("/api/software/register?project=ACME", "POST", {
    "name": "Registered product", "endpoint": "api.acme.example:443/tcp"}, admin).json()
call(f"/api/software/{manual['software_id']}/intel", "PATCH", {
    "revision": manual["revision"], "deployment_id": manual["deployment_id"],
    "change": {"kind": "file", "filename": "README.md", "content": "Existing research."}}, admin)
call(f"/api/services/{service['id']}", "PATCH", {"product": "Registered product"}, admin)
call("/api/software/import-inventory?project=ACME", "POST", token=admin)
merged = call(f"/api/software/{manual['software_id']}", token=admin).json()["dossier"]
check("import reuses manually registered endpoint and preserves Intel",
      len(merged["deployments"]) == 1 and merged["deployments"][0]["id"] == manual["deployment_id"]
      and merged["deployments"][0]["intelligence"]["artifacts"][0]["content"] == "Existing research."
      and len(merged["deployments"][0]["evidence_ids"]) == 1)
collision = copy.deepcopy(ng["dossier"]); collision["name"] = "F5 BIG-IP"
check("rename collision is a useful conflict", call(ngpath, "PUT", {"revision": ng["revision"], "dossier": collision}, admin).status_code == 409)
check("software deep link serves the SPA", client.get("/projects/ACME/software?tab=handoff", headers={"Authorization": f"Bearer {admin}", "Accept": "text/html"}).status_code == 200)
check("delete dossier succeeds", call(path + "?revision=2", "DELETE", token=admin).status_code == 204)
check("deleted dossier is gone", call(path, token=admin).status_code == 404)

# The same illustrative row used for local review exercises the complete
# template -> observed matcher -> assessment chain over the real API.
fixture = json.loads((Path(__file__).resolve().parents[2] /
                      "scripts/fixtures/known-software.json").read_text())
drupal = next(d for d in fixture if d["name"] == "Drupal")
r = call("/api/software?project=ACME", "POST", drupal, tokens["writer"])
check("row intelligence persists", r.status_code == 201)
record = r.json()
ipath = f"/api/software/{record['id']}"
saved = call(ipath, token=tokens["reader"]).json()["dossier"]
intel = saved["deployments"][0]["intelligence"]
check("research file content retains whitespace", intel["artifacts"][0]["content"] ==
      drupal["deployments"][0]["intelligence"]["artifacts"][0]["content"])
check("YAML retains exact revision contents", intel["templates"][1]["yaml"] ==
      drupal["deployments"][0]["intelligence"]["templates"][1]["yaml"])
check("intelligence is project isolated", call(ipath, token=tokens["outsider"]).status_code == 404)


def current_row():
    return next(x for x in call("/api/software/deployments?project=ACME", token=admin).json()["items"]
                if x["software_id"] == record["id"])


check("current version comes from the matched template range", current_row()["version"] == "≥10.1.0, <10.3.0")
check("confidence belongs to the range claim", current_row()["confidence"] == 50)
check("template shortcut points at the version's supporting revision", current_row()["template_id"] ==
      "TPL-DRUPAL-2" and current_row()["template_has_result"])
check("source and build availability comes from related links", current_row()["source_count"] == 1
      and current_row()["binary_count"] == 1)
catalog = next(x for x in call("/api/software?project=ACME", token=admin).json()["items"]
               if x["id"] == record["id"])
check("catalog uses the same derived assessment", catalog["version_assessments"] == "≥10.1.0, <10.3.0 (50% estimate)")
check("later no-match and failure preserve the assessment", intel["runs"][-1]["outcome"] == "could_not_test"
      and intel["runs"][-2]["outcome"] == "no_match" and intel["current_assessment_id"] == "ASSESS-02")

for run_id in ("RUN-03", "RUN-04", "missing"):
    invalid = copy.deepcopy(saved)
    invalid["deployments"][0]["intelligence"]["assessments"][1]["run_id"] = run_id
    check(f"non-evidence run {run_id} cannot establish version", call(ipath, "PUT", {
        "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
invalid = copy.deepcopy(saved)
invalid["deployments"][0]["intelligence"]["assessments"][1]["matcher"] = "unobserved"
check("unobserved matcher cannot establish version", call(ipath, "PUT", {
    "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
invalid = copy.deepcopy(saved)
invalid["deployments"][0]["intelligence"]["templates"][1]["interpretations"] *= 2
check("ambiguous matcher interpretations refused", call(ipath, "PUT", {
    "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
invalid = copy.deepcopy(saved)
invalid["deployments"][0]["intelligence"]["runs"][0]["artifact_ids"] = ["missing"]
check("missing run artifact refused", call(ipath, "PUT", {
    "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
invalid = copy.deepcopy(saved)
invalid["deployments"][0]["intelligence"]["related_links"][0]["url"] = "javascript:alert(1)"
check("unsafe reference URL refused", call(ipath, "PUT", {
    "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
invalid = copy.deepcopy(saved)
duplicate = copy.deepcopy(invalid["deployments"][0]["intelligence"]["artifacts"][0])
duplicate["id"] = "DUPLICATE-README"
invalid["deployments"][0]["intelligence"]["artifacts"].append(duplicate)
check("duplicate README filenames refused", call(ipath, "PUT", {
    "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)

attached = copy.deepcopy(intel["templates"][-1])
attached["id"] = "TPL-ATTACHED"
attached["source_url"] = "https://templates.acme.example/drupal.yaml"
attached["description"] = "Checks a synthetic header for two candidate versions."
intel["templates"].append(attached)
r = call(ipath, "PUT", {"revision": record["revision"], "dossier": saved}, tokens["writer"])
check("writer can attach a template", r.status_code == 200)
record = r.json()
stored_template = record["dossier"]["deployments"][0]["intelligence"]["templates"][-1]
check("template description and download source survive attachment",
      stored_template["description"] == attached["description"] and
      stored_template["source_url"] == attached["source_url"])
invalid = copy.deepcopy(saved)
invalid["deployments"][0]["intelligence"]["templates"][-1]["source_url"] = "javascript:alert(1)"
check("unsafe template download source refused", call(ipath, "PUT", {
    "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
for field in ("template", "link"):
    for url in ("https://example.com:bad", "https://example.com:99999", "https://exa mple.com"):
        invalid = copy.deepcopy(saved)
        items = invalid["deployments"][0]["intelligence"]
        if field == "template":
            items["templates"][-1]["source_url"] = url
        else:
            items["related_links"][0]["url"] = url
        check(f"malformed {field} URL refused: {url}", call(ipath, "PUT", {
            "revision": record["revision"], "dossier": invalid}, admin).status_code == 422)
check("attachment alone does not change version", current_row()["version"] == "≥10.1.0, <10.3.0")
check("stale attachment cannot overwrite concurrent research", call(ipath, "PUT", {
    "revision": record["revision"] - 1, "dossier": saved}, admin).status_code == 409)

# Separate candidates must remain separate, never collapse into an interval.
intel["runs"].append({"id": "RUN-CANDIDATES", "template_id": attached["id"],
                      "outcome": "matched", "matchers": ["two-candidates"]})
intel["assessments"].append({"id": "ASSESS-CANDIDATES", "run_id": "RUN-CANDIDATES",
                             "matcher": "two-candidates"})
intel["current_assessment_id"] = "ASSESS-CANDIDATES"
r = call(ipath, "PUT", {"revision": record["revision"], "dossier": saved}, admin)
check("alternative candidate assessment accepted", r.status_code == 200)
check("candidate versions remain separate from agent-written confidence", current_row()["version"] ==
      "10.1.8 or 10.2.2" and current_row()["confidence"] == 50)
hand = call(ipath + "/handoff", token=tokens["reader"]).json()["software"]["dossier"]
check("agent handoff includes files templates runs and interpretation", len(
    hand["deployments"][0]["intelligence"]["templates"]) == 5 and
    hand["deployments"][0]["intelligence"]["current_assessment_id"] == "ASSESS-CANDIDATES")
record = r.json()
saved["deployments"][0]["confidence"] = 25
saved["deployments"][0]["reasoning"] = "Agent revises confidence after reviewing missing controls."
saved["deployments"][0]["assessed_by"] = "research-agent"
intel["artifacts"] = [a for a in intel["artifacts"] if a["filename"] != "README.md"]
r = call(ipath, "PUT", {"revision": record["revision"], "dossier": saved}, admin)
check("confidence can change without changing Nuclei version", r.status_code == 200 and
      current_row()["version"] == "10.1.8 or 10.2.2" and current_row()["confidence"] == 25
      and current_row()["confidence_by"] == "research-agent")
readmes = [a for a in r.json()["dossier"]["deployments"][0]["intelligence"]["artifacts"]
           if a["filename"] == "README.md"]
check("omitting README restores a blank entrypoint", len(readmes) == 1 and readmes[0]["content"] == "")
guide = call(ipath + "/handoff", token=tokens["reader"]).json()["guidance"]
check("agent handoff explains progressive disclosure", "README.md" in guide and
      "progressive disclosure" in guide and "Confidence is written independently" in guide)
# Exercise the agent-facing workflow, not merely the registration of tool names.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import oddjob_mcp as M  # noqa: E402
from app.software import FileChange, TemplateChange  # noqa: E402

os.environ["ODDJOB_URL"] = BASE
os.environ["ODDJOB_API_KEY"] = call("/api/auth/keys?name=software-agent", "POST", token=admin).json()["key"]
run = asyncio.run

guide = run(M.software_guide())
check("MCP loads the shipped skill with execution limits", guide.get("skill") == "oddjob-software"
      and guide["nuclei_execution_available"] is False and "README.md" in guide["instructions"])
imported = run(M.get_software_intel(manual["software_id"], manual["deployment_id"]))
evidence = imported["evidence"][0]
check("import entrypoint preserves observation claim and source without bulk detail",
      "1.26.2" in evidence["claim"] and evidence["source"] == f"Service {service['id']}"
      and "detail" not in evidence and "artifact" not in evidence)
evidence_read = run(M.read_software_artifact(manual["software_id"], manual["deployment_id"],
                                          "evidence", evidence["id"]))
check("MCP can inspect imported evidence on demand", "Reported version: 1.26.2" in
      evidence_read["artifact"]["detail"])
sample_did = saved["deployments"][0]["id"]
sample_entry = run(M.get_software_intel(record["id"], sample_did))
check("handoff exposes current assessment and run index without bulk output",
      sample_entry["current_assessment"]["run_id"] == "RUN-CANDIDATES" and
      all("output" not in r for r in sample_entry["runs"]))
run_read = run(M.read_software_artifact(record["id"], sample_did, "run", "RUN-01"))
check("MCP can inspect stored match output on demand", run_read["artifact"]["output"] ==
      intel["runs"][0]["output"])
check("evidence from another deployment is not disclosed", call(
    f"/api/software/{other['id']}/artifacts/evidence/EV-1?deployment_id=D-2",
    token=admin).status_code == 404)
registered = run(M.register_software("ACME", "Agent Product", "agent.acme.example"))
newid, did = registered["software_id"], registered["deployment_id"]
check("agent registration supplies IDs and blank README", registered["readme"]["filename"] == "README.md"
      and registered["readme"]["content"] == "" and registered["version"] == "Not established")
again = run(M.register_software("ACME", "Agent Product", "agent.acme.example"))
check("registering the same deployment reuses it", again["software_id"] == newid
      and again["deployment_id"] == did and again["revision"] == registered["revision"])
listing = run(M.list_known_software("ACME", "agent.acme.example", limit=1))
check("MCP discovery finds the stable row", listing["total"] == 1
      and listing["items"][0]["deployment_id"] == did)
current = run(M.get_software_intel(newid, did))
current = run(M.update_software_intel(newid, current["revision"], did, FileChange(
    kind="file", filename="research.md", content="Detailed comparison evidence.")))
current = run(M.update_software_intel(newid, current["revision"], did, FileChange(
    kind="file", filename="README.md", content="Start here: [Research](research.md).")))
check("entrypoint returns README but only indexes other files", current["readme"]["content"].startswith(
    "Start here:") and all("content" not in f for f in current["files"]))
fileid = next(f["id"] for f in current["files"] if f["filename"] == "research.md")
content = run(M.read_software_artifact(newid, did, "file", fileid))
check("MCP opens only the requested detailed artifact", content["artifact"]["content"] ==
      "Detailed comparison evidence.")
template = copy.deepcopy(attached)
template.pop("id")
current = run(M.update_software_intel(newid, current["revision"], did,
                                    TemplateChange(kind="template", template=template)))
tid = current["templates"][0]["id"]
check("attachment index preserves provenance without dumping YAML", "yaml" not in
      current["templates"][0] and current["templates"][0]["source_url"] == attached["source_url"])
source = run(M.read_software_artifact(newid, did, "template", tid))
check("MCP reads exact YAML but attachment leaves version unestablished",
      source["artifact"]["yaml"] == template["yaml"] and current["version"] == "Not established")
stale = run(M.update_software_intel(newid, current["revision"] - 1, did,
                                  FileChange(kind="file", filename="README.md", content="stale")))
check("MCP stale write returns actionable conflict", stale.get("error") == "HTTP 409"
      and "reread" in stale.get("detail", ""))
# A focused edit has no way to submit scanner runs or a selected version.
bad = call(f"/api/software/{newid}/intel", "PATCH", {"revision": current["revision"],
    "deployment_id": did, "change": {"kind": "version", "version": "99.0"}}, admin)
check("focused agent writes cannot manufacture scanner results", bad.status_code == 422)
for who, status in (("reader", 403), ("outsider", 404)):
    result = call(f"/api/software/{newid}/intel", "PATCH", {"revision": current["revision"],
        "deployment_id": did, "change": {"kind": "file", "filename": "README.md", "content": "x"}},
        tokens[who])
    check(f"focused writes enforce {who} ACL", result.status_code == status)
page = call("/api/software/deployments?project=ACME&limit=1", token=admin).json()
check("catalog advertises remaining rows", page["returned"] == 1 and page["total"] > 1
      and page["next_offset"] == 1)

async def in_product():
    from sqlalchemy import select

    from app.agent.tools import build
    from app.db import SessionLocal, engine
    from app.models import Project, User
    async with SessionLocal() as session:
        user = await session.scalar(select(User).where(User.username == "root"))
        acme = await session.scalar(select(Project).where(Project.code == "ACME"))
        falcon = await session.scalar(select(Project).where(Project.code == "FALCON"))
        offered = {t.name: t for t in build(session, acme, user, True, role="admin")}
        reads = {t.name for t in build(session, acme, user, False, role="readonly")}
        check("software reads are offered without writes", {"software_guide", "list_known_software",
              "get_software_intel", "read_software_artifact"} <= reads and
              "update_software_intel" not in reads)
        entry = await offered["get_software_intel"].fn(software_id=newid, deployment_id=did)
        check("in-product agent gets the same README-first entrypoint", entry["readme"]["content"] ==
              current["readme"]["content"])
        observation = await offered["read_software_artifact"].fn(
            software_id=manual["software_id"], deployment_id=manual["deployment_id"],
            kind="evidence", artifact_id=evidence["id"])
        check("in-product agent can read imported evidence", observation["artifact"]["detail"] ==
              evidence_read["artifact"]["detail"])
        edited = await offered["update_software_intel"].fn(software_id=newid,
            revision=entry["revision"], deployment_id=did,
            change={"kind": "confidence", "confidence": 35, "reasoning": "Independent assessment."})
        check("in-product writes preserve version and record the author", edited["confidence"] == 35
              and edited["version"] == "Not established" and edited["confidence_by"] == "root")
        for pr, scope in ((falcon, None), (None, [falcon.id])):
            confined = {t.name: t for t in build(session, pr, user, False,
                                                 scope_ids=scope, role="admin")}
            denied = await confined["get_software_intel"].fn(software_id=newid, deployment_id=did)
            check("conversation scope cannot widen even for a site admin", denied.get("status") == 404)
        readonly = {t.name: t for t in build(session, acme, user, True, role="readonly")}
        denied = await readonly["register_software"].fn(name="Forbidden", endpoint="x.acme.example")
        check("in-product write handler also enforces project role", denied.get("status") == 403)
    await engine.dispose()

run(in_product())
print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
