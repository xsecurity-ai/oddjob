"""Dossier persistence, project isolation, uncertainty, inventory, and handoff."""
import asyncio
import copy
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote

import httpx

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8011")
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)


def check(label, condition, extra=""):
    global ok, fail
    if condition: ok += 1; print(f"  PASS  {label}")
    else: fail += 1; print(f"  FAIL  {label} {extra}")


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
grouped = call("/api/software/versions?project=ACME", token=admin).json()["items"]
ngrow = next(g for g in grouped if g["software"] == "nginx")
pages = call(f"/api/software/versions/pages?software_id={ngrow['software_id']}&version={quote(ngrow['version'])}",
             token=admin).json()
check("one row per product and version expands to its pages",
      ngrow["pages"] == pages["total"] == 1 and pages["items"][0]["target"] == "api.acme.example:443/tcp")
check("grouped view respects project access",
      call("/api/software/versions", token=tokens["outsider"]).json()["total"] == 0)
call("/api/services?project=ACME", "POST", {
    "host": "api.acme.example", "port": 8443, "product": "bigip, hugo", "version": "0.1.0"}, admin)
call("/api/software/import-inventory?project=ACME", "POST", token=admin)
split = {(g["software"], g["version"]) for g in
         call("/api/software/versions?project=ACME", token=admin).json()["items"]}
check("a tag list is one row per product, claiming no shared version",
      {("bigip", "Unknown"), ("hugo", "Unknown")} <= split
      and not any("," in name for name, _ in split), str(split))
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
intel_path = path + "/intel"
check("existing deployments start without an attributed documentation edit",
      call(intel_path + "?deployment_id=D-1", token=tokens["reader"]).json()["documentation"] == {
          "status": "not_started", "notes": "", "updated_by": "", "updated_at": None})
change = {"revision": 2, "deployment_id": "D-1", "change": {
    "kind": "documentation", "status": "documented", "notes": "Release note archived."}}
check("reader cannot edit documentation", call(intel_path, "PATCH", change, tokens["reader"]).status_code == 403)
invalid = copy.deepcopy(change)
invalid["change"]["status"] = "scanned"
check("invalid documentation status refused", call(intel_path, "PATCH", invalid, admin).status_code == 422)
r = call(intel_path, "PATCH", change, tokens["writer"])
updated = r.json()
check("documentation is attributed and does not establish the reported version",
      r.status_code == 200 and updated["documentation"]["updated_by"] == "writer"
      and updated["documentation"]["updated_at"] and updated["version"] == "Not established"
      and updated["reported_version"] == "15.1.x–16.1.x" and updated["confidence"] == 50)
check("stale documentation edit refused", call(intel_path, "PATCH", change, admin).status_code == 409)
catalog_row = next(x for x in call("/api/software?project=ACME", token=admin).json()["items"] if x["id"] == sid)
check("catalog summarizes documented deployments", catalog_row["vendor"] == "F5"
      and catalog_row["deployments"] == 2 and catalog_row["documented"] == 1)
rows = call("/api/software/deployments?project=ACME", token=admin).json()["items"]
check("deployment rows expose documentation status", {r["deployment_id"]: r["documentation_status"]
      for r in rows if r["software_id"] == sid} == {"D-1": "documented", "D-2": "not_started"})
r = call(path, "PUT", {"revision": updated["revision"], "dossier": doc}, tokens["writer"])
check("older dossier writers retain documentation", r.status_code == 200 and
      r.json()["dossier"]["deployments"][0]["documentation"] == updated["documentation"])
check("delete dossier succeeds", call(path + f"?revision={r.json()['revision']}", "DELETE", token=admin).status_code == 204)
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

print("\n== normalization: one product, however it was spelled ==")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import softwarenorm as norm  # noqa: E402

for label, version, cpes, key, clean, vkind in [
    ("Apache httpd", "2.4.49", None, "apache:http_server", "2.4.49", "exact"),
    ("Apache HTTP Server", "2.4.49", None, "apache:http_server", "2.4.49", "exact"),
    ("Apache/2.4.49 (Unix)", None, None, "apache:http_server", "2.4.49", "exact"),
    ("Microsoft-IIS/10.0", None, None, "microsoft:internet_information_services", "10.0", "exact"),
    ("Microsoft IIS httpd", "10.0", None, "microsoft:internet_information_services", "10.0", "exact"),
    ("OpenSSH", "7.4p1 Debian-10+deb9u7", None, "openbsd:openssh", "7.4p1", "exact"),
    ("nginx", "1.18.0-6ubuntu14", None, "f5:nginx", "1.18.0", "exact"),
    ("Lighttpd httpd", "1.4.35", None, "lighttpd:lighttpd", "1.4.35", "exact"),
    ("Apache Tomcat", "9.0.x", None, "apache:tomcat", "9.0", "family"),
    ("PHP", "v8.1.2", None, "php:php", "8.1.2", "exact"),
    ("Acme Widget", None, ["cpe:/a:acme:widget:3.1"], "acme:widget", "3.1", "exact"),
    ("Apache httpd", None, ["cpe:/a:apache:http_server:2.4.52"], "apache:http_server", "2.4.52",
     "exact"),
    ("jQuery", "", None, "jquery:jquery", "", "unknown"),
    ("Apache HTTP Server", "Unknown", None, "apache:http_server", "", "unknown"),
    ("Something Custom", "HTTP/1.1", None, "?:something_custom", "", "unknown"),
    # The ASP.NET CLR build leaks as a version and read as ColdFusion
    # 4.0.x, matching every adobe:coldfusion CVE. The product is still
    # identified; the bogus version is dropped so nothing CVE-matches.
    ("Adobe ColdFusion", "4.0.30319", None, "adobe:coldfusion", "", "unknown"),
    # A real ColdFusion release is unaffected and still matches.
    ("ColdFusion", "2021.0.07.330468", None, "adobe:coldfusion", "2021.0.07.330468", "exact"),
]:
    n = norm.normalize(label, version, cpes)
    check(f"normalize {label!r} {version!r} -> {key} {clean or 'unknown'}",
          (n.product.key, n.version.clean, n.version.kind) == (key, clean, vkind))
check("a distribution build is flagged (backports possible)",
      norm.parse_version("7.4p1 Debian-10+deb9u7").distro
      and norm.parse_version("1.18.0-6ubuntu14").distro == "-6ubuntu14"
      and not norm.parse_version("2.4.49 (Unix)").distro)
check("banner parsing takes name/version tokens and skips protocol versions",
      norm.parse_banner("Server: Apache/2.4.49 (Unix) OpenSSL/1.0.2k HTTP/1.1")
      == [("Apache", "2.4.49"), ("OpenSSL", "1.0.2k")]
      and norm.parse_banner("SSH-2.0-OpenSSH_7.4p1 Debian-10") == [("OpenSSH", "7.4p1")])
for a, b, want in [("2.4.49", "2.4.50", -1), ("2.4.9", "2.4.49", -1), ("2.4", "2.4.0", 0),
                   ("7.4p1", "7.4", 0), ("1.0.2k", "1.0.2", 1), ("1.0.2k", "1.0.2l", -1),
                   ("2.0rc1", "2.0", -1), ("10.0", "8.5", 1), ("1.0.2k", "1.0.2.1", None)]:
    check(f"compare {a} vs {b} = {want}", norm.compare(a, b) == want)
_apache = (("apache", "http_server"),)
_wild = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
for entry, version, want in [
    ({"c": _wild, "si": "2.4.0", "ee": "2.4.50"}, "2.4.49", norm.AFFECTED),
    ({"c": _wild, "si": "2.4.0", "ee": "2.4.50"}, "2.4.50", norm.NOT_AFFECTED),
    ({"c": _wild, "si": "2.4.51"}, "2.4.49", norm.NOT_AFFECTED),
    ({"c": _wild, "si": "2.4.0", "ee": "2.4.50"}, "", norm.ANY_VERSION),
    ({"c": _wild}, "2.4.49", norm.ANY_VERSION),
    ({"c": _wild, "ee": "2.4.50", "v": False}, "2.4.49", None),
    ({"c": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", "ee": "9.9"}, "2.4.49", None),
    ({"c": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "2.4.49", norm.AFFECTED),
    ({"c": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "2.4.48", norm.NOT_AFFECTED),
    ({"c": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "ee": "1.0.2.5"}, "1.0.2k",
     norm.INDETERMINATE),
]:
    cpe = _apache if "apache" in entry["c"] and "tomcat" not in entry["c"] else (
        (("openssl", "openssl"),) if "openssl" in entry["c"] else _apache)
    check(f"range {entry} vs {version or 'no version'} -> {want}",
          norm.entry_verdict(entry, cpe, version) == want)
check("a legacy wildcard row is 'range unknown', never affected",
      norm.legacy_verdict(_wild, _apache, "2.4.49") == norm.RANGE_UNKNOWN)

print("\n== exposure: grouped, correlated, ranked ==")
from _pg import connect  # noqa: E402

call("/api/projects", "POST", {"code": "EXPO", "name": "EXPO", "members": [
    {"username": "writer", "role": "user"}, {"username": "reader", "role": "readonly"}]}, admin)
for host in ("web1.acme.example", "web2.acme.example", "ssh.acme.example",
             "misc.acme.example"):
    call("/api/targets?project=EXPO", "POST", {"host": host}, admin)
for body in (
    {"host": "web1.acme.example", "port": 80, "name": "http", "product": "Apache httpd",
     "version": "2.4.49", "method": "probed"},
    {"host": "ssh.acme.example", "port": 22, "name": "ssh", "product": "OpenSSH",
     "version": "7.4p1 Debian-10+deb9u7", "method": "probed"},
    {"host": "misc.acme.example", "port": 8080, "name": "http", "product": "nginx"},
    {"host": "misc.acme.example", "port": 4433, "name": "ssl", "product": "OpenSSL",
     "version": "1.0.2k", "method": "probed"},
    {"host": "misc.acme.example", "port": 9000, "name": "http",
     "product": "Acme Widget Console"},
):
    check(f"seed service {body['host']}:{body['port']}",
          call("/api/services?project=EXPO", "POST", body, admin).status_code == 201)
# A second spelling of the same product, recorded by hand.
check("seed hand-recorded service", call("/api/services?project=EXPO", "PUT", {
    "host": "web2.acme.example", "port": 443, "product": "Apache", "version": "2.4.49",
    "name": "https", "evidence": "Server: Apache/2.4.49 (Unix)"}, admin).status_code in (200, 201))
# A dossier for the same endpoint as a scanner row must not double it.
call("/api/software/register?project=EXPO", "POST",
     {"name": "Apache HTTP Server", "endpoint": "web1.acme.example:80/tcp"}, admin)

W = "cpe:2.3:a:{}:{}:*:*:*:*:*:*:*:*"


def _cve(cid, vendor, product, cvss, ranges, *, kev=False, epss=None, legacy=None):
    cpes = legacy or [r["c"] for r in ranges]
    return (cid, cvss, json.dumps(cpes), None if legacy else json.dumps(ranges),
            f"{vendor} {product}".replace("_", " "), kev, epss, f"Test record {cid}")


_cves = [
    _cve("CVE-2099-1001", "apache", "http_server", 7.5,
         [{"c": W.format("apache", "http_server"), "v": True, "si": "2.4.49", "ei": "2.4.49"}],
         kev=True, epss=0.9),
    _cve("CVE-2099-1002", "apache", "http_server", 9.8,
         [{"c": W.format("apache", "http_server"), "v": True, "ee": "2.4.50"}]),
    _cve("CVE-2099-1003", "apache", "http_server", 9.9,
         [{"c": W.format("apache", "http_server"), "v": True, "si": "2.4.51", "ee": "2.4.60"}],
         kev=True),
    _cve("CVE-2099-1004", "apache", "http_server", 10.0, [],
         legacy=[W.format("apache", "http_server")]),
    _cve("CVE-2099-1005", "apache", "http_server", 5.0, [],
         legacy=["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]),
    _cve("CVE-2099-1006", "f5", "nginx", 9.8,
         [{"c": W.format("f5", "nginx"), "v": True, "ee": "1.99.0"}], kev=True),
    _cve("CVE-2099-1007", "openssl", "openssl", 7.0,
         [{"c": W.format("openssl", "openssl"), "v": True, "ee": "1.0.2.5"}]),
    _cve("CVE-2099-1008", "openbsd", "openssh", 5.3,
         [{"c": W.format("openbsd", "openssh"), "v": True, "ee": "7.5"}]),
]
with connect() as con:
    for row in _cves:
        con.execute("INSERT INTO cve_records (id, cvss_score, cpes, cpe_ranges, products, kev, "
                    "epss, summary) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", row)
    con.execute("INSERT INTO exploits (id, title, cves, verified) VALUES "
                "(990001, 'Acme test exploit', 'CVE-2099-1001', true), "
                "(990002, 'Substring trap', 'CVE-2099-10010', false)")

ex = call("/api/software/exposure?project=EXPO", token=tokens["reader"])
check("reader reads exposure", ex.status_code == 200, )
ex = ex.json()
items = {i["key"]: i for i in ex["items"]}
ap = items.get("apache:http_server@2.4.49")
check("three spellings of Apache are one row across two hosts",
      ap is not None and ap["hosts"] == ["web1.acme.example", "web2.acme.example"]
      and len(ap["endpoints"]) == 2)
check("a dossier for a scanned endpoint is deduped, and links back to Intel",
      ap and any(e["software_id"] and e["deployment_id"] for e in ap["endpoints"]
                 if e["host"] == "web1.acme.example"))
got = {c["cve"] for c in (ap or {}).get("affected", [])}
check("CVEs whose range contains 2.4.49 are affected (bounds and legacy exact CPE)",
      got == {"CVE-2099-1001", "CVE-2099-1002", "CVE-2099-1005"})
check("out-of-range CVE is not claimed, even a KEV one", "CVE-2099-1003" not in got)
check("a legacy wildcard CPE is product-level, not a match", ap and ap["product_level_cves"] == 1
      and ap["ranges_missing"] == 2)
check("KEV, max CVSS and exploit availability ride on the row",
      ap and ap["kev"] and ap["max_cvss"] == 9.8 and
      [x["edb_id"] for x in ap["exploits"]] == [990001])
check("an exploit naming CVE-2099-10010 is not an exploit for CVE-2099-1001",
      ap and all(x["edb_id"] != 990002 for x in ap["exploits"]))
check("affected CVEs are KEV-first", ap and ap["affected"][0]["cve"] == "CVE-2099-1001"
      and ap["affected"][0]["exploit"])
check("Apache ranks first, critical, with reasons in words",
      ex["items"][0]["key"] == "apache:http_server@2.4.49" and ap["tier"] == "critical"
      and any("KEV" in r for r in ap["reasons"]))
ng = items.get("f5:nginx@?")
check("version unknown is never scored as vulnerable, even beside a KEV CVE",
      ng is not None and ng["affected"] == [] and ng["priority"] == 0
      and ng["product_level_cves"] == 1 and any("version unknown" in r for r in ng["reasons"]))
ssl = items.get("openssl:openssl@1.0.2k")
check("an uncomparable bound is indeterminate, not affected",
      ssl and ssl["affected"] == [] and [c["cve"] for c in ssl["indeterminate"]]
      == ["CVE-2099-1007"] and ssl["priority"] == 5)
ssh = items.get("openbsd:openssh@7.4p1")
check("a distribution build is matched but its confidence says backports are possible",
      ssh and ssh["version_confidence"] == "distro build" and ssh["affected_total"] == 1
      and 0 < ssh["priority"] < ap["priority"])
check("version-less unmapped labels are hidden by default",
      not any("acme_widget" in k for k in items) and ex["hidden_noise"] >= 1)
noisy = call("/api/software/exposure?project=EXPO&include_noise=true", token=admin).json()
check("...and shown on request", any(i["key"].startswith("?:acme_widget") and i["noise"]
                                     for i in noisy["items"]))
pri = [i["priority"] for i in ex["items"]]
check("rows are ordered by priority", pri == sorted(pri, reverse=True))
hi = call("/api/software/exposure?project=EXPO&min_priority=45", token=admin).json()
check("min_priority filters", [i["key"] for i in hi["items"]] == ["apache:http_server@2.4.49"])
check("feed status and caveat travel with the answer", "feeds" in ex and "Ranked" in ex["caveat"])
check("outsider cannot read exposure", call("/api/software/exposure?project=EXPO",
                                            token=tokens["outsider"]).status_code in (403, 404))
check("exposure requires a project", call("/api/software/exposure",
                                          token=admin).status_code == 422)
cf = ap["confirm"]
check("a nuclei confirmation is ready for the affected CVEs on the right endpoints",
      cf["kind"] == "nuclei_confirm"
      and cf["args"]["targets"] == ["http://web1.acme.example:80", "https://web2.acme.example:443"]
      and "-id CVE-2099-1001,CVE-2099-1002,CVE-2099-1005" in cf["args"]["extra"])
check("no confirmation is offered where nothing is suspected", ng["confirm"] is None)
r = call("/api/ghosts/tasks?project=EXPO", "POST", {"kind": cf["kind"], "args": cf["args"]},
         tokens["reader"])
check("a reader cannot queue the confirmation", r.status_code == 403)
r = call("/api/ghosts/tasks?project=EXPO", "POST", {"kind": cf["kind"], "args": cf["args"]},
         tokens["writer"])
check("a writer queues it through the normal task route", r.status_code == 201
      and r.json()["kind"] == "nuclei_confirm", r.text[:300])
call("/api/projects/EXPO/scope", "POST", {"lines": ["web1.acme.example"]}, admin)
r = call("/api/ghosts/tasks?project=EXPO", "POST", {"kind": cf["kind"], "args": cf["args"]},
         tokens["writer"])
check("the scope gate still refuses an endpoint outside scope", r.status_code in (403, 422),
      )
check("deployments carry the reported version beside the established one",
      any(d.get("reported_version") == "Unknown" for d in call(
          "/api/software/deployments?project=EXPO", token=admin).json()["items"]))


# add_observation's O(1) index path (used by import_inventory) must decide
# IDENTICALLY to the linear scan it falls back to -- the fix for the
# quadratic software-refresh spin changes cost, never the result. Replay the
# same observations, in the same order, through both and require identical
# dossiers. Many observations land on a handful of endpoints and every one is
# seen twice, so this drives both the dedup branch and the deployment-reuse
# branch the index is meant to accelerate.
from datetime import UTC as _UTC  # noqa: E402
from datetime import datetime as _dt  # noqa: E402

from app.software import Dossier as _Dossier  # noqa: E402
from app.software import add_observation as _add_obs  # noqa: E402

_obs_stream = []
for _i in range(60):
    row = (f"prod{_i % 3}", f"https://h{_i % 5}.acme.example/", f"v{_i % 4}",
           f"src{_i % 2}", _dt(2026, 1, 1, tzinfo=_UTC), f"detail {_i}")
    _obs_stream.append(row)
    _obs_stream.append(row)        # the same observation again: a duplicate

_linear: dict = {}
_indexed: dict = {}
_ev_seen: dict = {}
_dep_idx: dict = {}
for _name, _ep, _ver, _src, _obs, _det in _obs_stream:
    _dl = _linear.setdefault(_name, _Dossier(name=_name))
    _add_obs(_dl, _ep, _ver, _src, _obs, _det)
    _di = _indexed.setdefault(_name, _Dossier(name=_name))
    if _name not in _ev_seen:
        _ev_seen[_name] = {e.id for e in _di.evidence}
        _dep_idx[_name] = {dp.endpoint: dp for dp in _di.deployments}
    _add_obs(_di, _ep, _ver, _src, _obs, _det,
             seen_ev=_ev_seen[_name], dep_by_ep=_dep_idx[_name])


def _shape(doc):
    # only the fields add_observation sets, so the comparison does not depend
    # on default-constructed intelligence/documentation sub-objects.
    ev = sorted((e.id, e.source, e.applies_to, e.detail) for e in doc.evidence)
    dep = sorted((d.endpoint, d.version, tuple(d.evidence_ids)) for d in doc.deployments)
    return (ev, dep)


check("add_observation indexed and linear paths produce identical dossiers",
      {k: _shape(v) for k, v in _indexed.items()}
      == {k: _shape(v) for k, v in _linear.items()},
      f"{sorted(_indexed)} vs {sorted(_linear)}")
_p0 = _indexed["prod0"]
check("the duplicate observations were deduped under the index",
      len(_p0.evidence) == len({e.id for e in _p0.evidence})
      and len(_p0.deployments) == len({d.endpoint for d in _p0.deployments})
      and len(_p0.deployments) <= 5,
      f"ev={len(_p0.evidence)} dep={len(_p0.deployments)}")


# A dossier must never grow an observation list past the model's cap.
# add_observation appended without bound, so a product observed past the cap on
# a large or flooded project overflowed Dossier.evidence and then failed the
# re-validation import_inventory runs before persisting -- which blocked that
# whole project's software inventory from updating (seen in production: a
# product whose evidence reached 11000 against the 10000 cap). Fill a
# dossier exactly to the cap, then prove a further observation is refused and
# the dossier still re-validates the way import_inventory's persist step does.
from app.software import _OBSERVATION_LIST_CAP as _CAP  # noqa: E402

_sat = _Dossier(name="saturated")
_sat_seen: set = set()
_sat_deps: dict = {}
_all_added = True
for _j in range(_CAP):
    if not _add_obs(_sat, f"https://e{_j}.acme.example/", "v1", "scan",
                    _dt(2026, 1, 1, tzinfo=_UTC), f"obs {_j}",
                    seen_ev=_sat_seen, dep_by_ep=_sat_deps):
        _all_added = False
check("a dossier fills exactly to the observation cap", _all_added and len(_sat.evidence) == _CAP)
_overflow = _add_obs(_sat, "https://overflow.acme.example/", "v1", "scan",
                     _dt(2026, 1, 2, tzinfo=_UTC), "one past the cap",
                     seen_ev=_sat_seen, dep_by_ep=_sat_deps)
check("add_observation refuses to overflow a saturated dossier",
      _overflow is False and len(_sat.evidence) == _CAP)
check("a cap-sized dossier still re-validates (import_inventory's persist step)",
      len(_Dossier.model_validate(_sat.model_dump()).evidence) == _CAP)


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
        expo = await session.scalar(select(Project).where(Project.code == "EXPO"))
        ro = {t.name: t for t in build(session, expo, user, False, role="readonly")}
        check("software_exposure is offered read-only", "software_exposure" in ro)
        agent_view = await ro["software_exposure"].fn(min_priority=0)
        check("the agent sees the same ranking as HTTP",
              [i["key"] for i in agent_view["items"]] == [i["key"] for i in ex["items"]])
        none = {t.name: t for t in build(session, None, user, False, role="admin")}
        check("exposure needs a selected engagement",
              "error" in await none["software_exposure"].fn())
        readonly = {t.name: t for t in build(session, acme, user, True, role="readonly")}
        denied = await readonly["register_software"].fn(name="Forbidden", endpoint="x.acme.example")
        check("in-product write handler also enforces project role", denied.get("status") == 403)
    await engine.dispose()

run(in_product())

# --- deployments: paging is consistent, and a write is seen at once ---
# list_deployments caches the built list across the pages of one inventory load
# (a large project was re-scanning every dossier per page). The cache must slice
# the pages correctly and must not outlive a write.
full = call("/api/software/deployments?project=ACME&limit=10000", token=admin).json()
total = full["total"]
check("deployments reports a total and returns every row in one page",
      total > 0 and len(full["items"]) == total and full["next_offset"] is None)

paged, off = [], 0
while off is not None:
    pg = call(f"/api/software/deployments?project=ACME&limit=1&offset={off}", token=admin).json()
    paged += pg["items"]
    check(f"page at offset {off} reports the same total", pg["total"] == total)
    off = pg["next_offset"]
check("paging in ones reassembles the whole list exactly once (cached slices are correct)",
      sorted(r["id"] for r in paged) == sorted(r["id"] for r in full["items"]))

# A newly registered deployment must appear on the very next read -- the write
# path invalidates the cache rather than leaving it stale for the TTL.
call("/api/software/deployments?project=ACME", token=admin)   # warm the cache
call("/api/targets?project=ACME", "POST", {"host": "cache.acme.example"}, admin)
call("/api/software/register?project=ACME", "POST", {
    "name": "Cache-buster", "endpoint": "cache.acme.example:443/tcp"}, admin)
after = call("/api/software/deployments?project=ACME&limit=10000", token=admin).json()
check("a registered deployment is visible immediately (write invalidates the cache)",
      after["total"] == total + 1
      and any(r["software"] == "Cache-buster" for r in after["items"]))

# The catalog list (list_software) is cached the same way and cleared by the
# same write path. Warm it, add a record, and it must show on the next read
# rather than waiting out the TTL.
cat_before = call("/api/software?project=ACME", token=admin).json()
call("/api/software?project=ACME", token=admin)   # warm the cache
call("/api/software?project=ACME", "POST",
     {**doc, "name": "Catalog-buster"}, admin)
cat_after = call("/api/software?project=ACME", token=admin).json()
check("a new catalog entry is visible immediately (write invalidates the catalog cache)",
      cat_after["total"] == cat_before["total"] + 1
      and any(r["name"] == "Catalog-buster" for r in cat_after["items"]))

print("== a library version recorded by hand (#53) ==")
LIB = "https://cache.acme.example/js/jquery.prettyPhoto.js?v=11.4.14"
VER = "/api/web/assets/version?project=ACME"
seen = {"url": LIB, "version": "3.1.6", "evidence": "Header: Version: 3.1.6"}
r = call(VER, "POST", seen, admin)
check("a file no crawl has seen needs the page that loads it", r.status_code == 404
      and "page" in r.text)
seen |= {"page": "https://cache.acme.example/", "name": "jquery.prettyPhoto"}
check("a version needs evidence",
      call(VER, "POST", {**seen, "evidence": " "}, admin).status_code == 422)
check("a reader records none", call(VER, "POST", seen, tokens["reader"]).status_code == 403)
r = call(VER, "POST", seen, tokens["writer"])
check("with both it is recorded", r.status_code == 200
      and r.json()["version_source"] == "person", r.text[:200])
one = call(f"/api/web/assets/{r.json()['id']}", token=admin).json()
check("the asset says who vouches and with what", one["version"] == "3.1.6"
      and one["version_evidence"] == "Header: Version: 3.1.6"
      and one["loaded_by"] == ["https://cache.acme.example/"])
call("/api/software/import-inventory?project=ACME", "POST", token=admin)
rows = call("/api/software/deployments?project=ACME&limit=10000", token=admin).json()["items"]
mine = [r for r in rows if r["software"] == "jquery.prettyPhoto"]
check("Known Software has it at that version", [r["reported_version"] for r in mine] == ["3.1.6"],
      str(mine)[:200])
r = call(VER, "POST", {**seen, "version": ""}, admin)
check("an empty version takes it back", r.status_code == 200 and r.json()["version"] is None)
check("...once", call(VER, "POST", {**seen, "version": ""}, admin).status_code == 409)

print("== the software cleanup (#13) ==")
CLEAN = "/api/software/cleanup"
check("only a site admin sees the preview",
      call(f"{CLEAN}/preview?project=ACME", token=tokens["writer"]).status_code == 403)
r = call(f"{CLEAN}/preview?project=ACME", token=admin)
check("the preview counts per project", r.status_code == 200
      and r.json()["projects"][0]["project"] == "ACME"
      and "would_remove" in r.json()["projects"][0], r.text[:200])
check("...one at a time: it has to be named",
      call(f"{CLEAN}/preview", token=admin).status_code == 422)
check("a cleanup needs the project's code",
      call(f"{CLEAN}?project=ACME", "POST", {"confirm": "yes"}, admin).status_code == 422)
r = call(f"{CLEAN}?project=ACME", "POST", {"confirm": "ACME"}, admin)
check("with it, it runs to the end", r.status_code == 200 and r.json()["done"], r.text[:200])
check("an unknown run cannot be exported or restored",
      call(f"{CLEAN}/runs/{'0' * 32}/export", token=admin).status_code == 404
      and call(f"{CLEAN}/runs/{'0' * 32}/restore", "POST", {}, admin).status_code == 404)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
