"""The /api/skills catalogue endpoint.

Skills are generic playbooks shipped in the image, not engagement data, so
the endpoint wants a signed-in user but no project scope. The ranking math
is proved pure in skillindextest; this proves the HTTP surface the agent and
the MCP both read: the catalogue carries no bodies, a body comes one at a
time, a missing slug is 404, and an anonymous caller is refused.
"""
import os
import sys

import httpx

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8011")
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)


def check(label, condition, extra=""):
    global ok, fail
    if condition: ok += 1; print(f"  PASS  {label}")
    else: fail += 1; print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


admin = call("/api/auth/setup", "POST", {
    "username": "root", "password": "skills-test-password"}).json()["access_token"]
call("/api/users", "POST", {"username": "reader", "password": "skills-test-password"}, admin)
reader = call("/api/auth/login", "POST", {
    "username": "reader", "password": "skills-test-password"}).json()["access_token"]

print("== auth ==")
check("anonymous is refused", call("/api/skills").status_code == 401,
      call("/api/skills").status_code)

print("\n== catalogue ==")
r = call("/api/skills", token=reader)
check("a plain reader may list", r.status_code == 200, r.status_code)
items = r.json().get("items", [])
slugs = {i["slug"] for i in items}
check("the shipped technique skills are listed",
      {"weak-tls", "exposed-admin-panel", "leaked-api-key-validation"} <= slugs, sorted(slugs))
check("the existing usage guides are listed too",
      {"oddjob-reports", "oddjob-software"} <= slugs, sorted(slugs))
check("rows carry no body (that's what get_skill is for)",
      all("instructions" not in i and "body" not in i for i in items), items[:1])
check("rows carry the index fields",
      all({"name", "description", "triggers", "roe_tier"} <= set(i) for i in items))

print("\n== filter ==")
f = call("/api/skills?q=tls", token=reader).json().get("items", [])
fslugs = {i["slug"] for i in f}
check("q=tls finds weak-tls", "weak-tls" in fslugs, fslugs)
check("q=tls excludes the reports guide", "oddjob-reports" not in fslugs, fslugs)

print("\n== one skill in full ==")
one = call("/api/skills/weak-tls", token=reader)
check("a shipped skill is fetchable", one.status_code == 200, one.status_code)
body = one.json()
check("it carries the methodology body", bool(body.get("instructions")), list(body))
check("it carries the roe_tier", body.get("roe_tier") == "recon", body.get("roe_tier"))
check("it carries triggers", bool(body.get("triggers")), body.get("triggers"))
check("a missing slug is 404", call("/api/skills/nope", token=reader).status_code == 404)

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
