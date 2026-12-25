"""Custom skills: who may write them, what is refused, and running one."""
import io
import os
import zipfile

import httpx

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8014")
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


PW = "skills-page-test-password"
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": PW}).json()["access_token"]
code = call("/api/projects", "POST", {"name": "Skills", "code": "SKIL"},
            admin).json()["project"]["code"]
call("/api/users", "POST", {"username": "plain", "password": PW}, admin)
plain = call("/api/auth/login", "POST",
             {"username": "plain", "password": PW}).json()["access_token"]


def md(name="Demo", tier="recon", extra=""):
    return (f"---\nname: {name}\ndescription: A demo playbook.\nroe_tier: {tier}\n"
            f"ghost_tasks:\n  - httpx\n{extra}---\n\n# Do the thing\n")


files = {"SKILL.md": md(), "ref/notes.md": "extra"}
print("== writing a skill is site admin only ==")
r = call("/api/skills/demo", "PUT", {"files": files}, plain)
check("a plain user cannot write one", r.status_code == 403, r.status_code)
r = call("/api/skills/demo", "PUT", {"files": files}, admin)
check("a site admin can", r.status_code == 200, r.text)
r = call("/api/skills/demo", "GET", token=plain).json()
check("anyone signed in reads it", r.get("custom") and "ref/notes.md" in r["files"], r)
r = call("/api/skills/demo?file=ref/notes.md", "GET", token=plain).json()
check("and its other files", r.get("content") == "extra", r)

print("== what is refused ==")
for label, slug, body, want in [
        ("a path that climbs out", "bad", {"SKILL.md": md(), "../x": "y"}, 422),
        ("an absolute path", "bad", {"SKILL.md": md(), "/etc/x": "y"}, 422),
        ("no SKILL.md", "bad", {"a.md": "y"}, 422),
        ("a NUL byte", "bad", {"SKILL.md": md(), "a.md": "\0"}, 422),
        ("an unusable name", "Bad_Name", {"SKILL.md": md()}, 422),
        ("a built-in name", "weak-tls", {"SKILL.md": md()}, 409)]:
    r = call(f"/api/skills/{slug}", "PUT", {"files": body}, admin)
    check(label, r.status_code == want, f"{r.status_code} {r.text[:200]}")
r = call("/api/skills/demo?create=true", "PUT", {"files": files}, admin)
check("creating over an existing one", r.status_code == 409, r.status_code)

r = call("/api/skills/demo/files", "PATCH", {"changes": {"a.md": "1"}}, admin)
r2 = call("/api/skills/demo/files", "PATCH",
          {"changes": {"ref/notes.md": "two", "a.md": None}}, admin)
check("files change one at a time",
      r.status_code == 200 and r2.json()["files"] == ["SKILL.md", "ref/notes.md"], r2.text)
check("a plain user cannot", call("/api/skills/demo/files", "PATCH",
      {"changes": {"a.md": "1"}}, plain).status_code == 403)
check("nor may SKILL.md go", call("/api/skills/demo/files", "PATCH",
      {"changes": {"SKILL.md": None}}, admin).status_code == 422)
call("/api/skills/demo/files", "PATCH", {"changes": {"ref/notes.md": "extra"}}, admin)

print("== upload ==")
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("zipped/SKILL.md", md("Zipped"))
    z.writestr("zipped/scripts/a.py", "print(1)")
    z.writestr("outside.txt", "ignored")


def up(slug, tok, data):
    return client.post(f"/api/skills/upload?slug={slug}",
                       files={"file": ("s.zip", data)},
                       headers={"Authorization": f"Bearer {tok}"})


r = up("zipped", admin, buf.getvalue())
check("a zip installs from its SKILL.md down",
      r.status_code == 201 and r.json()["files"] == ["SKILL.md", "scripts/a.py"], r.text)
check("not a zip is refused", up("junk", admin, b"nope").status_code == 422)
check("nor may a plain user upload", up("z2", plain, buf.getvalue()).status_code == 403)

print("== visibility ==")
r = call("/api/skills/demo/visibility", "PUT",
         {"for_agent": True, "for_mcp": False}, admin)
check("visibility saves", r.status_code == 200, r.text)
check("hidden from MCP", call("/api/skills/demo?via=mcp", token=admin).status_code == 404)
check("still there for the agent",
      call("/api/skills/demo?via=agent", token=admin).status_code == 200)

r = call("/api/skills/oddjob-reports/visibility", "PUT",
         {"for_agent": False, "for_mcp": False}, admin)
check("a product guide cannot be hidden", r.status_code == 409, r.status_code)

print("== running on ghosts ==")


def run(slug, body, tok=admin):
    return call(f"/api/skills/{slug}/run?project={code}", "POST", body, tok)


r = run("demo", {"host": "box.acme.example"})
d = r.json()
check("a recon skill queues at critical priority",
      r.status_code == 200 and d["queued"] == 1, r.text)
t = call(f"/api/ghosts/tasks?project={code}", token=admin).json()
rows = t if isinstance(t, list) else t.get("items") or t.get("tasks")
check("in the top band", [x.get("priority") for x in rows] == ["critical"], rows)
r = run("demo", {"host": "box.acme.example", "ghosts": "all"})
check("'all' with nobody online says so", r.status_code == 409, r.text)
call("/api/skills/act", "PUT", {"files": {"SKILL.md": md("Act", "active")}}, admin)
r = run("act", {"host": "box.acme.example"}).json()
check("an active skill waits for the go", r.get("needs_confirm") and not r["queued"], r)
r = run("act", {"host": "box.acme.example", "confirm": True}).json()
check("and runs with it", r.get("queued") == 1, r)
call("/api/skills/op", "PUT", {"files": {"SKILL.md": md("Op", "operator-go")}}, admin)
r = run("op", {"host": "box.acme.example", "confirm": True})
check("operator-go is never queued", r.status_code == 403, r.text)
check("no project access, no run",
      run("demo", {"host": "box.acme.example"}, plain).status_code in (403, 404))

r = call(f"/api/skills/demo/run?via=ui&project={code}", "POST",
         {"host": "box.acme.example"}, admin)
check("a person can run one hidden from MCP", r.status_code == 200, r.text)
call("/api/skills/req", "PUT", {"files": {"SKILL.md": md().replace("httpx", "replay")}}, admin)
r = run("req", {"host": "box.acme.example"}).json()
check("a kind that needs a request is not queued", not r["queued"] and r["errors"], r)

print("== the call log ==")
call("/api/skills/nothing-here?via=mcp", token=admin)
s = call("/api/skills/stats", token=admin).json()
check("loads are counted", any(x["slug"] == "demo" for x in s["ranking"]), s)
check("misses are listed", any(x["slug"] == "nothing-here" for x in s["missed"]), s)
check("unused ones are listed", "zipped" in s["unused"], s["unused"])
check("stats are site admin only",
      call("/api/skills/stats", token=plain).status_code == 403)

r = call("/api/skills/demo", "DELETE", token=admin)
check("a custom skill deletes", r.status_code == 204, r.text)
check("a built-in one does not",
      call("/api/skills/weak-tls", "DELETE", token=admin).status_code == 404)

print("== the tool catalogue ==")
items = call("/api/tools", token=plain).json()["items"]
by = {t["name"]: t for t in items}
check("lists a tool both surfaces have as one row",
      by.get("list_targets", {}).get("agent")
      and "list_targets" in [m["name"] for m in by["list_targets"]["mcp"]],
      by.get("list_targets"))
check("joins a renamed MCP tool to the agent's",
      "get_target" in [m["name"] for m in by.get("get_host", {}).get("mcp", [])]
      and "get_target" not in by)
check("marks what writes", by["task_ghost"]["writes"] and not by["list_targets"]["writes"])
check("names a required argument", any(a["required"] for a in by["get_host"]["args"]),
      by["get_host"]["args"])
check("a project write is the agent's too", by["task_ghost"]["agent"])
check("as is a tool only the agent has, and the one only offered outside a project",
      "add_exploration_step" in by and "create_project" in by)
check("each surface keeps its own arguments",
      "project" in [a["name"] for a in by["get_host"]["mcp"][0]["args"]]
      and "project" not in [a["name"] for a in by["get_host"]["args"]])
types = {a["name"]: a["type"] for a in by["tag_items"]["args"]}
check("keeps element types and allowed values",
      types["ids"].startswith("array of ") and "|" in types["type"], types)
check("keeps the MCP tool's own description", by["create_project"]["mcp"][0]["description"])
check("needs a sign-in", call("/api/tools").status_code == 401)

print("== the overview ==")
call(f"/api/targets?project={code}", "POST", {"host": "box.acme.example"}, admin)
for title, severity in (("Small", "low"), ("Worst", "critical"), ("Middle", "medium")):
    r = call(f"/api/vulns?project={code}", "POST",
             {"host": "box.acme.example", "title": title, "severity": severity}, admin)
    check(f"a {severity} finding is filed", r.status_code == 201, r.text)
o = call("/api/overview", token=admin).json()
check("top findings are worst first", [f["title"] for f in o["top"]]
      == ["Worst", "Middle", "Small"], o["top"])
check("it answers with every panel",
      {"totals", "tasks", "events", "usage", "ghosts", "map"} <= set(o), list(o))
check("queued work is counted", o["tasks"].get("queued", 0) >= 1, o["tasks"])
o = call("/api/overview", token=plain).json()
check("someone with no project sees nothing of them",
      o["totals"]["targets"] == 0 and not o["tasks"] and not o["findings"] and not o["top"], o)
o = call(f"/api/overview?project={code}", token=plain).json()
check("nor by naming one", not o["tasks"] and not o["events"], o)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
