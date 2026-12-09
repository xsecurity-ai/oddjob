"""Free-text tags on targets, findings and services (app/tags.py).

  * kept exactly as typed (ends trimmed), matched exactly;
  * everything with a tag comes back from one call, narrowable by type;
  * a project only sees and touches its own rows -- and a shared
    target's tags are the same in every engagement it is in;
  * a merge carries the loser's tags to the survivor; a delete takes
    the row's tags with it.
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


def items(project, tag, type=None):
    q = {"project": project, "tag": tag}
    if type: q["type"] = type
    return call("/api/tags/items?" + urllib.parse.urlencode(q), token=admin)


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code in ("TAG", "OTHER"):
    call("/api/projects", "POST", {"code": code, "name": code, "client": "Acme"},
         token=admin)
for h in ("web.acme.example", "db.acme.example", "old.acme.example"):
    call("/api/targets?project=TAG", "POST", {"host": h}, token=admin)
call("/api/targets?project=OTHER", "POST", {"host": "elsewhere.acme.example"},
     token=admin)
st, svc = call("/api/services?project=TAG", "POST",
               {"host": "web.acme.example", "port": 443, "protocol": "tcp",
                "name": "https", "state": "open"}, token=admin)
st, vuln = call("/api/vulns?project=TAG", "POST",
                {"host": "web.acme.example", "title": "Old TLS",
                 "severity": "medium"}, token=admin)
st, vuln2 = call("/api/vulns?project=TAG", "POST",
                 {"host": "db.acme.example", "title": "Default creds",
                  "severity": "high"}, token=admin)
check("setup", svc and vuln and vuln2 and "id" in svc and "id" in vuln,
      f"{str(svc)[:80]} {str(vuln)[:80]}")

print("\n--- tagging ---")
st, j = call("/api/tags?project=TAG", "POST",
             {"type": "target", "hosts": ["web.acme.example", "db.acme.example",
                                          "nope.acme.example"],
              "tags": ["  Phase 2  ", "owned by J / see notes!"]}, token=admin)
check("targets are tagged by host, unknown hosts reported",
      st == 200 and j["matched"] == 2 and j["changed"] == 4
      and j["not_found"] == ["nope.acme.example"], j)
st, j = call("/api/tags?project=TAG", "POST",
             {"type": "target", "hosts": ["web.acme.example"], "tags": ["Phase 2"]},
             token=admin)
check("re-adding a tag is a no-op", st == 200 and j["changed"] == 0, j)
call("/api/tags?project=TAG", "POST",
     {"type": "vuln", "ids": [vuln["id"]], "tags": ["Phase 2"]}, token=admin)
call("/api/tags?project=TAG", "POST",
     {"type": "service", "ids": [svc["id"]], "tags": ["Phase 2", "TLS"]},
     token=admin)
st, j = call("/api/tags?project=TAG", "POST",
             {"type": "vuln", "ids": [vuln2["id"]], "tags": ["   "]}, token=admin)
check("an empty tag is refused", st == 422, st)
st, j = call("/api/tags?project=TAG", "POST",
             {"type": "vuln", "ids": [vuln2["id"]], "tags": ["a\nb"]}, token=admin)
check("a tag is one line", st == 422, st)
st, j = call("/api/tags?project=TAG", "POST",
             {"type": "vuln", "hosts": ["web.acme.example"], "tags": ["x"]},
             token=admin)
check("findings are named by id, not host", st == 422, st)

print("\n--- reading ---")
st, j = call("/api/tags?project=TAG", token=admin)
by = {r["tag"]: r for r in (j or [])}
check("tags are kept as typed, ends trimmed",
      set(by) == {"Phase 2", "owned by J / see notes!", "TLS"}, list(by))
check("counts by type",
      "Phase 2" in by and by["Phase 2"]["target"] == 2
      and by["Phase 2"]["vuln"] == 1 and by["Phase 2"]["service"] == 1
      and by["Phase 2"]["total"] == 4, by.get("Phase 2"))
st, j = items("TAG", "Phase 2")
kinds = sorted((i["type"], i["host"]) for i in (j or {}).get("items", []))
check("everything with a tag, across all three types",
      st == 200 and kinds == [("service", "web.acme.example"),
                              ("target", "db.acme.example"),
                              ("target", "web.acme.example"),
                              ("vuln", "web.acme.example")]
      and j["counts"] == {"target": 2, "vuln": 1, "service": 1}, kinds)
svc_item = next(i for i in j["items"] if i["type"] == "service")
check("each item carries its details and all its tags",
      svc_item["port"] == 443 and svc_item["name"] == "https"
      and svc_item["tags"] == ["Phase 2", "TLS"], svc_item)
st, j = items("TAG", "Phase 2", "vuln")
check("filtered to one type",
      [i["type"] for i in j["items"]] == ["vuln"]
      and j["items"][0]["title"] == "Old TLS" and j["counts"] == {"vuln": 1}, j)
st, j = items("TAG", "phase 2")
check("matching is exact, case included", st == 200 and j["items"] == [], j)
st, j = items("TAG", "owned by J / see notes!")
check("any characters work in a tag", len(j["items"]) == 2, j)
st, j = call("/api/tags?project=TAG&q=Phase", token=admin)
check("tags can be searched by text", [r["tag"] for r in j] == ["Phase 2"], j)
st, j = call("/api/tags/on?project=TAG&type=target&host=web.acme.example",
             token=admin)
check("the tags on one thing", j == ["Phase 2", "owned by J / see notes!"], j)

print("\n--- a page of rows at once (/map) ---")
st, tgts = call("/api/targets?project=TAG&limit=100", token=admin)
byhost = {t["host"]: t["id"] for t in tgts["items"]}
all_ids = ",".join(str(byhost[h]) for h in
                   ("web.acme.example", "db.acme.example", "old.acme.example"))
st, j = call(f"/api/tags/map?project=TAG&type=target&ids={all_ids}", token=admin)
check("the Tags column's one call: tags for a page of rows, keyed by id",
      st == 200
      and j[str(byhost["web.acme.example"])] == ["Phase 2", "owned by J / see notes!"]
      and j[str(byhost["db.acme.example"])] == ["Phase 2", "owned by J / see notes!"], j)
check("a row with no tags is simply absent from the map",
      str(byhost["old.acme.example"]) not in j, list(j))
st, j = call("/api/tags/map?project=OTHER&type=target&ids=" + all_ids, token=admin)
check("the map only shows rows this engagement can see", st == 200 and j == {}, j)

print("\n--- filtering the targets grid by tag ---")


def tfilter(code, items):
    q = urllib.parse.urlencode({"project": code, "filters": json.dumps(items)})
    return call("/api/targets?" + q, token=admin)


def hosts_of(j):
    return sorted(t["host"] for t in (j or {}).get("items", []))


st, j = tfilter("TAG", [{"field": "tag", "op": "is", "value": "Phase 2"}])
check("has a tag", st == 200
      and hosts_of(j) == ["db.acme.example", "web.acme.example"], hosts_of(j))
st, j = tfilter("TAG", [{"field": "tag", "op": "isAnyOf",
                         "value": ["owned by J / see notes!", "nope"]}])
check("has any of a set of tags",
      hosts_of(j) == ["db.acme.example", "web.acme.example"], hosts_of(j))
st, j = tfilter("TAG", [{"field": "tag", "op": "not", "value": "Phase 2"}])
check("does not have a tag", "web.acme.example" not in hosts_of(j)
      and "old.acme.example" in hosts_of(j), hosts_of(j))
st, j = tfilter("TAG", [{"field": "tag", "op": "isNotEmpty"}])
check("has any tag at all",
      hosts_of(j) == ["db.acme.example", "web.acme.example"], hosts_of(j))
st, j = tfilter("TAG", [{"field": "tag", "op": "isEmpty"}])
check("has no tag", hosts_of(j) == ["old.acme.example"], hosts_of(j))

print("\n--- one engagement's rows only ---")
st, j = call("/api/tags?project=OTHER", token=admin)
check("another engagement sees none of these tags", st == 200 and j == [], j)
st, j = call("/api/tags?project=OTHER", "POST",
             {"type": "vuln", "ids": [vuln["id"]], "tags": ["sneaky"]}, token=admin)
check("and cannot tag rows that are not its own",
      st == 200 and j["matched"] == 0 and j["not_found"] == [str(vuln["id"])], j)
st, j = call("/api/targets/TAG/web.acme.example/share", "POST",
             {"project": "OTHER"}, token=admin)
check("(share web.acme.example with OTHER)", st == 200, f"{st} {str(j)[:120]}")
st, j = items("OTHER", "Phase 2", "target")
check("a shared target carries its tags into the other engagement",
      [i["host"] for i in j["items"]] == ["web.acme.example"], j)

print("\n--- removing, merging, deleting ---")
st, j = call("/api/tags/remove?project=TAG", "POST",
             {"type": "service", "ids": [svc["id"]], "tags": ["TLS"]}, token=admin)
check("a tag comes off", st == 200 and j["changed"] == 1, j)
call("/api/tags?project=TAG", "POST",
     {"type": "target", "hosts": ["old.acme.example"],
      "tags": ["Phase 2", "legacy"]}, token=admin)
st, j = call("/api/enumerate/merge?project=TAG&host=old.acme.example", "POST",
             {"into": "db.acme.example", "confirm": True}, token=admin)
check("(merge old.acme.example into db.acme.example)", st == 200,
      f"{st} {str(j)[:160]}")
st, j = call("/api/tags/on?project=TAG&type=target&host=db.acme.example",
             token=admin)
check("a merge carries the loser's tags to the survivor, without doubling",
      j == ["Phase 2", "legacy", "owned by J / see notes!"], j)
st, _ = call(f"/api/vulns/{vuln['id']}?project=TAG", "DELETE", token=admin)
st, j = items("TAG", "Phase 2", "vuln")
check("deleting a finding takes its tags with it",
      j["items"] == [] and j["counts"] == {"vuln": 0}, j)

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
