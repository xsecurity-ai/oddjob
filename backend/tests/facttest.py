"""The engagement fact-graph: /api/facts + its hard project isolation.

The roadmap's 3.1 test: a fact written by one worker is readable by another in
the SAME engagement and invisible to a DIFFERENT one. Here two projects stand
in for two engagements; a fact written in one is read back in it (a second
request is "another worker") and is absent from the other. Also proves the
validation refusals and that a non-member cannot read an engagement's memory
at all.
"""
import os

import httpx

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8012")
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


PW = "facts-test-password"
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": PW}).json()["access_token"]
call("/api/users", "POST", {"username": "outsider", "password": PW}, admin)
outsider = call("/api/auth/login", "POST",
                {"username": "outsider", "password": PW}).json()["access_token"]

A = call("/api/projects", "POST", {"name": "Fact A", "code": "FACTA"},
         admin).json()["project"]["code"]
B = call("/api/projects", "POST", {"name": "Fact B", "code": "FACTB"},
         admin).json()["project"]["code"]

print("== a fact written in one engagement is read back in it ==")
r = call(f"/api/facts?project={A}", "POST",
         {"kind": "fact", "subject": "cms1.acme.example",
          "body": "runs Drupal 10.2 behind Akamai"}, admin)
check("write accepted", r.status_code == 200, (r.status_code, r.text[:200]))
call(f"/api/facts?project={A}", "POST",
     {"kind": "intent", "subject": "cms1.acme.example",
      "body": "try the installer-takeover chain next"}, admin)

# "another worker" = a second, independent request against the same project.
got = call(f"/api/facts?project={A}", token=admin).json()
subjects = [f["subject"] for f in got["items"]]
check("the fact is readable by another reader in the same engagement",
      "cms1.acme.example" in subjects, subjects)
check("both kinds came back", got["total"] == 2, got)

print("\n== it is INVISIBLE to a different engagement ==")
other = call(f"/api/facts?project={B}", token=admin).json()
check("project B's memory is empty", other["total"] == 0, other)

print("\n== subject and kind filters ==")
hit = call(f"/api/facts?project={A}&subject=cms1", token=admin).json()
check("subject substring matches", hit["total"] == 2, hit)
miss = call(f"/api/facts?project={A}&subject=nothinghere", token=admin).json()
check("a non-matching subject returns nothing", miss["total"] == 0, miss)
intents = call(f"/api/facts?project={A}&kind=intent", token=admin).json()
check("kind filter narrows to intents",
      intents["total"] == 1 and intents["items"][0]["kind"] == "intent", intents)

print("\n== malformed facts are refused, not stored ==")
check("an unknown kind is 422",
      call(f"/api/facts?project={A}", "POST",
           {"kind": "guess", "subject": "x", "body": "y"}, admin).status_code == 422)
check("an empty subject is 422",
      call(f"/api/facts?project={A}", "POST",
           {"kind": "fact", "subject": "  ", "body": "y"}, admin).status_code == 422)
check("an empty body is 422",
      call(f"/api/facts?project={A}", "POST",
           {"kind": "fact", "subject": "x", "body": ""}, admin).status_code == 422)
check("the refusals wrote nothing",
      call(f"/api/facts?project={A}", token=admin).json()["total"] == 2)

print("\n== a non-member cannot read an engagement's memory ==")
# 404, not 403: existence of the engagement is itself not disclosed.
check("outsider reading FACTA is refused",
      call(f"/api/facts?project={A}", token=outsider).status_code == 404,
      call(f"/api/facts?project={A}", token=outsider).status_code)
check("outsider writing FACTA is refused",
      call(f"/api/facts?project={A}", "POST",
           {"kind": "fact", "subject": "x", "body": "y"},
           outsider).status_code == 404)
check("anonymous is refused", call(f"/api/facts?project={A}").status_code == 401)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
