"""Sharing one target between engagements.

A shared target is ONE row that belongs to several projects: its
services and findings are the same in each, work from either side is
seen by the other, and either side may leave without taking it away
from the one that stays. Everything that asks "the targets of project
P" has to agree, so this suite reads the host back through the lists,
the detail window, the findings table, the project counts and the
child-id routes, from both sides.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import re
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


def hosts(project, token):
    st, j = call(f"/api/targets?project={project}&limit=500", token=token)
    return {t["host"]: t for t in (j or {}).get("items", [])}


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code, client in (("ACME1", "Acme"), ("ACME2", "Acme"), ("FALCON", "Falcon")):
    call("/api/projects", "POST", {"code": code, "name": code, "client": client},
         token=admin)

H = "shared.acme.example"
call("/api/targets?project=ACME1", "POST", {"host": H}, token=admin)
call("/api/targets?project=ACME1", "POST", {"host": "mine.acme.example"},
     token=admin)
st, v = call("/api/vulns?project=ACME1", "POST",
             {"host": H, "title": "Weak TLS", "severity": "medium"}, token=admin)
check("a finding exists on the host before it is shared", st == 201,
      f"status={st}")

# A user who is admin on ACME2 and nothing on ACME1: what sharing grants
# them is exactly what is being tested.
call("/api/users", "POST",
     {"username": "second", "password": "second-password-1"}, token=admin)
utok = (call("/api/auth/login", "POST",
             {"username": "second", "password": "second-password-1"})[1]
        or {}).get("access_token")
call("/api/projects/ACME2/acl", "POST", {"username": "second", "role": "admin"},
     token=admin)

print("== sharing needs admin on both, and a typed confirm across clients ==")
st, _ = call(f"/api/targets/ACME2/{H}/share", "POST", {"project": "ACME1"},
             token=utok)
check("a host the caller's project does not have cannot be shared from it",
      st == 404, f"status={st}")
st, _ = call(f"/api/targets/ACME1/{H}/share", "POST", {"project": "ACME2"},
             token=utok)
check("no role on the source project: refused", st == 404, f"status={st}")
st, j = call(f"/api/targets/ACME1/{H}/share", "POST", {"project": "FALCON"},
             token=admin)
check("a different client needs the codes typed", st == 428,
      f"status={st} {str(j)[:120]}")
st, j = call(f"/api/targets/ACME1/{H}/share", "POST",
             {"project": "FALCON", "confirm": "ACME1"}, token=admin)
check("...both of them", st == 428, f"status={st}")

st, sh = call(f"/api/targets/ACME1/{H}/share", "POST", {"project": "ACME2"},
              token=admin)
check("the same client shares without a confirmation",
      st == 200 and sh.get("shared_projects") == ["ACME1", "ACME2"],
      f"status={st} {str(sh)[:160]}")
st, _ = call(f"/api/targets/ACME1/{H}/share", "POST", {"project": "ACME2"},
             token=admin)
check("sharing twice is a conflict, not a second link", st == 409,
      f"status={st}")

print("== one live target, seen from both sides ==")
a, b = hosts("ACME1", admin), hosts("ACME2", utok)
check("it is in the holding project's list", H in a, str(list(a)))
check("and in the other project's list, for that project's member",
      H in b, str(list(b)))
check("only the shared host crossed", "mine.acme.example" not in b,
      str(list(b)))
check("the other side's row is labelled as ITS project",
      b.get(H, {}).get("project_code") == "ACME2", str(b.get(H))[:160])
check("and is the same row", b.get(H, {}).get("id") == a.get(H, {}).get("id"),
      "")

st, det = call(f"/api/targets/ACME2/{H}/detail", token=utok)
check("the detail window opens from the other side", st == 200,
      f"status={st} {str(det)[:120]}")
st, vs = call("/api/vulns?project=ACME2&limit=100", token=utok)
titles = [x.get("title") for x in (vs or {}).get("items", [])]
check("its finding is in the other project's findings", "Weak TLS" in titles,
      str(titles))

# Work from the second side lands on the same row and shows on the first.
st, v2 = call("/api/vulns?project=ACME2", "POST",
              {"host": H, "title": "Open admin panel", "severity": "high"},
              token=utok)
check("the other side can file against it", st == 201, f"status={st} {v2}")
st, vs1 = call("/api/vulns?project=ACME1&limit=100", token=admin)
check("and the holding side sees it",
      "Open admin panel" in [x.get("title") for x in (vs1 or {}).get("items", [])],
      "")

# The child-id routes have no project in the path, so their ACL comes
# from the target. A member of the second project must pass it.
vid = (v2 or {}).get("id")
st, _ = call(f"/api/vulns/{vid}/severity", "PATCH", {"severity": "medium"},
             token=utok)
check("a child-id route accepts a role held through the share",
      st in (200, 204), f"status={st}")

st, pl = call("/api/projects?limit=50", token=admin)
by = {p["code"]: p for p in (pl or {}).get("items", [])}
check("the projects list counts it in both",
      by.get("ACME1", {}).get("total_targets") == 2
      and by.get("ACME2", {}).get("total_targets") == 1,
      f"{by.get('ACME1', {}).get('total_targets')} / "
      f"{by.get('ACME2', {}).get('total_targets')}")

print("== a clash is refused rather than doubled ==")
call("/api/targets?project=FALCON", "POST", {"host": "mine.acme.example"},
     token=admin)
st, j = call("/api/targets/ACME1/mine.acme.example/share", "POST",
             {"project": "FALCON", "confirm": "ACME1,FALCON"}, token=admin)
check("a project that already has its own row for the host is refused",
      st == 409 and "already has" in str(j), f"status={st} {str(j)[:120]}")

print("== ...unless asked to merge into it ==")
call("/api/vulns?project=ACME1", "POST",
     {"host": "mine.acme.example", "title": "From ACME1", "severity": "low"},
     token=admin)
call("/api/vulns?project=FALCON", "POST",
     {"host": "mine.acme.example", "title": "From FALCON", "severity": "low"},
     token=admin)
_fid = hosts("FALCON", admin)["mine.acme.example"]["id"]
st, j = call("/api/targets/ACME1/mine.acme.example/share", "POST",
             {"project": "FALCON", "merge": True}, token=admin)
check("merging still needs the cross-client confirm", st == 428, f"status={st}")
st, j = call("/api/targets/ACME1/mine.acme.example/share", "POST",
             {"project": "FALCON", "confirm": "ACME1,FALCON", "merge": True},
             token=admin)
check("with merge=true it folds into the other project's row",
      st == 200 and (j or {}).get("id") == _fid, f"status={st} {str(j)[:160]}")
_a, _f = hosts("ACME1", admin), hosts("FALCON", admin)
check("one live row, seen from both sides",
      _a.get("mine.acme.example", {}).get("id") == _fid
      and _f.get("mine.acme.example", {}).get("id") == _fid,
      f"{_a.get('mine.acme.example', {}).get('id')} / {_fid}")
check("with both sides' findings on it",
      _f.get("mine.acme.example", {}).get("total_vulns") == 2,
      str(_f.get("mine.acme.example"))[:160])
check("and it is listed as shared by both",
      sorted(_f.get("mine.acme.example", {}).get("shared_projects", []))
      == ["ACME1", "FALCON"], str(_f.get("mine.acme.example", {}).get("shared_projects")))
st, j = call("/api/targets?project=ACME2", "POST", {"host": H}, token=utok)
check("adding the host by hand on the other side finds the shared one",
      st in (200, 409), f"status={st} {str(j)[:120]}")
check("...and does not make a second row",
      sum(1 for h in hosts("ACME2", utok) if h == H) == 1, "")

print("== either side leaves; the other keeps it ==")
st, j = call(f"/api/targets/ACME1/{H}/unshare", "POST", {}, token=admin)
check("the HOLDING project can leave", st == 200 and j.get("outcome") == "handed",
      f"status={st} {j}")
check("it is gone from that project", H not in hosts("ACME1", admin), "")
b = hosts("ACME2", utok)
check("and the other has it, findings and all",
      H in b and b[H].get("total_vulns") == 2, str(b.get(H))[:160])
st, j = call(f"/api/targets/ACME2/{H}/unshare", "POST", {}, token=utok)
check("the last project cannot 'unshare' -- that would be a delete",
      st == 409, f"status={st}")

print("== deleting from one side, and deleting a project ==")
st, _ = call(f"/api/targets/ACME2/{H}/share", "POST",
             {"project": "ACME1"}, token=admin)
st, _ = call(f"/api/targets/ACME1/{H}", "DELETE", token=admin)
check("delete from a sharing project succeeds", st == 204, f"status={st}")
check("...and only takes it out of THAT project",
      H not in hosts("ACME1", admin) and H in hosts("ACME2", utok), "")

st, _ = call(f"/api/targets/ACME2/{H}/share", "POST",
             {"project": "ACME1"}, token=admin)
st, pv = call("/api/projects/ACME2/deletion", token=admin)
check("the deletion preview does not count a shared host as lost",
      (pv or {}).get("targets") == 0 and (pv or {}).get("shared_kept") == 1,
      str(pv)[:200])
check("...and says it stays", "not deleted" in (pv or {}).get("shared_warning", ""),
      "")
st, _ = call("/api/projects/ACME2?confirm=ACME2", "DELETE", token=admin)
check("the project that held it can be deleted", st == 204, f"status={st}")
a = hosts("ACME1", admin)
check("and the host survives in the other, with its findings",
      H in a and a[H].get("total_vulns") == 2, str(a.get(H))[:160])

print("== nothing reads targets by the holding project alone ==")
# `Target.project_id == X` misses every shared host. It is allowed only
# where holding is genuinely the question, and those lines say so.
root = _pathlib.Path(__file__).resolve().parents[1] / "app"
bare = []
for f in root.rglob("*.py"):
    if f.name in ("targetshare.py", "models.py"):
        continue
    for i, line in enumerate(f.read_text().splitlines(), 1):
        if re.search(r"Target\.project_id\s*==|Target\.project_id\.in_\(",
                     line) and "holder only" not in line:
            bare.append(f"{f.relative_to(root)}:{i}")
check("every membership question goes through app/targetshare.py",
      not bare, ", ".join(bare[:12]))


print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
