"""Operator colour tags on targets, and each engagement's legend.

The point is that a colour is a working mark the operator controls:
any of sixteen, settable on one target or a selection, clearable, sorted
and filtered on like any column -- and named per engagement by a legend
the team can edit.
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


def rows(project, token, **q):
    qs = urllib.parse.urlencode({"project": project, "limit": 500, **q})
    st, j = call(f"/api/targets?{qs}", token=token)
    return [(t["host"], t.get("color")) for t in (j or {}).get("items", [])]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "COL", "name": "Colours"}, token=admin)
call("/api/projects", "POST", {"code": "OTH", "name": "Other"}, token=admin)
ids = {}
for h in ("a.acme.example", "b.acme.example", "c.acme.example"):
    st, t = call("/api/targets?project=COL", "POST", {"host": h}, token=admin)
    ids[h] = (t or {}).get("id")
st, o = call("/api/targets?project=OTH", "POST", {"host": "x.acme.example"},
             token=admin)
oid = (o or {}).get("id")

print("== the palette and the legend ==")
st, c = call("/api/projects/COL/target-colors", token=admin)
pal = [p["key"] for p in (c or {}).get("palette", [])]
check("sixteen colours, each with a hex", len(pal) == 16 and len(set(pal)) == 16
      and all(p.get("hex", "").startswith("#") for p in c["palette"]), str(pal))
check("a new project's legend is empty", (c or {}).get("legend") == {}, str(c)[:120])
st, c = call("/api/projects/COL/target-colors", "PUT",
             {"legend": {"green": "Nothing found", "red": "Hacked", "blue": ""}},
             token=admin)
check("the legend can be written", st == 200, f"{st} {str(c)[:120]}")
check("an empty label drops the entry, and it reads back in palette order",
      list((c or {}).get("legend", {}).items())
      == [("red", "Hacked"), ("green", "Nothing found")], str((c or {}).get("legend")))
st, _ = call("/api/projects/COL/target-colors", "PUT",
             {"legend": {"chartreuse": "nope"}}, token=admin)
check("a colour outside the palette is refused", st == 422, str(st))
st, c2 = call("/api/projects/OTH/target-colors", token=admin)
check("each engagement has its own legend", (c2 or {}).get("legend") == {},
      str(c2)[:100])

print("== colouring one target ==")
st, t = call("/api/targets/COL/a.acme.example", "PATCH", {"color": "red"},
             token=admin)
check("a target takes a colour", st == 200 and (t or {}).get("color") == "red",
      f"{st} {str(t)[:120]}")
st, _ = call("/api/targets/COL/a.acme.example", "PATCH", {"color": "mauve"},
             token=admin)
check("an unknown colour is refused", st == 422, str(st))
check("and the list carries it", ("a.acme.example", "red") in rows("COL", admin),
      str(rows("COL", admin)))

print("== colouring a selection ==")
st, r = call("/api/projects/COL/target-colors/apply", "POST",
             {"ids": [ids["b.acme.example"], ids["c.acme.example"], oid],
              "color": "green"}, token=admin)
check("a selection is coloured in one call, only inside this project",
      st == 200 and (r or {}).get("updated") == 2, f"{st} {r}")
check("the other project's target is untouched",
      rows("OTH", admin) == [("x.acme.example", None)], str(rows("OTH", admin)))

print("== sorted and filtered like any column ==")
srt = rows("COL", admin, sort="color", order="desc")
check("sortable by colour", [c for _, c in srt] == ["red", "green", "green"],
      str(srt))
flt = rows("COL", admin, filters=json.dumps(
    [{"field": "color", "op": "equals", "value": "red"}]))
check("filterable by colour", flt == [("a.acme.example", "red")], str(flt))

print("== clearing ==")
st, r = call("/api/projects/COL/target-colors/apply", "POST",
             {"ids": [ids["c.acme.example"]], "color": None}, token=admin)
check("a colour can be cleared", st == 200 and ("c.acme.example", None)
      in rows("COL", admin), str(rows("COL", admin)))

print("== who may ==")
call("/api/users", "POST", {"username": "ro", "password": "ro-password-123"},
     token=admin)
call("/api/projects/COL/acl", "POST", {"username": "ro", "role": "readonly"},
     token=admin)
ro = call("/api/auth/login", "POST",
          {"username": "ro", "password": "ro-password-123"})[1]["access_token"]
st, _ = call("/api/projects/COL/target-colors", token=ro)
check("a reader sees the legend", st == 200, str(st))
st, _ = call("/api/projects/COL/target-colors/apply", "POST",
             {"ids": [ids["a.acme.example"]], "color": "blue"}, token=ro)
check("but cannot colour", st == 403, str(st))
st, _ = call("/api/projects/COL/target-colors", "PUT",
             {"legend": {"blue": "x"}}, token=ro)
check("or rename the legend", st == 403, str(st))

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
