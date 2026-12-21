"""feat-12: engagement templates and project categories (first slice).

Covers: a template seeds a new project's settings, scope, categories and
default description; a create WITHOUT a template is unchanged; category
CRUD, rollups and filtering; a project's category membership; and that
neither the rollup nor a project's categories leak across engagements a
caller cannot see.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8099")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=30) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:200]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for u in ("alice", "bob"):
    call("/api/users", "POST", {"username": u, "password": f"{u}-password-1"}, token=admin)
alice = call("/api/auth/login", "POST",
             {"username": "alice", "password": "alice-password-1"})[1]["access_token"]
bob = call("/api/auth/login", "POST",
           {"username": "bob", "password": "bob-password-1"})[1]["access_token"]

# =====================================================================
print("== creating a template ==")
tpl_body = {
    "settings": {
        "noise_profile": "quiet",
        "max_impact": "read_only",
        "auto_httpx": True,
        "auto_nmap": "top100",
        "validate_secrets": False,
    },
    "scope": ["*.acme.example", "portal.acme.example"],
    "categories": ["Web App", "PCI"],
    "description": "Standard external web application test.",
}
st, tpl = call("/api/templates", "POST",
               {"name": "External Web App", "description": "Our usual webapp test",
                "body": tpl_body}, token=alice)
check("any user can create a template", st == 201, f"status={st} {str(tpl)[:120]}")
check("the slug is derived", (tpl or {}).get("slug") == "external-web-app",
      str((tpl or {}).get("slug")))
check("the preset round-trips", (tpl or {}).get("body", {}).get("settings", {})
      .get("noise_profile") == "quiet", str((tpl or {}).get("body"))[:120])

st, lst = call("/api/templates", token=alice)
check("it lists", any(t["slug"] == "external-web-app" for t in (lst or [])), str(lst)[:120])
check("the list omits the body (fetched per template)",
      all(t.get("body") == {} for t in (lst or [])), str(lst)[:120])

print("\n-- template preset is validated on write --")
check("an unknown settings key is refused",
      call("/api/templates", "POST",
           {"name": "Bad1", "body": {"settings": {"bogus": 1}}}, token=alice)[0] == 422)
check("a bad enum value is refused",
      call("/api/templates", "POST",
           {"name": "Bad2", "body": {"settings": {"noise_profile": "loud"}}},
           token=alice)[0] == 422)
check("a duplicate template name is refused",
      call("/api/templates", "POST",
           {"name": "External Web App", "body": {}}, token=alice)[0] == 409)

# =====================================================================
print("\n== creating a project FROM the template seeds the defaults ==")
st, r = call("/api/projects", "POST",
             {"name": "Acme Portal", "template": "external-web-app"}, token=alice)
check("create-from-template works", st == 201, f"status={st} {str(r)[:120]}")
p = (r or {}).get("project", {})
check("noise profile seeded", p.get("noise_profile") == "quiet", str(p.get("noise_profile")))
check("technique ceiling seeded", p.get("max_impact") == "read_only", str(p.get("max_impact")))
check("a standing order seeded", p.get("auto_httpx") is True, str(p.get("auto_httpx")))
check("auto_nmap seeded", p.get("auto_nmap") == "top100", str(p.get("auto_nmap")))
check("a bool that defaults true was overridden to false",
      p.get("validate_secrets") is False, str(p.get("validate_secrets")))
check("the default description was seeded",
      p.get("description") == "Standard external web application test.",
      str(p.get("description")))
scope_vals = sorted(e["value"] for e in (r or {}).get("scope", []))
check("scope conventions were seeded",
      "portal.acme.example" in scope_vals and "*.acme.example" in scope_vals,
      str(scope_vals))
cat_slugs = sorted(c["slug"] for c in (r or {}).get("categories", []))
check("categories were seeded and returned", cat_slugs == ["pci", "web-app"], str(cat_slugs))

print("\n-- an explicit field overrides the template default --")
st, r2 = call("/api/projects", "POST",
              {"name": "Acme Portal Two", "template": "external-web-app",
               "description": "Bespoke scope, see SOW."}, token=alice)
check("the body's description wins over the template's",
      (r2 or {}).get("project", {}).get("description") == "Bespoke scope, see SOW.",
      str((r2 or {}).get("project", {}).get("description")))

print("\n-- a missing template is an error, not a silent plain create --")
check("an unknown template ref is 404",
      call("/api/projects", "POST",
           {"name": "Nope", "template": "does-not-exist"}, token=alice)[0] == 404)

# =====================================================================
print("\n== a create WITHOUT a template is unchanged ==")
st, r = call("/api/projects", "POST", {"name": "Plain Engagement"}, token=alice)
p = (r or {}).get("project", {})
check("plain create works", st == 201, f"status={st}")
check("noise profile is the default", p.get("noise_profile") == "balanced",
      str(p.get("noise_profile")))
check("technique ceiling is the default", p.get("max_impact") == "destructive",
      str(p.get("max_impact")))
check("the standing order is off", p.get("auto_httpx") is False, str(p.get("auto_httpx")))
check("validate_secrets is the default (true)", p.get("validate_secrets") is True,
      str(p.get("validate_secrets")))
check("no description", not p.get("description"), str(p.get("description")))
check("no categories", (r or {}).get("categories") == [], str((r or {}).get("categories")))

# =====================================================================
print("\n== categories: CRUD, rollups and filtering ==")
st, cats = call("/api/categories", token=alice)
check("the seeded categories now exist", {c["slug"] for c in (cats or [])} >= {"pci", "web-app"},
      str([c["slug"] for c in (cats or [])]))
webapp = next((c for c in cats if c["slug"] == "web-app"), {})
check("the rollup counts the two projects seeded into Web App",
      webapp.get("project_count") == 2, str(webapp.get("project_count")))

st, newc = call("/api/categories", "POST",
                {"name": "Red Team", "color": "#ef4444"}, token=bob)
check("any user can create a category", st == 201, f"status={st} {str(newc)[:100]}")
check("its slug is derived", (newc or {}).get("slug") == "red-team", str(newc))
check("a duplicate category is refused",
      call("/api/categories", "POST", {"name": "red team"}, token=alice)[0] == 409)

print("\n-- editing/deleting a category is site-admin --")
cid = newc["id"]
check("a non-admin cannot rename a category",
      call(f"/api/categories/{cid}", "PATCH", {"name": "Purple Team"}, token=bob)[0] == 403)
st, up = call(f"/api/categories/{cid}", "PATCH", {"name": "Purple Team"}, token=admin)
check("a site admin can rename it", st == 200 and up.get("slug") == "purple-team",
      f"{st} {str(up)[:80]}")
check("a non-admin cannot delete a category",
      call(f"/api/categories/{cid}", "DELETE", token=bob)[0] == 403)
check("a site admin can delete it",
      call(f"/api/categories/{cid}", "DELETE", token=admin)[0] == 204)

print("\n-- filtering projects by category --")
st, flt = call("/api/projects?category=web-app&limit=100", token=alice)
names = {x["name"] for x in (flt or {}).get("items", [])}
check("only Web App projects come back",
      names == {"Acme Portal", "Acme Portal Two"}, str(names))
st, none = call("/api/projects?category=no-such-cat", token=alice)
check("an unknown category filters to nothing (not an error)",
      st == 200 and (none or {}).get("total") == 0, f"status={st} {str(none)[:80]}")

# =====================================================================
print("\n== a project's own category membership ==")
st, mine = call("/api/projects/ACME-PORTAL/categories", token=alice)
check("the seeded project lists its categories",
      sorted(c["slug"] for c in (mine or [])) == ["pci", "web-app"], str(mine))
st, setr = call("/api/projects/ACME-PORTAL/categories", "PUT",
                {"categories": ["pci", "no-such-ref"]}, token=alice)
check("PUT replaces the set and skips unknown refs",
      [c["slug"] for c in (setr or [])] == ["pci"], str(setr))
st, after = call("/api/projects/ACME-PORTAL/categories", token=alice)
check("web-app was removed by the replace",
      [c["slug"] for c in (after or [])] == ["pci"], str(after))
# The sibling project seeded from the same template is untouched.
st, sib = call("/api/projects/ACME-PORTAL-TWO/categories", token=alice)
check("the other project's categories are unchanged (cross-project isolation)",
      sorted(c["slug"] for c in (sib or [])) == ["pci", "web-app"], str(sib))

# =====================================================================
print("\n== rollups do not leak projects a caller cannot see ==")
# bob is not on any of alice's projects.
st, bobcats = call("/api/categories", token=bob)
wa = next((c for c in (bobcats or []) if c["slug"] == "web-app"), {})
check("bob sees the Web App category but counts none of alice's projects",
      wa.get("project_count") == 0, str(wa.get("project_count")))
check("and bob cannot read alice's project's categories",
      call("/api/projects/ACME-PORTAL/categories", token=bob)[0] == 404)

print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
