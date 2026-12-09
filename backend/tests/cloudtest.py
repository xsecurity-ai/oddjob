"""Cloud Ghosts: scope-spawned targets, the AWS account, provisioning, blocks.

Four things ride on this branch and each is asserted where it can be:

  * Scope lines that name ONE host (an fqdn, a single v4 or v6 address)
    become targets the moment they are scoped; ranges, wildcards and
    exclusions never do, and pasting a line again adds nothing.
  * The cloud account is admin-only, and its secret access key is
    write-only: sealed at rest, never echoed, never in the audit log,
    and kept when a PUT leaves it out.
  * Provision / cycle / terminate, in-process against a FAKE fleet. No
    boto3, no AWS account, no network: `cloudaws` takes `fleet=` for
    exactly this, and the HTTP routes that would build a real fleet are
    only driven down paths that refuse before one is built.
  * A Ghost's block report, through the real heartbeat: the blocked
    work goes back to the pool, the reporting Ghost is not handed it
    again while the block stands, another Ghost is, and `cleared` lifts
    it.

The rotation sweep in `main.py`'s lifespan is a closure on a two-minute
startup delay and cannot be reached from here; only the setting that
drives it (`rotate_minutes`) is asserted.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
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

print("\n== ...and nobody below project admin can touch it ==")
for who, tok in (("user", bob), ("readonly", carol)):
    st, r = call(ACCT, token=tok)
    check(f"{who} cannot read the account", st == 403, f"status={st}")
    check(f"{who}'s refusal does not leak the secret",
          SECRET2 not in json.dumps(r) if isinstance(r, (dict, list)) else True)
    st, _ = call(ACCT, "PUT", {"access_key_id": "AKID-HIJACK", "secret_key": "x" * 20},
                 token=tok)
    check(f"{who} cannot set the account", st == 403, f"status={st}")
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
from sqlalchemy import select  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.models import Agent, AgentTask, CloudAccount, GhostBlock, Project  # noqa: E402
from app.routers.agents import BlockReport  # noqa: E402


class FakeFleet:
    """Records every call; never touches a network."""

    def __init__(self):
        self.calls = []
        self.n = 0
        self.fail_launch = False
        self.fail_reassociate = False
        self.fail_terminate = False

    def resolve_ami(self):
        self.calls.append(("resolve_ami",))
        return "ami-resolved0001"

    def launch(self, **kw):
        self.calls.append(("launch", kw))
        if self.fail_launch:
            raise RuntimeError("InsufficientInstanceCapacity (fake)")
        self.n += 1
        return f"i-fake{self.n:04d}"

    def _ip(self):
        self.n += 1
        return f"eipalloc-fake{self.n:04d}", f"203.0.113.{self.n}"

    def allocate_and_associate(self, iid):
        self.calls.append(("allocate_and_associate", iid))
        return self._ip()

    def reassociate(self, iid, old_alloc):
        self.calls.append(("reassociate", iid, old_alloc))
        if self.fail_reassociate:
            raise RuntimeError("AddressLimitExceeded (fake)")
        return self._ip()

    def terminate(self, iid, alloc):
        self.calls.append(("terminate", iid, alloc))
        if self.fail_terminate:
            raise RuntimeError("UnauthorizedOperation (fake)")

    def names(self):
        return [c[0] for c in self.calls]


async def _load(s, code="CLOUD-1"):
    pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
    acct = (await s.execute(select(CloudAccount).where(
        CloudAccount.project_id == pr.id))).scalar_one()
    return pr, acct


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
        f2.fail_launch = True
        bad = await cloudaws.provision(s, pr, acct, 1,
                                       server_url="https://oddjob.acme.example",
                                       fleet=f2)
        res["bad"] = [(a.cloud_state, a.cloud_note, a.cloud_instance_id, a.outbound_ip)
                      for a in bad]
        res["f2"] = list(f2.calls)

        # Ceiling: 2 running now, 4 allowed. The error row does not count.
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
check("no pinned AMI -> resolved once", [c[0] for c in calls].count("resolve_ami") == 1)
launches = [c[1] for c in calls if c[0] == "launch"]
check("launched with the resolved AMI", all(k["ami"] == "ami-resolved0001" for k in launches))
check("user-data carries the server URL and the agent's name",
      all("https://oddjob.acme.example" in k["user_data"] and k["name"] in k["user_data"]
          for k in launches))
check("user-data never carries the AWS secret",
      not any(SECRET in k["user_data"] or SECRET2 in k["user_data"] for k in launches))
check("one launch per agent", len(launches) == 2)
check("a pinned AMI skips the lookup",
      "resolve_ami" not in [c[0] for c in r["f2"]]
      and any(c[0] == "launch" and c[1]["ami"] == "ami-pinned0001" for c in r["f2"]))
bad = r["bad"]
check("a launch exception leaves an 'error' row, not a missing one",
      len(bad) == 1 and bad[0][0] == "error", str(bad))
check("...with a note saying why", bad and "launch failed" in (bad[0][1] or "")
      and "InsufficientInstanceCapacity" in bad[0][1], str(bad))
check("...and no instance or address", bad and bad[0][2] is None and bad[0][3] is None)
check("the ceiling raises CloudError", r["ceiling"] and "ceiling" in r["ceiling"], str(r["ceiling"]))
check("...before any provider call", r["f3"] == [], str(r["f3"]))
check("count 0 raises CloudError", r["zero"] is not None)
check("an error row does not count toward the ceiling", r["fill"] == ["running", "running"],
      str(r["fill"]))
check("full is full", r["full"] is not None and "4" in r["full"], str(r["full"]))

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
        f.n = 100
        ip = await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["first"] = {"ret": ip, "old_ip": old_ip, "ip": a.outbound_ip,
                        "cycles": a.cloud_ip_cycles, "state": a.cloud_state,
                        "src": a.outbound_ip_source, "alloc": a.cloud_eip_alloc_id,
                        "old_alloc": old_alloc, "moved": a.cloud_ip_cycled_at > old_at,
                        "calls": list(f.calls)}
        ip2 = await cloudaws.cycle_ip(s, a, acct, fleet=f)
        await s.refresh(a)
        out["second"] = {"ret": ip2, "cycles": a.cloud_ip_cycles, "calls": list(f.calls)}

        f.fail_reassociate = True
        before = a.outbound_ip
        try:
            await cloudaws.cycle_ip(s, a, acct, fleet=f)
            out["fail"] = None
        except cloudaws.CloudError as e:
            await s.refresh(a)
            out["fail"] = {"msg": str(e), "state": a.cloud_state, "note": a.cloud_note,
                           "ip": a.outbound_ip, "before": before,
                           "cycles": a.cloud_ip_cycles}
        # Put it back so the rest of the suite has a running ghost.
        a.cloud_state = "running"
        a.cloud_note = None
        await s.commit()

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


r = asyncio.run(cycle_section())
f1 = r["first"]
check("cycle_ip returns the new address", f1["ret"] == f1["ip"])
check("outbound_ip changed", f1["ip"] != f1["old_ip"], f"{f1['old_ip']} -> {f1['ip']}")
check("cloud_ip_cycles incremented to 1", f1["cycles"] == 1, str(f1["cycles"]))
check("state back to running, source cloud-cycle",
      f1["state"] == "running" and f1["src"] == "cloud-cycle")
check("the old allocation was handed to reassociate for release",
      any(c[0] == "reassociate" and c[2] == f1["old_alloc"] for c in f1["calls"]),
      str(f1["calls"]))
check("new allocation recorded", f1["alloc"] != f1["old_alloc"])
check("cloud_ip_cycled_at moved forward", f1["moved"])
check("a second cycle increments again", r["second"]["cycles"] == 2)
check("...and releases the FIRST cycle's allocation, not the original",
      r["second"]["calls"][-1][2] == f1["alloc"], str(r["second"]["calls"][-1]))
fl = r["fail"]
check("a reassociate failure raises CloudError", fl is not None)
check("...marks the ghost 'error' with a note",
      fl and fl["state"] == "error" and "ip cycle failed" in (fl["note"] or ""), str(fl))
check("...and does not change the address or the count",
      fl and fl["ip"] == fl["before"] and fl["cycles"] == 2, str(fl))
check("cycle on a ghost with no instance raises CloudError", r["bare"] is not None)
check("fleet_for with no secret raises CloudError", r["ff_none"] is not None)
check("fleet_for with an unopenable secret raises CloudError", r["ff_foreign"] is not None)


async def terminate_section():
    out = {}
    async with SessionLocal() as s:
        _, acct = await _load(s)
        a = await s.get(Agent, OTHER_AID)
        iid, alloc = a.cloud_instance_id, a.cloud_eip_alloc_id
        f = FakeFleet()
        f.fail_terminate = True
        try:
            await cloudaws.terminate(s, a, acct, fleet=f)
            out["fail"] = None
        except cloudaws.CloudError:
            await s.refresh(a)
            out["fail"] = (a.cloud_state, a.cloud_note, a.cloud_eip_alloc_id)
        f.fail_terminate = False
        await cloudaws.terminate(s, a, acct, fleet=f)
        await s.refresh(a)
        out["ok"] = (a.cloud_state, a.cloud_eip_alloc_id, f.calls[-1], iid, alloc)
        bare = Agent(project_id=acct.project_id, name="bare2")
        f2 = FakeFleet()
        await cloudaws.terminate(s, bare, acct, fleet=f2)
        out["bare"] = f2.calls
    return out


r = asyncio.run(terminate_section())
check("a terminate failure is 'error' with a note, the address kept",
      r["fail"] and r["fail"][0] == "error" and "terminate failed" in (r["fail"][1] or "")
      and r["fail"][2], str(r["fail"]))
st_, alloc_after, last, iid, alloc = r["ok"]
check("terminate sets 'terminated'", st_ == "terminated", str(st_))
check("...and drops the allocation id", alloc_after is None)
check("...after asking the fleet to terminate that instance and release that address",
      last == ("terminate", iid, alloc), str(last))
check("terminate of a non-cloud ghost is a no-op", r["bare"] == [])
st, g = call(ACCT, token=admin)
check("live_instances drops to 3 after a terminate",
      (g or {}).get("live_instances") == 3, str((g or {}).get("live_instances")))

print("\n== cloud ghost routes check the role on the GHOST's project ==")
st, _ = call(f"/api/ghosts/cloud/{CLOUD_AID}/cycle", "POST", token=carol)
check("readonly cannot cycle (404, existence not disclosed)", st == 404, f"status={st}")
st, _ = call(f"/api/ghosts/cloud/{CLOUD_AID}/terminate", "POST", token=bob)
check("user cannot terminate", st == 404, f"status={st}")
st, _ = call(f"/api/ghosts/cloud/{CLOUD_AID}/cycle", "POST", token=dave)
check("a non-member cannot cycle", st == 404, f"status={st}")
check("those refusals touched nothing",
      q("SELECT cloud_state FROM agents WHERE id = %s", (CLOUD_AID,))[0][0] == "running")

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

print(f"\n{ok} passed, {fail} failed")
if fail:
    raise SystemExit(1)
