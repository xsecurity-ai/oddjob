"""DigitalOcean, Google Cloud and Azure Ghost fleets.

No cloud account and no network: the real fleet classes and the real
orchestration (`cloudaws.provision` / `cycle_ip` / `terminate` /
`sweep_addresses`, `autoscale.autoscale_sweep`) run over fake APIs behind
`httpx.MockTransport`. The fakes hold state and enforce the rules that
matter (one reserved IP per Droplet, no delete of an attached Azure address,
an access config must be deleted before another is added). What they cannot
show is that the real APIs agree with them.

The account routes are driven over HTTP against the live test server, only
down paths that call no provider.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import itertools
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

import httpx
from _pg import connect
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode(); r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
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


from sqlalchemy import select  # noqa: E402

from app import autoscale, cloudaws, cloudcrypto, fleets  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.fleets import base  # noqa: E402
from app.models import Agent, AgentTask, CloudAccount, Project  # noqa: E402

GUID = "11111111-2222-3333-4444-555555555555"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()).decode()
GCP_KEY = json.dumps({"client_email": "ghosts@acme-test.iam.gserviceaccount.com",
                      "private_key": KEY, "project_id": "acme-test",
                      "token_uri": "https://evil.acme.example/token"})
DO_TOKEN = "dop_v1_synthetic_do_token"
AZ_SECRET = "synthetic-azure-client-secret"
SECRETS = (DO_TOKEN, AZ_SECRET, KEY.splitlines()[1])
IID = base.install_id()
_n = itertools.count(1)


def new_ip():
    n = next(_n)
    return f"198.51.100.{n}" if n < 250 else f"203.0.113.{n - 249}"


def reply(status, body=None, headers=None):
    return httpx.Response(status, json=body, headers=headers) if body is not None \
        else httpx.Response(status, headers=headers)


# ------------------------------------------------------------- DigitalOcean
class FakeDO:
    def __init__(self):
        self.droplets, self.ips, self.firewalls, self.projects = {}, {}, {}, {}
        self.log, self.bodies = [], []
        self.ip_limit, self.droplet_limit = 10, 10
        self.fail_delete = set()
        # Somebody else's, which nothing may touch.
        self.droplets["900"] = {"id": 900, "status": "active", "tags": ["theirs"],
                                "networks": {"v4": []}}
        self.ips["192.0.2.90"] = {"ip": "192.0.2.90", "project_id": "other",
                                  "region": {"slug": "nyc3"}, "droplet": None}

    def __call__(self, m, path, body, params):
        self.log.append((m, path))
        parts = path.strip("/").split("/")[1:]
        kind = parts[0]
        if kind == "account":
            return reply(200, {"account": {"email": "ops@acme.example", "uuid": "u1",
                                           "floating_ip_limit": self.ip_limit,
                                           "droplet_limit": self.droplet_limit}})
        if kind == "tags":
            return reply(201, {"tag": body})
        if kind == "regions":
            return reply(200, {"regions": [{"slug": "nyc3", "available": True},
                                           {"slug": "ams3", "available": True},
                                           {"slug": "old1", "available": False}]})
        if kind == "sizes":
            return reply(200, {"sizes": [{"slug": "s-2vcpu-2gb", "available": True,
                                          "regions": ["nyc3"]}]})
        if kind == "projects":
            if m == "POST":
                pid = f"p{next(_n)}"
                self.projects[pid] = {"id": pid, **body}
                return reply(201, {"project": self.projects[pid]})
            return reply(200, {"projects": list(self.projects.values())})
        if kind == "firewalls":
            if len(parts) == 3:
                self.firewalls[parts[1]]["inbound_rules"] += body["inbound_rules"]
                return reply(204)
            if m == "POST":
                fid = f"fw{next(_n)}"
                self.firewalls[fid] = {"id": fid, **body}
                return reply(202, {"firewall": self.firewalls[fid]})
            if len(parts) == 2:
                return reply(200, {"firewall": self.firewalls[parts[1]]})
            return reply(200, {"firewalls": list(self.firewalls.values())})
        if kind == "droplets":
            if m == "POST":
                did = str(1000 + next(_n))
                self.bodies.append(body)
                self.droplets[did] = {
                    "id": int(did), "status": "active", "tags": body["tags"],
                    "firewalled": any(set(f["tags"]) & set(body["tags"])
                                      for f in self.firewalls.values()),
                    "networks": {"v4": [{"type": "public", "ip_address": new_ip()}]}}
                return reply(202, {"droplet": self.droplets[did]})
            if len(parts) == 1:
                return reply(200, {"droplets": list(self.droplets.values())})
            d = self.droplets.get(parts[1])
            if d is None:
                return reply(404, {"id": "not_found", "message": "no droplet"})
            if m == "DELETE":
                del self.droplets[parts[1]]
                for a in self.ips.values():
                    if a["droplet"] and str(a["droplet"]["id"]) == parts[1]:
                        a["droplet"] = None
                return reply(204)
            return reply(200, {"droplet": d})
        if kind == "reserved_ips":
            if len(parts) == 1 and m == "GET":
                return reply(200, {"reserved_ips": list(self.ips.values())})
            if len(parts) == 1:
                if sum(1 for a in self.ips.values() if a["project_id"] != "other") >= self.ip_limit:
                    return reply(422, {"id": "unprocessable_entity",
                                       "message": "You have reached your reserved IP limit"})
                ip = new_ip()
                self.ips[ip] = {"ip": ip, "project_id": body["project_id"],
                                "region": {"slug": body["region"]}, "droplet": None}
                return reply(202, {"reserved_ip": self.ips[ip]})
            a = self.ips.get(parts[1])
            if a is None:
                return reply(404, {"id": "not_found", "message": "no such IP"})
            if len(parts) == 3:
                if body["type"] == "unassign":
                    a["droplet"] = None
                else:
                    did = str(body["droplet_id"])
                    if any(x["droplet"] and str(x["droplet"]["id"]) == did
                           for x in self.ips.values()):
                        return reply(422, {"id": "unprocessable_entity",
                                           "message": "Droplet already has a reserved IP"})
                    a["droplet"] = self.droplets[did]
                return reply(201, {"action": {"id": 1, "status": "completed"}})
            if m == "DELETE":
                if parts[1] in self.fail_delete:
                    return reply(500, {"id": "server_error", "message": "no"})
                del self.ips[parts[1]]
                return reply(204)
            return reply(200, {"reserved_ip": a})
        return reply(404, {"id": "not_found", "message": path})

    def ours_ips(self):
        return {k: v for k, v in self.ips.items() if v["project_id"] != "other"}


# ------------------------------------------------------------- Google Cloud
class FakeGCP:
    def __init__(self):
        self.instances, self.firewalls, self.networks = {}, {}, {}
        self.subnets, self.no_subnets = {}, False
        self.log, self.bodies, self.tokens = [], [], []
        self.ip_limit = 8
        self.exhausted = set()
        self.instances["us-central1-a/theirs"] = {
            "name": "theirs", "labels": {}, "status": "RUNNING",
            "networkInterfaces": [{"accessConfigs": [{"name": "x", "natIP": "192.0.2.9"}]}]}

    def done(self, kind="op"):
        return reply(200, {"status": "DONE", "operationType": kind})

    def __call__(self, m, path, body, params):
        self.log.append((m, path))
        if path == "/token":
            self.tokens.append(body)
            return reply(200, {"access_token": "gcp-access-token", "expires_in": 3600})
        parts = path.split("/projects/acme-test", 1)[1].strip("/").split("/")
        if parts == [""]:
            return reply(200, {"name": "acme-test", "id": "1"})
        if parts[0] == "regions":
            zones = [f"https://x/zones/us-central1-{z}" for z in "ab"]
            if len(parts) == 1:
                return reply(200, {"items": [{"name": "us-central1", "status": "UP"}]})
            if parts[2:3] == ["subnetworks"]:
                if self.no_subnets:
                    return reply(403, {"error": {"message": "subnetworks.create denied",
                                                 "status": "PERMISSION_DENIED"}})
                if m == "POST":
                    self.subnets[body["name"]] = body
                    return self.done("insert")
                got = self.subnets.get(parts[3])
                return reply(200, got) if got else reply(404, {"error": {
                    "message": "nope", "status": "NOT_FOUND"}})
            used = sum(1 for i in self.instances if not i.endswith("theirs"))
            return reply(200, {"zones": zones, "quotas": [
                {"metric": "IN_USE_ADDRESSES", "limit": self.ip_limit, "usage": used}]})
        if parts[0] == "global":
            store = self.networks if parts[1] == "networks" else self.firewalls
            if m == "POST":
                store[body["name"]] = body
                return self.done("insert")
            got = store.get(parts[2])
            if got is None:
                return reply(404, {"error": {"message": "nope", "status": "NOT_FOUND"}})
            if m == "PATCH":
                got.update(body)
                return self.done("patch")
            return reply(200, got)
        zone = parts[1]
        if parts[2] == "machineTypes":
            return reply(200, {"items": [{"name": "e2-medium"}, {"name": "n1-huge"}]})
        if len(parts) == 3:
            if zone in self.exhausted:
                return reply(200, {"status": "DONE", "error": {"errors": [
                    {"code": "ZONE_RESOURCE_POOL_EXHAUSTED", "message": "full"}]}})
            self.bodies.append(body)
            self.instances[f"{zone}/{body['name']}"] = {
                "name": body["name"], "labels": body["labels"], "status": "RUNNING",
                "networkInterfaces": [{"accessConfigs": [
                    {"name": "external-nat", "natIP": new_ip()}]}]}
            return self.done("insert")
        iid = f"{zone}/{parts[3]}"
        inst = self.instances.get(iid)
        if inst is None:
            return reply(404, {"error": {"message": "gone", "status": "NOT_FOUND"}})
        if len(parts) == 5:
            configs = inst["networkInterfaces"][0]["accessConfigs"]
            if parts[4] == "deleteAccessConfig":
                configs.clear()
            else:
                if configs:
                    return reply(400, {"error": {"message": "already has one"}})
                configs.append({**body, "natIP": new_ip()})
            return self.done(parts[4])
        if m == "DELETE":
            del self.instances[iid]
            return self.done("delete")
        return reply(200, inst)


# -------------------------------------------------------------------- Azure
class FakeAzure:
    def __init__(self):
        self.res = {}          # resource path -> body
        self.log = []
        self.ip_limit = 8
        rg = f"/subscriptions/{GUID}/resourceGroups/someone-else"
        self.foreign = rg + "/providers/Microsoft.Network/publicIPAddresses/theirs"
        self.res[self.foreign] = {"name": "theirs", "tags": {}, "location": "eastus",
                                  "properties": {"ipAddress": "192.0.2.8"}}

    def of(self, kind):
        return {k: v for k, v in self.res.items()
                if f"/{kind}/" in k and k != self.foreign}

    def __call__(self, m, path, body, params):
        self.log.append((m, path))
        if path.endswith("/oauth2/v2.0/token"):
            return reply(200, {"access_token": "az-access-token", "expires_in": 3600})
        if path.endswith("/usages"):
            n = len(self.of("publicIPAddresses"))
            return reply(200, {"value": [
                {"name": {"value": "StandardSkuPublicIpAddresses"},
                 "currentValue": n, "limit": self.ip_limit}] if "Network" in path else []})
        if path.endswith("/locations"):
            return reply(200, {"value": [{"name": "eastus", "metadata": {}}]})
        if path.endswith("/vmSizes"):
            return reply(200, {"value": [{"name": "Standard_B2s"}]})
        if path == f"/subscriptions/{GUID}":
            return reply(200, {"displayName": "acme-test", "subscriptionId": GUID})
        last = path.rsplit("/", 1)[-1]
        if m == "GET" and last in ("publicIPAddresses", "networkInterfaces"):
            return reply(200, {"value": [v for k, v in self.res.items()
                                         if k.startswith(path + "/")]})
        if m == "PUT":
            new = dict(body, name=last)
            old = self.res.get(path)
            props = dict(new.get("properties") or {})
            if "/publicIPAddresses/" in path:
                if old is None and len(self.of("publicIPAddresses")) >= self.ip_limit:
                    return reply(400, {"error": {"code": "PublicIPCountLimitReached",
                                                 "message": "too many"}})
                props["ipAddress"] = new_ip()
            if "/networkInterfaces/" in path:
                if old and old.get("virtualMachine"):
                    props["virtualMachine"] = old["virtualMachine"]
                self._bind(path, props)
            if "/virtualMachines/" in path:
                props["provisioningState"] = "Succeeded"
                nic = props["networkProfile"]["networkInterfaces"][0]["id"]
                self.res[nic]["properties"]["virtualMachine"] = {"id": path}
            new["properties"] = props
            self.res[path] = new
            return reply(201, new)
        got = self.res.get(path)
        if got is None:
            return reply(404, {"error": {"code": "ResourceNotFound", "message": "gone"}})
        if m == "DELETE":
            if "/publicIPAddresses/" in path and got["properties"].get("ipConfiguration"):
                return reply(400, {"error": {"code": "PublicIPAddressCannotBeDeleted",
                                             "message": "attached"}})
            if "/virtualMachines/" in path:
                nic = got["properties"]["networkProfile"]["networkInterfaces"][0]["id"]
                self._bind(nic, {"ipConfigurations": []})
                self.res.pop(nic, None)
            if "/networkInterfaces/" in path:
                self._bind(path, {"ipConfigurations": []})
            del self.res[path]
            return reply(200)
        return reply(200, got)

    def _bind(self, nic, props):
        """Keep each public IP's `ipConfiguration` in step with the NICs."""
        for v in self.of("publicIPAddresses").values():
            if v["properties"].get("ipConfiguration", {}).get("id", "").startswith(nic + "/"):
                del v["properties"]["ipConfiguration"]
        for c in props.get("ipConfigurations") or []:
            pip = c["properties"].get("publicIPAddress")
            if pip:
                self.res[pip["id"]]["properties"]["ipConfiguration"] = {
                    "id": f"{nic}/ipConfigurations/{c['name']}"}


DO, GCP, AZ = FakeDO(), FakeGCP(), FakeAzure()
SENT = []


def route(request: httpx.Request) -> httpx.Response:
    raw = request.content.decode() if request.content else ""
    if raw.startswith("{"):
        body = json.loads(raw)
    else:
        body = dict(urllib.parse.parse_qsl(raw)) if raw else None
    SENT.append((request.method, str(request.url)))
    host, path = request.url.host, request.url.path
    fake = {"api.digitalocean.com": DO, "compute.googleapis.com": GCP,
            "oauth2.googleapis.com": GCP, "management.azure.com": AZ,
            "login.microsoftonline.com": AZ}.get(host)
    if fake is None:
        return reply(599, {"message": f"unexpected host {host}"})
    return fake(request.method, path, body, dict(request.url.params))


base.TRANSPORT = httpx.MockTransport(route)
base.SLEEP = lambda s: None

# =====================================================================
print("== the account routes: one per provider, secrets write-only ==")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code in ("MC-DO", "MC-GCP", "MC-AZ"):
    call("/api/projects", "POST", {"code": code, "name": code}, token=admin)

st, prov = call("/api/ghosts/cloud/providers", token=admin)
check("four providers offered",
      [p["provider"] for p in prov] == ["aws", "digitalocean", "gcp", "azure"])

SAVE = {
    "digitalocean": {"secret_key": DO_TOKEN},
    "gcp": {"secret_key": GCP_KEY},
    "azure": {"secret_key": AZ_SECRET, "access_key_id": GUID, "tenant_id": GUID,
              "subscription_id": GUID},
}
CODE = {"digitalocean": "MC-DO", "gcp": "MC-GCP", "azure": "MC-AZ"}
EXPECT = {"digitalocean": ("nyc3", "s-2vcpu-2gb"), "gcp": ("us-central1", "e2-medium"),
          "azure": ("eastus", "Standard_B2s")}
for p, body in SAVE.items():
    url = f"/api/ghosts/cloud?project={CODE[p]}&provider={p}"
    st, out = call(url, "PUT", {**body, "server_url": "https://oddjob.acme.example"},
                   token=admin)
    check(f"{p}: saved with its defaults", st == 200 and out["provider"] == p
          and (out["region"], out["instance_type"]) == EXPECT[p], str(out)[:200])
    seen = json.dumps(out) + json.dumps(call(url, token=admin)[1])
    check(f"{p}: the secret never comes back", out.get("secret_set") is True
          and not any(s in seen for s in SECRETS))
    st, eff = call(f"/api/ghosts/cloud/effective?project={CODE[p]}", token=admin)
    check(f"{p}: effective without naming a provider finds it",
          eff["provider"] == p and eff["usable"] is True, str(eff)[:200])
    st, out2 = call(url, "PUT", {
        **{k: v for k, v in body.items() if k != "secret_key"},
        "server_url": "https://oddjob.acme.example"}, token=admin)
    check(f"{p}: saving without the secret keeps it", st == 200 and out2["secret_set"])
    check(f"{p}: the AWS account is still absent",
          call(f"/api/ghosts/cloud?project={CODE[p]}", token=admin)[1] is None)
stored = q("SELECT secret_key_sealed, provider_config FROM cloud_accounts")
check("sealed at rest", len(stored) == 3
      and not any(s in (a or "") + (b or "") for a, b in stored for s in SECRETS))
audit = json.dumps([list(map(str, r)) for r in q("SELECT * FROM audit_events")])
check("no secret in the audit log", not any(s in audit for s in SECRETS))
check("GCP: identifiers come from the key file", q(
    "SELECT access_key_id, provider_config FROM cloud_accounts WHERE provider='gcp'")[0]
    == ("ghosts@acme-test.iam.gserviceaccount.com", '{"gcp_project": "acme-test"}'))

url = "/api/ghosts/cloud?project=MC-GCP&provider=gcp"
st, out = call(url, "PUT", {"secret_key": '{"private_key": "PRIVATE-MARK"}'}, token=admin)
check("GCP: a bad key file is refused without quoting it",
      st == 422 and "PRIVATE-MARK" not in json.dumps(out), str(out))
st, _ = call(url, "PUT", {"region": "us-east-1"}, token=admin)
check("GCP: an AWS region name is refused", st == 422)
st, _ = call("/api/ghosts/cloud?project=MC-AZ&provider=azure", "PUT",
             {"secret_key": "x", "access_key_id": GUID, "tenant_id": "a/../b",
              "subscription_id": GUID}, token=admin)
check("Azure: a tenant that is not a GUID is refused", st == 422)
st, _ = call("/api/ghosts/cloud?project=MC-DO&provider=digitalocean", "PUT",
             {"security_group_id": "anything"}, token=admin)
check("DigitalOcean: an operator firewall is not supported", st == 422)
st, _ = call("/api/ghosts/cloud?project=MC-DO&provider=hetzner", token=admin)
check("unknown provider refused", st == 422)

# =====================================================================
print("\n== access test ==")
for p, args in (("digitalocean", (DO_TOKEN, None, {})),
                ("gcp", (GCP_KEY, None, {})),
                ("azure", (AZ_SECRET, GUID, {"tenant_id": GUID, "subscription_id": GUID}))):
    res = fleets.check_access(p, *args, EXPECT[p][0])
    check(f"{p}: access test reports ok and quota room",
          res["ok"] and res.get("eip_room", 0) > 0, str(res)[:200])
check("GCP: the key file's token_uri is ignored",
      not any("evil" in u for _, u in SENT) and GCP.tokens)


def _unauth(req):
    return httpx.Response(401, json={"id": "Unauthorized",
                                     "message": f"bad token {DO_TOKEN}"})


base.TRANSPORT = httpx.MockTransport(_unauth)
res = fleets.check_access("digitalocean", DO_TOKEN, None, {}, "nyc3")
check("a refused token is reported without echoing it",
      res["ok"] is False and DO_TOKEN not in json.dumps(res), str(res))
base.TRANSPORT = httpx.MockTransport(route)


# =====================================================================
async def load(s, code, provider):
    pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
    acct = await cloudaws.project_account(s, pr.id, provider)
    return pr, acct


async def lifecycle(p):
    print(f"\n== {p}: provision, rotate, terminate ==")
    fake = {"digitalocean": DO, "gcp": GCP, "azure": AZ}[p]
    async with SessionLocal() as s:
        pr, acct = await load(s, CODE[p], p)
        agents = await cloudaws.provision(s, pr, acct, 2,
                                          server_url="https://oddjob.acme.example")
        check(f"{p}: two Ghosts running with an address",
              [a.cloud_state for a in agents] == ["running", "running"]
              and all(a.outbound_ip and a.cloud_eip_alloc_id for a in agents),
              str([a.cloud_note for a in agents]))
        a, b = agents
        before = (a.outbound_ip, a.cloud_eip_alloc_id)
        ip = await cloudaws.cycle_ip(s, a, acct)
        check(f"{p}: rotation gives a new address", ip != before[0]
              and a.outbound_ip == ip and not cloudaws.leaked_of(a))
        if p == "digitalocean":
            check("digitalocean: the old reserved IP was deleted, one per Ghost",
                  before[1] not in DO.ips and len(DO.ours_ips()) == 2)
        if p == "azure":
            check("azure: the old public IP was deleted, one per Ghost",
                  len(AZ.of("publicIPAddresses")) == 2
                  and not any(k.endswith("/" + before[1]) for k in AZ.res))
        if p == "gcp":
            check("gcp: nothing is ever reserved",
                  not any("/addresses" in u for _, u in SENT))
        await cloudaws.terminate(s, a, acct)
        await cloudaws.terminate(s, b, acct)
        await cloudaws.drain_followups()
        check(f"{p}: terminate leaves no instance or address",
              a.cloud_state == b.cloud_state == "terminated"
              and not cloudaws.leaked_of(a) and leftovers(p) == [], str(leftovers(p)))
        check(f"{p}: nothing foreign was touched", untouched(fake))


def leftovers(p):
    if p == "digitalocean":
        return [d for d in DO.droplets if d != "900"] + list(DO.ours_ips())
    if p == "gcp":
        return [i for i in GCP.instances if not i.endswith("theirs")]
    return [k for kind in ("virtualMachines", "networkInterfaces", "publicIPAddresses")
            for k in AZ.of(kind)]


def untouched(fake):
    if fake is DO:
        return "900" in DO.droplets and "192.0.2.90" in DO.ips
    if fake is GCP:
        return "us-central1-a/theirs" in GCP.instances
    return AZ.foreign in AZ.res


for p in CODE:
    asyncio.run(lifecycle(p))

# =====================================================================
# =====================================================================
print("\n== inbound is no wider than the AWS group ==")
PORTS = set(cloudaws.GHOST_INBOUND_PORTS)
fw = next(iter(DO.firewalls.values()))
check("digitalocean: exactly the Ghost ports, TCP, IPv4",
      {int(r["ports"]) for r in fw["inbound_rules"]} == PORTS
      and all(r["protocol"] == "tcp" and r["sources"] == {"addresses": ["0.0.0.0/0"]}
              for r in fw["inbound_rules"]) and 22 not in PORTS)
check("digitalocean: every Droplet was firewalled from creation",
      DO.bodies and all(f"oddjob-{IID}" in b["tags"] for b in DO.bodies))
rules = list(GCP.firewalls.values())
check("gcp: one rule, those ports, only our instances, our own network",
      len(rules) == 1 and {int(x) for x in rules[0]["allowed"][0]["ports"]} == PORTS
      and rules[0]["targetTags"] == [f"oddjob-ghost-{IID}"]
      and rules[0]["network"].endswith(f"/networks/oddjob-{IID}")
      and rules[0]["sourceRanges"] == ["0.0.0.0/0"])
body = GCP.bodies[0]
check("gcp: no service account, project SSH keys blocked",
      "serviceAccounts" not in body
      and {"key": "block-project-ssh-keys", "value": "true"} in body["metadata"]["items"])
nsg = next(iter(AZ.of("networkSecurityGroups").values()))
allow = [r["properties"] for r in nsg["properties"]["securityRules"]
         if r["properties"]["access"] == "Allow"]
check("azure: one allow rule, those ports",
      len(allow) == 1 and {int(x) for x in allow[0]["destinationPortRanges"]} == PORTS)
ud = DO.bodies[0]["user_data"]
check("Ubuntu install lines, not dnf; the same Ghost container",
      "apt-get install -y docker.io" in ud and "dnf" not in ud and "--name ghost" in ud)
check("digitalocean: egress follows the reserved IP", "anchor_ipv4" in ud)
check("AWS user data is unchanged by the host_setup parameter",
      "then dnf install -y docker; else yum install -y docker; fi" in
      cloudaws.build_user_data("https://x.acme.example", "t", "n", "img"))


# =====================================================================
async def safety():
    print("\n== only this install's resources ==")
    do = fleets.build("digitalocean", DO_TOKEN, None, {}, "nyc3")
    g = fleets.build("gcp", GCP_KEY, None, {}, "us-central1")
    az = fleets.build("azure", AZ_SECRET, GUID,
                      {"tenant_id": GUID, "subscription_id": GUID}, "eastus")
    for label, fn in (("droplet", lambda: do.terminate_instance("900")),
                      ("gce instance", lambda: g.terminate_instance("us-central1-a/theirs")),
                      ("gce address", lambda: g.reassociate("us-central1-a/theirs", None))):
        try:
            fn()
            refused = False
        except cloudaws.CloudError:
            refused = True
        check(f"a foreign {label} is refused", refused)
    check("a foreign reserved IP is not released",
          do.release("192.0.2.90") is False and "192.0.2.90" in DO.ips)
    mine = az._url("publicIPAddresses", "planted")
    AZ.res[mine] = {"name": "planted", "tags": {"oddjob": "ghost"}, "location": "eastus",
                    "properties": {}}
    check("an Azure address without this install's tag is not released",
          az.release("planted") is False and mine in AZ.res)
    del AZ.res[mine]

    print("\n== the sweep ==")
    # DigitalOcean: an address left in our project by a crash.
    orphan = do._reserve()
    async with SessionLocal() as s:
        _, acct = await load(s, "MC-DO", "digitalocean")
        res = await cloudaws.sweep_addresses(s, acct)
        check("digitalocean: a just-seen unassigned IP is left alone",
              res["released"] == [] and orphan in DO.ips)
        base._first_seen[orphan] = "2020-01-01T00:00:00Z"
        res = await cloudaws.sweep_addresses(s, acct)
        check("digitalocean: after the grace it is released, the foreign one is not",
              res["released"] == [orphan] and "192.0.2.90" in DO.ips, str(res))
    # Azure: an old orphan address and interface, and fresh ones.
    old_ip, new_one = az._create_ip(), az._create_ip()
    AZ.res[az._url("publicIPAddresses", old_ip)]["tags"]["oddjob:allocated"] = \
        "2020-01-01T00:00:00Z"
    nic = az._url("networkInterfaces", "lost-nic")
    AZ.res[nic] = {"name": "lost-nic", "location": "eastus", "properties": {},
                   "tags": {**az.tags, "oddjob:allocated": "2020-01-01T00:00:00Z"}}
    async with SessionLocal() as s:
        _, acct = await load(s, "MC-AZ", "azure")
        res = await cloudaws.sweep_addresses(s, acct)
        check("azure: orphaned address and interface collected, fresh one kept",
              res["released"] == [old_ip] and res["enis_deleted"] == ["lost-nic"]
              and az._url("publicIPAddresses", new_one) in AZ.res
              and AZ.foreign in AZ.res, str(res))
    az.release(new_one)

    print("\n== quotas and failures ==")
    async with SessionLocal() as s:
        for p, fake in (("digitalocean", DO), ("gcp", GCP), ("azure", AZ)):
            pr, acct = await load(s, CODE[p], p)
            # DigitalOcean's limit counts the whole account, the foreign one too.
            keep, fake.ip_limit = fake.ip_limit, 2 if fake is DO else 1
            try:
                await cloudaws.provision(s, pr, acct, 2,
                                         server_url="https://oddjob.acme.example")
                refused = ""
            except cloudaws.CapacityError as e:
                refused = str(e)
            fake.ip_limit = keep
            check(f"{p}: more Ghosts than address room is refused before launch",
                  "only 1" in refused and leftovers(p) == [], refused)
        # Rotation with the address quota full: release first.
        for p, fake in (("digitalocean", DO), ("azure", AZ)):
            pr, acct = await load(s, CODE[p], p)
            a = (await cloudaws.provision(
                s, pr, acct, 1, server_url="https://oddjob.acme.example"))[0]
            keep, fake.ip_limit = fake.ip_limit, 1
            old = a.cloud_eip_alloc_id
            ip = await cloudaws.cycle_ip(s, a, acct)
            fake.ip_limit = keep
            check(f"{p}: full quota swaps release-first, ending with one address",
                  ip == a.outbound_ip and a.cloud_eip_alloc_id != old
                  and len(leftovers(p)) == (2 if p == "digitalocean" else 3),
                  str(leftovers(p)))
            if p == "digitalocean":
                DO.fail_delete.add(a.cloud_eip_alloc_id)
                bad = a.cloud_eip_alloc_id
                await cloudaws.cycle_ip(s, a, acct)
                check("digitalocean: an address that will not delete is recorded",
                      cloudaws.leaked_of(a) == [bad])
                DO.fail_delete.clear()
                await cloudaws.sweep_addresses(s, acct)
                await s.refresh(a)
                check("...and the sweep releases it", cloudaws.leaked_of(a) == []
                      and bad not in DO.ips)
            await cloudaws.terminate(s, a, acct)
        await cloudaws.drain_followups()
        # A zone out of capacity is skipped.
        pr, acct = await load(s, "MC-GCP", "gcp")
        GCP.exhausted.add("us-central1-a")
        a = (await cloudaws.provision(
            s, pr, acct, 1, server_url="https://oddjob.acme.example"))[0]
        check("gcp: an exhausted zone falls through to the next",
              a.cloud_instance_id.startswith("us-central1-b/"), a.cloud_note or "")
        await cloudaws.terminate(s, a, acct)
        GCP.exhausted.clear()


asyncio.run(safety())


# =====================================================================
async def scaling():
    print("\n== autoscale, with its hard cap ==")
    for p, code in CODE.items():
        async with SessionLocal() as s:
            pr, acct = await load(s, code, p)
            acct.autoscale_enabled, acct.autoscale_max, acct.max_instances = True, 3, 2
            acct.autoscale_regions = None
            for _ in range(500):
                s.add(AgentTask(project_id=pr.id, kind="nmap", status="queued"))
            await s.commit()
            for _ in range(5):
                await autoscale.autoscale_sweep(s, datetime.now(UTC))
            live = (await s.execute(select(Agent).where(
                Agent.cloud_account_id == acct.id,
                Agent.cloud_state == "running"))).scalars().all()
            check(f"{p}: autoscale launches, and stops at the account cap",
                  len(live) == 2 and all(a.autoscaled for a in live), str(len(live)))
            acct.autoscale_enabled = False
            await s.commit()
            for a in live:
                await cloudaws.terminate(s, a, acct)
            await cloudaws.drain_followups()
            check(f"{p}: and tears down cleanly", leftovers(p) == [], str(leftovers(p)))
            listing = await cloudaws.account_regions(acct, fresh=True)
            types = await cloudaws.instance_type_offerings(acct, [acct.region])
            check(f"{p}: regions and instance types come from the provider",
                  listing["listed"] and acct.region in
                  [r["region"] for r in listing["regions"]] and types[acct.region],
                  str(types))

    print("\n== a project override is per provider ==")
    async with SessionLocal() as s:
        site = CloudAccount(project_id=None, provider="aws", access_key_id="AKIASITE",
                            secret_key_sealed=cloudcrypto.seal_secret("s"))
        s.add(site)
        await s.commit()
        pr, _ = await load(s, "MC-DO", "digitalocean")
        covered = [x.id for x in await autoscale._projects_for_account(s, site)]
        check("a DigitalOcean override does not take a project off site AWS",
              pr.id in covered)
        check("and AWS is still what an unnamed provision uses",
              (await cloudaws.effective_account(s, pr.id)).id == site.id)
        await s.delete(site)
        await s.commit()


print("\n== review fixes ==")


async def extra_tag_and_uncertain_launch():
    async with SessionLocal() as s:
        pr, acct = await load(s, "MC-GCP", "gcp")
        acct.security_group_id = "operator-extra"
        await s.commit()
        GCP.firewalls.clear()
        a = (await cloudaws.provision(
            s, pr, acct, 1, server_url="https://oddjob.acme.example"))[0]
        check("gcp: an extra network tag still gets Oddjob's inbound rule",
              len(GCP.firewalls) == 1 and "operator-extra" in
              GCP.bodies[-1]["tags"]["items"], str(a.cloud_note))
        await cloudaws.terminate(s, a, acct)
        acct.security_group_id = None
        await s.commit()

        g = fleets.build("gcp", GCP_KEY, None, {}, "us-central1")
        polled = []

        def slow(request):
            path = request.url.path
            if request.method == "POST" and path.endswith("/instances"):
                return reply(200, {"status": "RUNNING", "selfLink":
                                   "https://compute.googleapis.com/compute/v1/op/1"})
            if path.endswith("/op/1"):
                polled.append(request.method)
                if polled and slow.broken:
                    return reply(503, {"error": {"message": "unavailable"}})
                return reply(200, {"status": "DONE"})
            return route(request)

        base.TRANSPORT = httpx.MockTransport(slow)
        args = {"ami": "img", "instance_type": "e2-medium", "user_data": "",
                "name": "slow", "subnet_id": None, "security_group_id": None,
                "key_name": None}
        slow.broken = False
        got = g.launch(**args)
        check("gcp: an operation is polled with GET, never .../wait",
              polled == ["GET"] and got == "us-central1-a/slow", str(polled))
        slow.broken = True
        a = (await cloudaws.provision(
            s, pr, acct, 1, server_url="https://oddjob.acme.example"))[0]
        check("gcp: a launch that cannot be confirmed keeps the instance id",
              a.cloud_state == "error" and (a.cloud_instance_id or "").startswith(
                  "us-central1-a/"), str((a.cloud_instance_id, a.cloud_note)))
        base.TRANSPORT = httpx.MockTransport(route)
        st, out = call("/api/ghosts/cloud?project=MC-GCP&provider=gcp", "PUT",
                       {"gcp_project": "other-project",
                        "server_url": "https://oddjob.acme.example"}, token=admin)
        check("gcp: the project cannot move while a failed Ghost has an instance",
              st == 409, str(out))
        await cloudaws.terminate(s, a, acct)
        await cloudaws.drain_followups()


async def detached_rotation():
    async with SessionLocal() as s:
        pr, acct = await load(s, "MC-AZ", "azure")
        a = (await cloudaws.provision(
            s, pr, acct, 1, server_url="https://oddjob.acme.example"))[0]
        before = a.outbound_ip
        check("a scheduled cycle starts once",
              cloudaws.start_cycle(a.id, acct.id)
              and not cloudaws.start_cycle(a.id, acct.id))
        await cloudaws.drain_followups()
        await s.refresh(a)
        check("...and completes on its own", a.cloud_state == "running"
              and a.outbound_ip != before, str(a.cloud_note))
        a.cloud_state = "cycling"
        await s.commit()
        n = await cloudaws.recover_interrupted_cycles(s)
        await s.refresh(a)
        check("a cycle interrupted by a restart is made schedulable again",
              n == 1 and a.cloud_state == "running")
        await cloudaws.terminate(s, a, acct)
        await cloudaws.drain_followups()


async def slack_provider():
    from types import SimpleNamespace

    from app import slackcmd
    async with SessionLocal() as s:
        pr, _ = await load(s, "MC-GCP", "gcp")
        authz = SimpleNamespace(project=pr, role="admin", user=None)
        got = await slackcmd._cmd_get_ghosts(s, authz, "autoscale_detail gcp", {}, "")
        check("slack: a cloud can be named", "*Provider:* gcp" in got, got)
        got = await slackcmd._cmd_get_ghosts(s, authz, "autoscale_detail azure", {}, "")
        check("slack: an unconfigured one says so", "no azure cloud account" in got, got)


async def launch_ipv6(p):
    """The switch on: IPv6 is added, IPv4 stays as it was, nothing is left."""
    print(f"\n== {p}: IPv6 ==")
    async with SessionLocal() as s:
        pr, acct = await load(s, CODE[p], p)
        check(f"{p}: IPv6 is off unless asked for", acct.ghost_ipv6 is False)
        acct.ghost_ipv6 = True
        await s.commit()

        async def one():
            return (await cloudaws.provision(
                s, pr, acct, 1, server_url="https://oddjob.acme.example"))[0]
        nets = {k: str(v) for k, v in {**GCP.networks, **AZ.of("virtualNetworks")}.items()}
        a = await one()
        check(f"{p}: running, nothing to note", a.cloud_state == "running"
              and not a.cloud_setup_note, f"{a.cloud_note} {a.cloud_setup_note}")
        now = {**GCP.networks, **AZ.of("virtualNetworks")}
        check(f"{p}: existing networks were not changed",
              all(str(now[k]) == v for k, v in nets.items()))
        if p == "digitalocean":
            fw = next(iter(DO.firewalls.values()))["inbound_rules"]
            opened = {src: {int(r["ports"]) for r in fw
                            if r["sources"]["addresses"] == [src]}
                      for src in ("0.0.0.0/0", "::/0")}
            check("digitalocean: the Droplet has IPv6, the same ports are open",
                  DO.bodies[-1].get("ipv6") is True
                  and opened["::/0"] == opened["0.0.0.0/0"] == PORTS, str(opened))
        if p == "gcp":
            nic = GCP.bodies[-1]["networkInterfaces"][0]
            six = [r for r in GCP.firewalls.values() if r["sourceRanges"] == ["::/0"]]
            check("gcp: dual-stack interface in its own network",
                  nic["stackType"] == "IPV4_IPV6" and nic["accessConfigs"]
                  and nic["ipv6AccessConfigs"][0]["type"] == "DIRECT_IPV6"
                  and nic["subnetwork"].endswith(f"/subnetworks/oddjob-{IID}-v6"), str(nic))
            check("gcp: the same ports are open to IPv6, for our instances only",
                  len(six) == 1 and {int(x) for x in six[0]["allowed"][0]["ports"]} == PORTS
                  and six[0]["targetTags"] == [f"oddjob-ghost-{IID}"], str(six))
        if p == "azure":
            confs = next(iter(AZ.of("networkInterfaces").values()))[
                "properties"]["ipConfigurations"]
            check("azure: an IPv4 and an IPv6 configuration, IPv4 first",
                  [c["properties"].get("privateIPAddressVersion", "IPv4") for c in confs]
                  == ["IPv4", "IPv6"] and all(c["properties"].get("publicIPAddress")
                                              for c in confs), str(confs))
        await cloudaws.cycle_ip(s, a, acct)
        if p == "azure":
            left = [v["properties"]["publicIPAddressVersion"]
                    for v in AZ.of("publicIPAddresses").values()]
            check("azure: rotation moves IPv4 and leaves IPv6",
                  sorted(left) == ["IPv4", "IPv6"], str(left))
        await cloudaws.terminate(s, a, acct)
        await cloudaws.drain_followups()
        check(f"{p}: terminate leaves nothing", leftovers(p) == [], str(leftovers(p)))

        # No IPv6 to be had: an IPv4 Ghost and a note, not a failed launch.
        if p == "gcp":
            GCP.no_subnets = True
        if p == "azure":
            AZ.ip_limit = 1
        real, refused = base.TRANSPORT, []

        def no_v6(request):
            if p == "digitalocean" and request.url.path == "/v2/droplets" \
                    and request.method == "POST" and b'"ipv6"' in request.content:
                refused.append(1)
                return reply(422, {"id": "unprocessable_entity", "message": "no IPv6 here"})
            return route(request)
        base.TRANSPORT = httpx.MockTransport(no_v6)
        a = await one()
        check(f"{p}: without IPv6 the launch goes on, with a note",
              a.cloud_state == "running" and "without IPv6" in (a.cloud_setup_note or ""),
              f"{a.cloud_state} {a.cloud_note} {a.cloud_setup_note}")
        base.TRANSPORT, GCP.no_subnets, AZ.ip_limit = real, False, 8
        await cloudaws.terminate(s, a, acct)
        await cloudaws.drain_followups()
        check(f"{p}: ...and leaves nothing", leftovers(p) == [], str(leftovers(p)))
        acct.ghost_ipv6 = False
        await s.commit()


for p in CODE:
    asyncio.run(launch_ipv6(p))
asyncio.run(extra_tag_and_uncertain_launch())
asyncio.run(detached_rotation())
asyncio.run(slack_provider())
check("gcp: two-digit region suffixes are accepted",
      bool(__import__("re").match(fleets.PROVIDERS["gcp"].region_re, "europe-west12")))

asyncio.run(scaling())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
