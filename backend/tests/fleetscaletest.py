"""One autoscaled fleet over several clouds: the split, the choice, the drains.

The real `autoscale_sweep`, `fleetscale` and `cloudaws.provision` run against a
fake fleet per provider (`FakeFleet`): no cloud, no network. The policy routes
are driven over HTTP against the test server, which is not given a usable
credential, so nothing there can launch either.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import itertools
import json
import os
import random
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

from _pg import connect

os.environ["ODDJOB_DB_NULLPOOL"] = "1"
BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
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


from sqlalchemy import select, text  # noqa: E402

from app import autoscale, cloudaws, cloudcrypto, cloudsplit, fleets, fleetscale  # noqa: E402
from app import autoscale_policy as policies  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.fleets import prices  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    AutoscaleLease,
    AutoscaleState,
    CloudAccount,
    Project,
)

# =====================================================================
print("\n== the split, as arithmetic ==")
LR, ST = cloudsplit.largest_remainder, cloudsplit.split_targets
check("1 Ghost at 50/50 goes to one cloud, the same one each time",
      all(LR(1, {"aws": 50, "digitalocean": 50}) == {"aws": 1, "digitalocean": 0}
          for _ in range(5)))
check("3 Ghosts at 50/50 are 2 and 1", LR(3, {"aws": 50, "digitalocean": 50})
      == {"aws": 2, "digitalocean": 1})
check("...and stay the other way round if the fleet already is",
      LR(3, {"aws": 50, "digitalocean": 50}, {"aws": 1, "digitalocean": 2})
      == {"aws": 1, "digitalocean": 2})
check("thirds are exact", LR(3, {"a": 1, "b": 1, "c": 1}) == {"a": 1, "b": 1, "c": 1})
check("a 0% cloud gets none", LR(7, {"a": 100, "b": 0}) == {"a": 7, "b": 0})
rnd = random.Random(7)
bad = []
for _ in range(3000):
    names = ["aws", "digitalocean", "gcp", "azure"][:rnd.randint(1, 4)]
    w = LR(100, {n: rnd.randint(0, 9) for n in names} | {names[0]: 1})
    n = rnd.randint(0, 40)
    got = LR(n, w, {k: rnd.randint(0, 9) for k in names})
    if sum(w.values()) != 100 or sum(got.values()) != n \
            or any(abs(got[k] - n * w[k] / 100) >= 1 for k in names) \
            or LR(n, w, got) != got:
        bad.append((n, w, got))
    lim = {k: rnd.randint(0, 12) for k in names if rnd.random() < .5}
    st = ST(n, w, lim)
    room = sum(lim.get(k, n) for k in names if w[k])
    if any(st[k] > lim.get(k, n) for k in names) or sum(st.values()) != min(n, room):
        bad.append(("limit", n, w, lim, st))
    r = cloudsplit.rebalance(w, rnd.choice(names), rnd.randint(0, 100))
    if sum(r.values()) != 100 or min(r.values()) < 0:
        bad.append(("rebalance", w, r))
check("over 3000 random splits: sums are exact, nobody is a whole Ghost off, a "
      "second pass changes nothing, limits hold, and rebalancing keeps 100",
      not bad, str(bad[:3]))
check("what a full cloud cannot take goes to the others in proportion",
      ST(10, {"a": 50, "b": 30, "c": 20}, {"a": 1}) == {"a": 1, "b": 5, "c": 4})
check("...but never to a cloud at 0%",
      ST(4, {"a": 100, "b": 0}, {"a": 1}) == {"a": 1, "b": 0})
check("every recommended instance type has a listed price, and an unknown one none",
      all(prices.usd_per_hour(p.key, t["instance_type"])
          for p in fleets.PROVIDERS.values() for t in p.instance_types)
      and prices.usd_per_hour("aws", "x9.mega") is None)
check("the backoff doubles and is capped",
      [autoscale.backoff(n).seconds // 60 for n in (1, 2, 3, 4, 9)]
      == [5, 10, 20, 40, 60])


# =====================================================================
class World:
    """What each fake provider does."""
    def __init__(self):
        self.free = {}             # provider -> {region: free}
        self.fail = {}             # provider -> message
        self.hang = {}             # provider -> threading.Event to wait for
        self.hang_quota = {}
        self.launched = []         # (provider, account id, region, type)
        self.terminated = []       # (provider, account id, instance)


W = World()
_n = itertools.count(1)
REGIONS = {"aws": {"us-east-1": 9, "eu-west-1": 9}, "digitalocean": {"nyc3": 9, "ams3": 9},
           "gcp": {"us-central1": 9}, "azure": {"eastus": 9}}


class FakeFleet:
    ip_noun = "address"

    def __init__(self, account, region):
        self.p, self.acct = account.provider, account.id
        self.region = region or account.region

    def eip_headroom(self):
        free = W.free.get(self.p, REGIONS[self.p]).get(self.region, 0)
        return {"region": self.region, "free": free, "quota": free, "in_use": 0,
                "quota_source": "applied", "note": None, "noun": "address"}

    def resolve_ami(self): return "img"
    def ensure_ghost_sg(self, ports, subnet_id=None): return "sg"
    def ensure_eip_quota(self): return None

    def launch(self, **kw):
        if self.p in W.hang:
            W.hang[self.p].wait(20)
        if self.p in W.fail:
            raise RuntimeError(W.fail[self.p])
        W.launched.append((self.p, self.acct, self.region, kw["instance_type"]))
        return f"i-{next(_n)}"

    def wait_running(self, iid): pass
    def allocate_and_associate(self, iid, agent_id=None, name=None):
        return f"al-{iid}", f"198.51.100.{next(_n) % 250}"
    def terminate(self, iid, alloc): W.terminated.append((self.p, self.acct, iid))
    def terminate_instance(self, iid): W.terminated.append((self.p, self.acct, iid))
    def instance_enis(self, iid): return []
    def cleanup_enis(self, iid, ids): return {}


def fake_headroom(account):
    if account.provider in W.hang_quota:
        W.hang_quota[account.provider].wait(20)
    return {"default_region": account.region, "listed": True, "note": None,
            "regions": [FakeFleet(account, r).eip_headroom()
                        for r in W.free.get(account.provider, REGIONS[account.provider])]}


async def fake_regions(account, fresh=False):
    return await asyncio.to_thread(fake_headroom, account)


cloudaws.fleet_for = lambda account, region=None: FakeFleet(account, region)
cloudaws.account_regions = fake_regions
HOME = {"aws": "us-east-1", "digitalocean": "nyc3", "gcp": "us-central1",
        "azure": "eastus"}
TYPE = {"aws": "t3.small", "digitalocean": "s-2vcpu-2gb", "gcp": "e2-medium",
        "azure": "Standard_B2s"}
NOW = datetime.now(UTC)
PIN = policies.PolicyIn


def account(provider, project_id=None, **kw):
    return CloudAccount(
        project_id=project_id, provider=provider, access_key_id="AKIAFAKE",
        secret_key_sealed=cloudcrypto.seal_secret("synthetic"),
        region=HOME[provider], instance_type=TYPE[provider],
        server_url="https://oddjob.acme.example", **kw)


async def project(s, code, providers=(), **kw):
    pr = Project(code=code, name=code)
    s.add(pr)
    await s.flush()
    accts = {}
    for p in providers:
        accts[p] = account(p, pr.id, **kw)
        s.add(accts[p])
    await s.commit()
    return pr, accts


async def ghost(s, pr, acct, *, busy=False, **kw):
    n = next(_n)
    a = Agent(**{**dict(
        project_id=pr.id, name=f"g{n}", cloud_account_id=acct.id,
        cloud_provider=acct.provider, cloud_region=acct.region,
        cloud_state="running", cloud_instance_id=f"i-{n}", autoscaled=True,
        version=autoscale.VERSION, last_seen=datetime.now(UTC),
        **cloudaws._mint_token()[1]), **kw})
    s.add(a)
    await s.flush()
    if busy:
        s.add(AgentTask(project_id=pr.id, agent_id=a.id, kind="nmap",
                        status="running"))
    await s.commit()
    return a


async def queue(s, pr, n=400, **kw):
    s.add_all([AgentTask(project_id=pr.id, kind="nmap", status="queued", **kw)
               for _ in range(n)])
    await s.commit()


async def setp(s, pr, server_url=None, **kw):
    policy, detail = await policies.save(
        s, pr.id if pr else None, PIN(**kw), server_url=server_url)
    await s.commit()
    return policy, detail


async def sweep(n=1, now=None):
    out = {"up": 0, "drained": 0, "terminated": 0}
    for _ in range(n):
        async with SessionLocal() as s:
            r = await autoscale.autoscale_sweep(s, now)
        for k in out:
            out[k] += r[k]
        await fleetscale.drain_tasks()
        await cloudaws.drain_followups()
        # The launched Ghosts boot and call home.
        async with SessionLocal() as s:
            await s.execute(text(
                "UPDATE agents SET last_seen = now() WHERE cloud_state = 'running' "
                "AND version IS NULL AND name LIKE '%-cloud%'"))
            await s.commit()
    return out


async def split_now(s, pr):
    rows = (await s.execute(select(Agent.cloud_provider).where(
        Agent.project_id == pr.id, Agent.cloud_state == "running",
        Agent.retired_at.is_(None), Agent.drain_requested_at.is_(None)))).scalars()
    out = {}
    for p in rows:
        out[p] = out.get(p, 0) + 1
    return out


async def state(s, pr):
    row = await s.get(AutoscaleState, pr.id, populate_existing=True)
    return json.loads(row.clouds)


async def age_backoff(s, pr, minutes):
    """As if `minutes` had passed since the last failure."""
    st = await state(s, pr)
    for c in st.values():
        for k in ("retry_at", "failed_at"):
            if c.get(k):
                c[k] = (datetime.fromisoformat(c[k])
                        - timedelta(minutes=minutes)).isoformat()
    await s.execute(text("UPDATE autoscale_states SET clouds = :c WHERE project_id = :p"),
                    {"c": json.dumps(st), "p": pr.id})
    await s.commit()


async def view(pr):
    async with SessionLocal() as s:
        return await policies.view(s, pr)


async def off(s, pr):
    """Leave nothing for the next section's sweeps to work on."""
    if await policies.stored(s, pr.id) is not None:
        await setp(s, pr, enabled=False)
    await s.execute(text("UPDATE cloud_accounts SET autoscale_enabled = false"))
    await s.execute(text("DELETE FROM agent_tasks"))
    await s.commit()
    W.__init__()


def cloud(v, p):
    return next(c for c in v["clouds"] if c["provider"] == p)


ON2 = [{"provider": "aws", "enabled": True, "share": 50},
       {"provider": "digitalocean", "enabled": True, "share": 50}]


# =====================================================================
async def upgrade():
    print("\n== an upgraded project behaves as before ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-OLD", ["aws"], autoscale_enabled=True,
                               autoscale_max=3)
        await queue(s, pr)
        v = await view(pr)
        check("its settings are read from its account: one cloud, 100%",
              v["source"] == "accounts" and v["enabled"] and v["max"] == 3
              and [(c["provider"], c["enabled"], c["share"]) for c in v["clouds"]]
              == [("aws", True, 100)], str(v)[:300])
        await sweep(2)
        # A second cloud appears, with room and a cheaper machine.
        s.add(account("digitalocean", pr.id))
        await s.commit()
        await sweep(3)
        check("it grows to its own max on its one cloud, and a cloud account added "
              "later is never launched on", await split_now(s, pr) == {"aws": 3}
              and {x[0] for x in W.launched} == {"aws"}, str(W.launched))
        do = cloud(await view(pr), "digitalocean")
        check("...it is shown as available, not enabled",
              not do["enabled"] and do["note"] == "available, not enabled", str(do))
        check("no policy was written by any of this",
              await policies.stored(s, pr.id) is None)
        # Two clouds on their own settings stay two separate fleets.
        await s.execute(text("UPDATE cloud_accounts SET autoscale_enabled = true, "
                             "autoscale_max = 2 WHERE provider = 'digitalocean'"))
        await s.commit()
        await sweep(4)
        v = await view(pr)
        check("two clouds that were each on keep their own sizes",
              await split_now(s, pr) == {"aws": 3, "digitalocean": 2}
              and v["separate_fleets"] == 2 and v["max"] == 5, str(v)[:200])
        # The first save makes them one fleet, from the same numbers.
        await setp(s, pr, mode="auto")
        v = await view(pr)
        check("saving makes them one fleet of the same total",
              v["source"] == "project" and (v["min"], v["max"]) == (2, 5)
              and v["size"] == 5 and v["separate_fleets"] == 0, str(v)[:200])
        n = len(W.launched)
        await sweep(2)
        check("...and the old settings no longer act as well",
              len(W.launched) == n and await split_now(s, pr)
              == {"aws": 3, "digitalocean": 2})
        await off(s, pr)


async def second_cloud_on_site():
    print("\n== upgrade: autoscaling on AWS, a second site account that is off ==")
    async with SessionLocal() as s:
        site_do = account("digitalocean")           # autoscale off
        s.add(site_do)
        pr, _ = await project(s, "FS-UPOWN", ["aws"], autoscale_enabled=True,
                              autoscale_max=3)
        inherits, _ = await project(s, "FS-UPSITE")
        s.add(account("aws", autoscale_enabled=True, autoscale_max=2))
        await s.commit()
        for p in (pr, inherits):
            await queue(s, p)
        await sweep(5)
        check("a project on its own AWS account stays on AWS, at its own maximum",
              await split_now(s, pr) == {"aws": 3})
        check("...and so does one on the site's AWS account",
              await split_now(s, inherits) == {"aws": 2})
        check("...nothing was launched on the other cloud, which is offered",
              {x[0] for x in W.launched} == {"aws"} and all([
                  cloud(await view(p), "digitalocean")["note"] == "available, not enabled"
                  for p in (pr, inherits)]), str(W.launched))
        # A person edits the limits: still not a yes to the other cloud.
        await setp(s, pr, max=5)
        await sweep(3)
        check("...nor after a save that does not name it",
              await split_now(s, pr) == {"aws": 5}
              and {x[0] for x in W.launched} == {"aws"})
        await setp(s, pr, max=7, mode="auto",
                   clouds=[{"provider": "digitalocean", "enabled": True}])
        await sweep(2)
        check("...only once a person turns it on",
              await split_now(s, pr) == {"aws": 5, "digitalocean": 2})
        await off(s, pr)
        await s.execute(text("DELETE FROM cloud_accounts WHERE project_id IS NULL"))
        await s.commit()


async def failed_launches():
    print("\n== failed launches, on an account's own settings ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-LEGACY", ["aws"], autoscale_enabled=True,
                               autoscale_max=4)
        aid = ac["aws"].id
        # As an older version left it: a failed launch standing in for a Ghost.
        s.add(Agent(project_id=pr.id, name="g-old-failure", cloud_account_id=aid,
                    cloud_provider="aws", cloud_region="us-east-1", autoscaled=True,
                    cloud_state="error", cloud_note="launch failed: synthetic",
                    created_at=NOW - timedelta(days=2), **cloudaws._mint_token()[1]))
        await s.commit()

        async def mine():
            return list((await s.execute(select(Agent).where(
                Agent.cloud_account_id == aid).order_by(Agent.id)
                .execution_options(populate_existing=True))).scalars())

        async def pass_time(minutes):
            await s.execute(text(
                "UPDATE agents SET created_at = created_at - make_interval(mins => :m), "
                "retired_at = retired_at - make_interval(mins => :m) "
                "WHERE cloud_account_id = :a"), {"m": minutes, "a": aid})
            await s.commit()

        await sweep(2)
        old = (await mine())[0]
        check("a failed launch is retired with its reason, not counted as a Ghost",
              old.retired_at and old.retired_reason == "launch failed: synthetic",
              str(old.retired_reason))
        check("...and is not replaced at once", not W.launched)
        await pass_time(6)
        await sweep(1)
        check("...but after the wait, so the fleet gets back to its minimum",
              await split_now(s, pr) == {"aws": 1})
        await sweep(3)
        check("...and then stops", len(W.launched) == 1)

        # The cloud stops launching, with nothing running and work queued.
        await s.execute(text("UPDATE agents SET retired_at = now(), "
                             "cloud_state = 'terminated' WHERE cloud_account_id = :a "
                             "AND retired_at IS NULL"), {"a": aid})
        await s.commit()
        await queue(s, pr)
        W.fail["aws"] = "InsufficientInstanceCapacity"
        base, tries = len(await mine()), []
        r = {"up": 0}
        for minute in range(6 * 60):
            n = len(await mine())
            r = await sweep(1)
            if len(await mine()) > n:
                tries.append(minute)
            await pass_time(1)
        gaps = [b - a for a, b in itertools.pairwise(tries)]
        check("six hours of failures, swept every minute: a handful of tries, spaced "
              "5, 10, 20, 40 and then 60 minutes", 7 <= len(tries) <= 10
              and all(abs(g - w) <= 1 for g, w in zip(
                  gaps, [5, 10, 20, 40, 60, 60, 60, 60, 60], strict=False)), str(gaps))
        check("...none of them reported as a launch", r["up"] == 0
              and len(await mine()) == base + len(tries))
        c = cloud(await view(pr), "aws")
        check("...and the panel says it is backing off, and why",
              "InsufficientInstanceCapacity" in (c["blocked"] or "") and c["retry_at"],
              str(c["blocked"]))
        W.fail.clear()
        await pass_time(61)
        await sweep(1)
        check("it recovers by itself", await split_now(s, pr) == {"aws": 1})
        await sweep(1)
        check("...and a Ghost that enrolled ends the waiting", await split_now(s, pr)
              == {"aws": 2} and await autoscale.launch_hold(s, ac["aws"], pr.id) is None)
        await off(s, pr)

        # The dearer loop: the instance starts and bills, the Ghost never calls.
        pr, ac = await project(s, "FS-SILENT", ["aws"], autoscale_enabled=True)
        aid = ac["aws"].id
        live = 0
        for _ in range(6 * 60):
            async with SessionLocal() as s2:
                await autoscale.autoscale_sweep(s2)
            await cloudaws.drain_followups()
            live = max(live, await cloudaws._running_count(s, aid))
            await pass_time(1)
        check("six hours of Ghosts that never enroll: under ten instances, one at a "
              "time, each terminated", 4 <= len(W.launched) < 10 and live == 1
              and len(W.terminated) >= len(W.launched) - 1,
              f"{len(W.launched)} {len(W.terminated)} {live}")
        await off(s, pr)

        # Failed, and its instance will not go: it may still bill.
        pr, ac = await project(s, "FS-LEAK", ["aws"], autoscale_enabled=True,
                               autoscale_max=2)
        aid = ac["aws"].id
        real = FakeFleet.terminate

        def refuse(self, iid, alloc):
            raise RuntimeError("synthetic: terminate refused")
        FakeFleet.terminate = refuse
        for _ in range(8 * 60):
            async with SessionLocal() as s2:
                await autoscale.autoscale_sweep(s2)
            await pass_time(1)
        check("instances that cannot be terminated count against the maximum",
              len(W.launched) == 2, str(W.launched))
        FakeFleet.terminate = real
        await sweep(1)
        check("...and are terminated once the cloud allows it", len(W.terminated) == 2
              and all(a.retired_at for a in await mine()), str(W.terminated))
        await off(s, pr)


async def fixed_by_a_person():
    print("\n== a person ends the wait; a key or a model does not ==")
    from types import SimpleNamespace

    from fastapi import HTTPException, Request

    from app.models import User
    from app.routers import cloud as routes
    from app.toolrun import IN_TOOL

    def req(key=None):
        q = Request({"type": "http", "method": "POST", "path": "/", "scheme": "https",
                     "query_string": b"", "headers": [(b"host", b"oddjob.acme.example")]})
        if key:
            q.state.api_key_name = key
        return q

    passes = SimpleNamespace(ok=True, reach=True)
    real = cloudaws.check_access, cloudaws.probe_server

    async def probe(url, insecure):
        return {"server_reachable": passes.reach}
    cloudaws.check_access = lambda *a: {"ok": passes.ok}
    cloudaws.probe_server = probe

    async with SessionLocal() as s:
        user = User(username="fs-person", password_hash="x")
        s.add(user)
        await s.commit()

        async def save(pr, acct, request, **kw):
            await s.refresh(acct)
            body = {k: getattr(acct, k) for k in routes.CloudAccountIn.model_fields
                    if hasattr(acct, k)}
            body["autoscale_regions"] = [
                x for x in (acct.autoscale_regions or "").split(",") if x]
            body = routes.CloudAccountIn(**{**body, **kw})
            if pr is None:
                await routes.set_site_account(body, request, "aws", user, s)
            else:
                await routes.set_account(body, request, pr.code, "aws", pr, user, s)

        async def test(pr, request, **kw):
            await routes.test_access(request, routes.CloudTestIn(**kw), pr.code,
                                     "aws", pr, user, s)

        async def try_now(pr, provider="aws"):
            try:
                await routes.try_now(req(), pr.code, provider, pr, user, s)
                return 200
            except HTTPException as e:
                return e.status_code

        async def waiting(pr):
            return cloud(await view(pr), "aws")["waiting"]

        async def tries(pr):
            return len((await s.execute(select(Agent.id).where(
                Agent.project_id == pr.id))).scalars().all())

        async def minute_later():
            await s.execute(text("DELETE FROM autoscale_leases WHERE key LIKE 'try:%'"))
            await s.commit()

        for engine in ("accounts", "policy"):
            pr, ac = await project(s, f"FS-FIX-{engine.upper()}", ["aws"],
                                   autoscale_enabled=engine == "accounts",
                                   autoscale_max=2)
            acct = ac["aws"]
            if engine == "policy":
                await setp(s, pr, enabled=True, mode="auto", max=2, clouds=[ON2[0]])
            await queue(s, pr)
            check(f"{engine}: nothing to try when nothing waits", await try_now(pr) == 409)
            W.fail["aws"] = "synthetic: no permission"
            await sweep(2)
            check("...a failed launch waits", await waiting(pr) and await tries(pr) == 1)

            await save(pr, acct, req("laptop"), instance_type="t3.medium")
            await test(pr, req("laptop"))
            mark = IN_TOOL.set(True)
            await save(pr, acct, req(), instance_type="t3.large")
            await test(pr, req())
            IN_TOOL.reset(mark)
            await sweep(1)
            check("...a key or a model that saves and tests the account changes nothing",
                  await waiting(pr) and await tries(pr) == 1)
            await save(pr, acct, req())
            passes.ok = False
            await test(pr, req())
            passes.ok, passes.reach = True, False
            await test(pr, req())
            passes.reach = True
            await test(pr, req(), secret_key="synthetic-other")
            await sweep(1)
            check("...nor does a save that changed nothing, a failed test, or a test of "
                  "other credentials", await waiting(pr) and await tries(pr) == 1)

            check("...a person may ask for one try", await try_now(pr) == 200)
            check("...once a minute", await try_now(pr) == 429)
            await sweep(3)
            check("...it makes one try", await tries(pr) == 2 and await waiting(pr),
                  str(await tries(pr)))
            c = cloud(await view(pr), "aws")
            left = datetime.fromisoformat(c["retry_at"]) - datetime.now(UTC)
            check("...and failing, the next wait is longer, not started over",
                  timedelta(minutes=8) < left <= timedelta(minutes=10), str(left))

            await test(pr, req())
            check("...a test that passes ends the wait", not await waiting(pr))
            await sweep(2)
            c = cloud(await view(pr), "aws")
            left = datetime.fromisoformat(c["retry_at"]) - datetime.now(UTC)
            check("...and the count starts over", await tries(pr) == 3
                  and left <= timedelta(minutes=5), str(left))
            W.fail.clear()
            await save(pr, acct, req(), instance_type="t3.small")
            check("...so does saving a change", not await waiting(pr))
            await sweep(1)
            check("...and it launches at once", await split_now(s, pr) == {"aws": 1})

            # At its maximum, and waiting.
            await sweep(1)
            W.fail["aws"] = "synthetic"
            await s.execute(text("UPDATE agents SET retired_at = now(), cloud_state = "
                                 "'terminated' WHERE id = (SELECT max(id) FROM agents "
                                 "WHERE project_id = :p)"), {"p": pr.id})
            await s.commit()
            await sweep(1)
            await s.execute(text("UPDATE cloud_accounts SET autoscale_max = 1 "
                                 "WHERE id = :a"), {"a": acct.id})
            await s.execute(text("UPDATE autoscale_policies SET max_ghosts = 1 "
                                 "WHERE project_id = :p"), {"p": pr.id})
            await s.commit()
            await minute_later()
            W.fail.clear()
            n = len(W.launched)
            asked = await try_now(pr)
            await sweep(2)
            check("...a try never goes over the maximum", asked == 200
                  and len(W.launched) == n and await split_now(s, pr) == {"aws": 1},
                  f"{asked} {await split_now(s, pr)}")
            await minute_later()
            await s.execute(text("UPDATE autoscale_policies SET max_ghosts = 2 "
                                 "WHERE project_id = :p"), {"p": pr.id})
            await s.commit()
            await off(s, pr)

        # One site account, two projects waiting on it.
        site = account("aws")
        s.add(site)
        await s.commit()
        prs = [(await project(s, f"FS-FIXSITE{i}"))[0] for i in range(2)]
        for p in prs:
            await setp(s, p, enabled=True, mode="auto", max=2, clouds=[ON2[0]])
        W.fail["aws"] = "synthetic"
        await sweep(1)
        held = [await waiting(p) for p in prs]
        await save(None, site, req(), instance_type="t3.medium")
        check("a site account that is fixed ends the wait of every project on it",
              all(held) and not any([await waiting(p) for p in prs]), str(held))
        for p in prs:
            await off(s, p)
        await s.execute(text("DELETE FROM cloud_accounts WHERE project_id IS NULL"))
        # The HTTP part below starts with the first user's setup.
        await s.execute(text("DELETE FROM users WHERE id = :i"), {"i": user.id})
        await s.commit()
    cloudaws.check_access, cloudaws.probe_server = real


async def automatic():
    print("\n== automatic ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-AUTO", ["aws", "digitalocean", "azure"])
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="auto", max=6, clouds=[
            {"provider": p, "enabled": True} for p in ("aws", "digitalocean", "azure")])
        await sweep(1)
        d = (await view(pr))["decisions"][0]
        check("with nothing running, the lowest estimated price wins, and it says so",
              W.launched[0][0] == "aws" and "estimated price" in d["reason"]
              and d["action"] == "launch", str(d))
        await sweep(2)
        check("then the fleet spreads", await split_now(s, pr)
              == {"aws": 1, "digitalocean": 1, "azure": 1})
        W.free["aws"] = {"us-east-1": 0, "eu-west-1": 2}
        await sweep(1)
        check("a full region is skipped for one with room",
              W.launched[-1][:1] + W.launched[-1][2:3] == ("aws", "eu-west-1"),
              str(W.launched[-1]))
        W.free["digitalocean"] = {"nyc3": 0}
        await sweep(1)
        v = await view(pr)
        check("a cloud with no address room is passed over, and shown why",
              W.launched[-1][0] == "azure"
              and "no address room" in (cloud(v, "digitalocean")["blocked"] or ""),
              str(cloud(v, "digitalocean")))
        await sweep(3)
        check("the fleet's maximum holds over all clouds",
              sum((await split_now(s, pr)).values()) == 6)
        await off(s, pr)

        pr, ac = await project(s, "FS-PRICE", ["aws", "gcp"])
        await setp(s, pr, enabled=True, mode="auto", clouds=[
            {"provider": "aws", "enabled": True, "instance_type": "x9.mega"},
            {"provider": "gcp", "enabled": True}])
        W.free["gcp"] = {"us-central1": 50}
        await sweep(1)
        d = (await view(pr))["decisions"][0]
        check("with a price unknown, none is made up: address room decides",
              W.launched[-1][0] == "gcp" and "no known price for x9.mega" in d["reason"],
              str(d))
        await off(s, pr)


async def failover():
    print("\n== failover, backoff and recovery ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-FAIL", ["aws", "digitalocean"])
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="manual", max=8, clouds=ON2)
        W.fail["aws"] = "InsufficientInstanceCapacity"
        r = await sweep(1)
        v = await view(pr)
        check("a failed launch moves to the other cloud in the same tick",
              r["up"] == 1 and W.launched[-1][0] == "digitalocean"
              and [d["action"] for d in v["decisions"][:2]] == ["launch", "failed"],
              str(v["decisions"][:2]))
        check("...the reason names both", "belongs elsewhere" in v["decisions"][0]["reason"]
              and "InsufficientInstanceCapacity" in v["decisions"][0]["reason"],
              v["decisions"][0]["reason"])
        await sweep(2)
        v = await view(pr)
        a = cloud(v, "aws")
        tries = (await s.execute(select(Agent).where(
            Agent.project_id == pr.id, Agent.cloud_provider == "aws"))).scalars().all()
        check("the failing cloud is left alone while it backs off",
              len(tries) == 1 and await split_now(s, pr) == {"digitalocean": 3},
              str(len(tries)))
        check("...the shortfall is shown with its reason",
              a["target"] == 1 or a["target"] == 2, str(a))
        check("...in `behind`", a["actual"] == 0 and "backing off" in (a["behind"] or ""),
              str(a))
        for t in tries:
            await s.refresh(t)
        check("a failed launch does not stand in for a Ghost: its row is retired",
              all(t.retired_at and "launch failed" in t.retired_reason for t in tries),
              str([t.retired_reason for t in tries]))
        # Still failing at the retry: a longer wait.
        await age_backoff(s, pr, 6)
        await sweep(1)
        st = await state(s, pr)
        wait = (datetime.fromisoformat(st["aws"]["retry_at"])
                - datetime.fromisoformat(st["aws"]["failed_at"]))
        check("it is tried again, and waits longer when that fails too",
              st["aws"]["failures"] == 2 and wait == timedelta(minutes=10), str(st["aws"]))
        W.fail.clear()
        await age_backoff(s, pr, 9)
        await sweep(1)
        check("...not before", not any(x[0] == "aws" for x in W.launched))
        n = await split_now(s, pr)
        await age_backoff(s, pr, 2)
        await sweep(1)
        got = await split_now(s, pr)
        check("once it recovers it gets the next Ghosts, back towards the split",
              got.get("aws") == 1 and got["digitalocean"] == n["digitalocean"], str(got))
        await sweep(1)
        st = await state(s, pr)
        check("a Ghost that arrives clears the failures", not st["aws"].get("failures"),
              str(st["aws"]))
        await off(s, pr)

        pr, ac = await project(s, "FS-DOWN", ["aws", "digitalocean"])
        await setp(s, pr, enabled=True, mode="auto", clouds=ON2)
        W.fail.update(aws="no", digitalocean="no")
        r = await sweep(2)
        v = await view(pr)
        check("with every cloud down it waits and says why, without a storm of tries",
              r["up"] == 0 and v["decisions"][0]["action"] == "wait"
              and "AWS: " in v["decisions"][0]["reason"]
              and "DigitalOcean: " in v["decisions"][0]["reason"]
              and len(v["decisions"]) == 4, str(v["decisions"]))
        await off(s, pr)


async def caps():
    print("\n== the hard limits win ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-CAP", ["aws", "digitalocean"], max_instances=2)
        await queue(s, pr)
        _, detail = await setp(s, pr, enabled=True, mode="manual", max=20, clouds=ON2)
        await sweep(7)
        await s.refresh(ac["aws"])
        v = await view(pr)
        check("the accounts' caps stop the fleet, whatever its maximum",
              await split_now(s, pr) == {"aws": 2, "digitalocean": 2}, str(v["size"]))
        check("...and are not raised, but the difference is pointed out",
              ac["aws"].max_instances == 2 and "allow 4 Ghosts" in (v["warning"] or ""),
              str(v["warning"]))
        await off(s, pr)

        pr, ac = await project(s, "FS-OWN", ["aws", "digitalocean"])
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="manual", max=5, clouds=[
            {**ON2[0], "cap": 1}, ON2[1]])
        await sweep(6)
        v = await view(pr)
        check("a cloud's own cap sends the rest elsewhere",
              await split_now(s, pr) == {"aws": 1, "digitalocean": 4}
              and "own cap of 1" in (cloud(v, "aws")["behind"] or ""),
              str(cloud(v, "aws")))
        await off(s, pr)

        # A Ghost launched by hand bills too.
        pr, ac = await project(s, "FS-HAND", ["aws"])
        await queue(s, pr)
        for _ in range(2):
            await ghost(s, pr, ac["aws"], autoscaled=False)
        await setp(s, pr, enabled=True, max=3, clouds=[ON2[0]])
        await sweep(3)
        check("Ghosts launched by hand count towards the maximum",
              await split_now(s, pr) == {"aws": 3})
        await off(s, pr)

        # Two projects on one site account share its cap, launching at once.
        site = account("aws", None, max_instances=3)
        s.add(site)
        await s.commit()
        prs = []
        for i in range(4):
            p, _ = await project(s, f"FS-SITE{i}")
            await queue(s, p, 300)
            await setp(s, p, enabled=True, max=5, clouds=[ON2[0]])
            prs.append(p)
        await sweep(3)
        n = await cloudaws._running_count(s, site.id)
        check("four projects launching together do not exceed a shared account's cap",
              n == 3, str(n))
        for p in prs:
            await off(s, p)
        await s.execute(text("DELETE FROM cloud_accounts WHERE project_id IS NULL"))
        await s.commit()


async def drains():
    print("\n== what goes first ==")
    async with SessionLocal() as s:
        # A split change: nothing is killed for it.
        pr, ac = await project(s, "FS-SPLIT", ["aws", "digitalocean"])
        gs = [await ghost(s, pr, ac["aws"], busy=True) for _ in range(4)]
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="manual", min=1, max=6, clouds=[
            {**ON2[0], "share": 25}, {**ON2[1], "share": 75}])
        await sweep(4)
        for g in gs:
            await s.refresh(g)
        check("changing the split drains no busy Ghost",
              not any(g.drain_requested_at for g in gs) and not W.terminated)
        check("...the difference is made up by what is launched next",
              await split_now(s, pr) == {"aws": 4, "digitalocean": 2})
        await off(s, pr)

        # Over the ceiling: idle first, then the over-represented cloud.
        pr, ac = await project(s, "FS-OVER", ["aws", "digitalocean"])
        a_busy = [await ghost(s, pr, ac["aws"], busy=True) for _ in range(3)]
        a_idle = await ghost(s, pr, ac["aws"])
        d_idle = [await ghost(s, pr, ac["digitalocean"]) for _ in range(2)]
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="manual", min=1, max=5, clouds=ON2)
        await sweep(1)
        for g in (*a_busy, a_idle, *d_idle):
            await s.refresh(g)
        check("over the ceiling, the idle Ghost of the cloud above its share goes",
              a_idle.drain_requested_at and not any(
                  g.drain_requested_at for g in (*a_busy, *d_idle)))
        await setp(s, pr, max=2, min=1)
        await sweep(1)
        for g in (*a_busy, *d_idle):
            await s.refresh(g)
        check("...then the other idle ones, before any busy one",
              all(g.drain_requested_at for g in d_idle)
              and sum(1 for g in a_busy if g.drain_requested_at) == 1)
        b = next(g for g in a_busy if g.drain_requested_at)
        check("a busy Ghost only stops taking work; its instance stays",
              b.cloud_state == "running" and b.retired_at is None)
        await off(s, pr)

        # The work is done: down to the floor, evenly.
        pr, ac = await project(s, "FS-DONE", ["aws", "digitalocean"])
        for _ in range(4):
            await ghost(s, pr, ac["aws"])
        await ghost(s, pr, ac["digitalocean"])
        await setp(s, pr, enabled=True, mode="auto", min=2, max=9, clouds=ON2)
        await sweep(2)
        check("winding down takes from the bigger cloud",
              await split_now(s, pr) == {"aws": 1, "digitalocean": 1})
        await off(s, pr)

        # A cloud that will not terminate must not be recycled into a pile.
        pr, ac = await project(s, "FS-STUCK", ["aws", "digitalocean"])
        for _ in range(3):
            await ghost(s, pr, ac["aws"], version="0.1.0")
        await setp(s, pr, enabled=True, mode="auto", min=3, max=9, clouds=ON2)
        real = FakeFleet.terminate

        def refuse(self, iid, alloc):
            raise RuntimeError("synthetic: terminate refused")
        FakeFleet.terminate = refuse
        await sweep(6)
        rows = (await s.execute(select(Agent).where(
            Agent.project_id == pr.id, Agent.drain_requested_at.is_not(None))
            .execution_options(populate_existing=True))).scalars().all()
        check("while an old Ghost cannot be terminated, no second is recycled",
              len(rows) == 1 and len(W.launched) == 1, f"{len(rows)} {W.launched}")
        FakeFleet.terminate = real
        await off(s, pr)

        # Recycling is where an idle fleet comes back to its split.
        pr, ac = await project(s, "FS-ROLL", ["aws", "digitalocean"])
        for _ in range(3):
            await ghost(s, pr, ac["aws"], version="0.1.0")
        await ghost(s, pr, ac["digitalocean"], version="0.1.0")
        await setp(s, pr, enabled=True, mode="manual", min=4, max=9, clouds=ON2)
        worst = 9
        for _ in range(3):
            await sweep(1)
            worst = min(worst, sum((await split_now(s, pr)).values()))
        first = await split_now(s, pr)
        await sweep(12)
        check("a release behind: replaced one at a time, the crowded cloud first",
              worst >= 3 and first.get("aws", 0) <= 2 and first["digitalocean"] >= 1,
              f"{worst} {first}")
        check("...and the replacements settle on the split, then stop",
              await split_now(s, pr) == {"aws": 2, "digitalocean": 2},
              str(await split_now(s, pr)))
        n = len(W.launched)
        await sweep(4)
        check("...no flapping", len(W.launched) == n)
        # A cloud turned off is emptied, one Ghost at a time.
        await setp(s, pr, clouds=[{"provider": "aws", "enabled": False},
                                  {"provider": "digitalocean", "share": 100}])
        await sweep(10)
        check("a cloud that is turned off has its Ghosts replaced elsewhere",
              await split_now(s, pr) == {"digitalocean": 4}, str(await split_now(s, pr)))
        await off(s, pr)


async def accounts():
    print("\n== which account ==")
    async with SessionLocal() as s:
        site = {p: account(p) for p in ("aws", "digitalocean")}
        s.add_all(site.values())
        await s.commit()
        pr, ac = await project(s, "FS-MIX", ["digitalocean"])
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="manual", max=4, clouds=ON2)
        await sweep(2)
        check("each cloud uses the project's own account, else the site's",
              {(p, a) for p, a, *_ in W.launched}
              == {("aws", site["aws"].id), ("digitalocean", ac["digitalocean"].id)})
        # The project gets its own AWS account afterwards.
        own = account("aws", pr.id)
        s.add(own)
        await s.commit()
        n = len(W.launched)
        await sweep(4)
        v = await view(pr)
        check("an account that replaces the approved one is not used until somebody "
              "enables it", all(x[1] != own.id for x in W.launched)
              and not cloud(v, "aws")["enabled"]
              and "enable it again" in cloud(v, "aws")["note"], str(cloud(v, "aws")))
        gone = [t for t in W.terminated if t[0] == "aws"]
        check("Ghosts are terminated on the account they were launched from",
              gone and all(a == site["aws"].id for _, a, _ in gone), str(gone))
        await setp(s, pr, clouds=ON2, max=6)
        await sweep(4)
        check("...then it is", any(x[1] == own.id for x in W.launched[n:]))
        await off(s, pr)

        # The site default.
        plain, _ = await project(s, "FS-PLAIN")
        others = set(await policies.governed_ids(s))
        await setp(s, None, enabled=True, mode="auto", max=2, clouds=ON2)
        gov = await policies.governed_ids(s)
        check("a site default covers a project with no policy and no account",
              plain.id in gov and plain.id not in others
              and (await policies.resolve(s, plain.id))[1] == "site")
        check("...and not one with its own policy",
              (await policies.resolve(s, pr.id))[1] == "project")
        ownacct, _ = await project(s, "FS-OWNACCT", ["aws"])
        check("...or its own account, whose autoscaling somebody left off",
              (await policies.resolve(s, ownacct.id)) == (None, "accounts")
              and ownacct.id not in await policies.enabled_projects(s))
        await policies.follow_site(s, pr.id)
        await s.commit()
        check("a project can choose to follow it",
              (await policies.resolve(s, pr.id))[1] == "site")
        await setp(s, plain, max=3)
        p, src = await policies.resolve(s, plain.id)
        check("the first change on a project starts from the site default",
              src == "project" and p.enabled and p.max_ghosts == 3)
        await s.execute(text("DELETE FROM autoscale_policies WHERE project_id IS NULL"))
        await s.execute(text("DELETE FROM cloud_accounts WHERE project_id IS NULL"))
        await s.commit()
        check("without a default, a project that followed it is off",
              pr.id not in await policies.enabled_projects(s))
        await off(s, plain)


async def overlap():
    print("\n== overlapping sweeps, and a cloud that hangs ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-RACE", ["aws", "digitalocean"])
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="auto", max=9, clouds=ON2)
        # Two processes: nothing in memory is shared, only the database.
        now = datetime.now(UTC)
        rs = await asyncio.gather(*(fleetscale.project_unit(pr.id, now)
                                    for _ in range(6)))
        await fleetscale.drain_tasks()
        check("six passes at once launch one Ghost",
              sum(r["up"] for r in rs) == 1 and len(W.launched) == 1, str(rs))
        check("...and leave no lease behind", not (await s.execute(
            select(AutoscaleLease))).scalars().all())
        t1 = await fleetscale.take_lease(s, "x", timedelta(seconds=-1))
        t2 = await fleetscale.take_lease(s, "x", timedelta(minutes=1))
        check("a lease left by a dead process runs out",
              t1 and t2 and await fleetscale.take_lease(s, "x", timedelta(1)) is None)
        await fleetscale.drop_lease(s, "x", t2)
        await off(s, pr)

        pr, ac = await project(s, "FS-HANG", ["aws", "digitalocean"])
        await queue(s, pr)
        await setp(s, pr, enabled=True, mode="manual", max=4, clouds=ON2)
        gate = W.hang["aws"] = threading.Event()
        # Long enough for the other cloud to answer on a busy machine.
        fleetscale.LAUNCH_WAIT = 2.0
        async with SessionLocal() as s2:
            await autoscale.autoscale_sweep(s2)
        v = await view(pr)
        check("a launch that hangs is left running and shown",
              cloud(v, "aws")["launching"] and v["decisions"][0]["action"] == "launching",
              str(v["decisions"][:1]))
        for _ in range(2):
            async with SessionLocal() as s2:
                await autoscale.autoscale_sweep(s2)
        check("...the other cloud goes on, and the hung one is not launched on twice",
              [x[0] for x in W.launched] == ["digitalocean"] * len(W.launched)
              and len(W.launched) >= 1
              and len((await s.execute(select(Agent).where(
                  Agent.project_id == pr.id,
                  Agent.cloud_provider == "aws"))).scalars().all()) == 1,
              str(W.launched))
        fleetscale.LAUNCH_PATIENCE = timedelta(0)
        for _ in range(4):
            async with SessionLocal() as s2:
                await autoscale.autoscale_sweep(s2)
        n = await split_now(s, pr)
        check("past its patience the others fill in, still under the ceiling "
              "with the hung launch counted", n == {"digitalocean": 3}, str(n))
        gate.set()
        await fleetscale.drain_tasks()
        got = await split_now(s, pr)
        check("when it does answer, its Ghost is recorded", got.get("aws") == 1
              and sum(got.values()) == 4, str(got))
        fleetscale.LAUNCH_PATIENCE = timedelta(minutes=4)
        fleetscale.LAUNCH_WAIT = 45.0
        await off(s, pr)

        pr, ac = await project(s, "FS-QHANG", ["aws", "digitalocean"])
        await setp(s, pr, enabled=True, mode="auto", clouds=ON2)
        gate = W.hang_quota["aws"] = threading.Event()
        fleetscale.QUOTA_WAIT = 0.3
        async with SessionLocal() as s2:
            await asyncio.wait_for(autoscale.autoscale_sweep(s2), 10)
        check("a cloud whose quota read hangs is passed over",
              [x[0] for x in W.launched] == ["digitalocean"]
              and "no answer" in (cloud(await view(pr), "aws")["blocked"] or ""))
        gate.set()
        await fleetscale.drain_tasks()
        fleetscale.QUOTA_WAIT = 25.0
        await off(s, pr)

        # A restart in the middle of a launch.
        lost = await ghost(s, pr, ac["aws"], cloud_state="provisioning",
                           cloud_instance_id=None, last_seen=None,
                           created_at=datetime.now(UTC) - timedelta(hours=1))
        await cloudaws.recover_interrupted_launches(s)
        await s.refresh(lost)
        check("a launch cut off by a restart stops counting against the account",
              lost.cloud_state == "error" and "interrupted" in lost.cloud_note)
        await s.execute(text("DELETE FROM agents WHERE id = :i"), {"i": lost.id})
        await s.commit()


async def geo():
    print("\n== work that names a region ==")
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-GEO", ["aws", "digitalocean"])
        pr.ghost_mode = "geo"
        await setp(s, pr, enabled=True, mode="auto", max=5, clouds=ON2)
        await ghost(s, pr, ac["aws"], regions="us-east-1")
        await queue(s, pr, 1, region="ams3")
        await queue(s, pr, 1, region="eu")
        await sweep(1)
        a = (await s.execute(select(Agent).where(
            Agent.project_id == pr.id, Agent.cloud_region == "ams3"))).scalar_one_or_none()
        d = (await view(pr))["decisions"][0]
        check("a task waiting for a cloud region gets a Ghost there that may take it",
              W.launched and W.launched[-1][0] == "digitalocean" and a is not None
              and a.regions == "ams3", str(W.launched))
        check("...and a label that is no cloud region is named, not guessed at",
              "waits for ams3" in d["reason"] and "region eu" in d["reason"], d["reason"])
        n = len(W.launched)
        await sweep(2)
        check("...once", len(W.launched) == n, str(W.launched))
        await off(s, pr)


async def slack():
    print("\n== the Slack commands follow the policy ==")
    from types import SimpleNamespace

    from app import slackcmd
    async with SessionLocal() as s:
        pr, ac = await project(s, "FS-SLACK", ["aws", "digitalocean"])
        await setp(s, pr, mode="manual", min=1, max=4, clouds=ON2)
        authz = SimpleNamespace(project=pr, role="admin", user=None)
        said = await slackcmd._ghosts_autoscale_toggle(s, authz, {}, True)
        p, _ = await policies.resolve(s, pr.id)
        await s.refresh(ac["aws"])
        check("on turns the policy on, not an account",
              p.enabled and "enabled" in said and not ac["aws"].autoscale_enabled, said)
        _, err = await slackcmd._apply_autoscale(s, authz, {}, amin=9)
        check("a bound that cannot be is refused", err and "greater" in err, str(err))
        for row in (pr, p, *ac.values()):
            await s.refresh(row)            # the refusal rolled back
        said = await slackcmd._ghosts_autoscale_detail(s, authz, "")
        check("the status lists each cloud's share", "AWS:" in said and "50%" in said, said)
        await slackcmd._ghosts_autoscale_toggle(s, authz, {}, False)
        await s.refresh(p)
        check("off turns all of it off", not p.enabled)
        await off(s, pr)


async def main():
    for part in (upgrade, second_cloud_on_site, failed_launches,
                 fixed_by_a_person,
                 automatic, failover, caps, drains, accounts, overlap, geo,
                 slack):
        await part()


asyncio.run(main())

# =====================================================================
print("\n== over HTTP ==")
PW = "correct horse battery 1"
admin = call("/api/auth/setup", "POST", {"username": "root", "password": PW})[1]["access_token"]
call("/api/projects", "POST", {"code": "FSH", "name": "FSH"}, token=admin)
P = "/api/ghosts/cloud/autoscale-policy?project=FSH"
st, v = call(P, token=admin)
check("with no account there is nothing to enable", st == 200 and v["clouds"] == []
      and v["enabled"] is False and v["mode"] == "auto", str(v)[:200])
st, r = call(P, "PUT", {"enabled": True}, token=admin)
check("...and enabling says so", st == 422 and "no cloud account" in str(r), str(r))
# No secret on file: these accounts can never launch.
for p in ("aws", "digitalocean"):
    call(f"/api/ghosts/cloud?project=FSH&provider={p}", "PUT",
         {"server_url": "https://oddjob.acme.example"}, token=admin)
st, r = call(P, "PUT", {"enabled": True, "mode": "manual", "clouds": [
    {"provider": "aws", "enabled": True, "share": 60},
    {"provider": "digitalocean", "enabled": True, "share": 30}]}, token=admin)
check("a split that is not 100% is refused", st == 422 and "90%" in str(r), str(r))
for share in (50.5, -1, 101, "50"):
    st, r = call(P, "PUT", {"clouds": [{"provider": "aws", "share": share}]}, token=admin)
    check(f"a share of {share!r} is refused", st == 422, str(r)[:120])
check("...and nothing was saved", call(P, token=admin)[1]["source"] == "accounts")
st, v = call(P, "PUT", {"enabled": True, "mode": "manual", "min": 1, "max": 5, "clouds": [
    {"provider": "aws", "enabled": True, "share": 60, "regions": ["us-east-1"]},
    {"provider": "digitalocean", "enabled": True, "share": 40}]}, token=admin)
check("a split of 100% is saved", st == 200 and v["source"] == "project"
      and [c["share"] for c in v["clouds"]] == [60, 40], str(v)[:200])
check("no secret comes back", "secret_key" not in json.dumps(v))
st, r = call(P, "PUT", {"clouds": [{"provider": "gcp", "enabled": True}]}, token=admin)
check("a cloud with no account cannot be enabled", st == 422, str(r))
st, r = call(P, "PUT", {"clouds": [{"provider": "aws", "regions": ["nyc3"]}]}, token=admin)
check("a region must look like that cloud's", st == 422, str(r))
OLD = "/api/ghosts/cloud/autoscale?project=FSH"
st, e = call(OLD + "&provider=aws", "PUT", {"enabled": True, "min": 2, "max": 50,
                                            "regions": ["us-east-1"]}, token=admin)
check("the older one-cloud PUT edits the policy, and raises no cap",
      st == 200 and e["autoscale_min"] == 2 and e["autoscale_max"] == 50
      and e["autoscale_source"] == "project" and e["max_instances"] == 10, str(e)[:300])
st, e = call(OLD + "&provider=aws", "PUT", {"enabled": False, "min": 2, "max": 6}, token=admin)
v = call(P, token=admin)[1]
check("...turning one cloud off leaves the rest at 100%", v["enabled"]
      and [(c["enabled"], c["share"]) for c in v["clouds"]] == [(False, 0), (True, 100)],
      str(v["clouds"])[:300])
st, e = call(OLD, "PUT", {"enabled": False, "min": 2, "max": 6}, token=admin)
check("...and with no cloud named, the fleet", call(P, token=admin)[1]["enabled"] is False)
st, r = call(P, "DELETE", token=admin)
check("following a site default needs one", st == 409, str(r))
for name, role in (("reader", "user"), ("stranger", None)):
    call("/api/users", "POST", {"username": name, "password": PW,
                                "role": "user"}, token=admin)
    if role:
        call("/api/projects/FSH/acl", "POST", {"username": name, "role": role}, token=admin)
SITE = "/api/site/cloud/autoscale-policy"
tok = {n: (call("/api/auth/login", "POST", {
    "username": n, "password": PW})[1] or {}).get("access_token")
    for n in ("reader", "stranger")}
got = {n: (call(P, token=t)[0], call(P, "PUT", {"min": 1}, token=t)[0],
           call(P, "DELETE", token=t)[0], call(SITE, token=t)[0],
           call(SITE, "PUT", {"min": 1}, token=t)[0]) for n, t in tok.items()}
check("a member reads it and changes nothing; the site default is site admins'",
      all(tok.values()) and got["reader"][0] == 200
      and all(c in (403, 404) for c in got["reader"][1:]), str(got))
check("somebody outside the project sees nothing",
      all(c in (403, 404) for c in got["stranger"]), str(got))
TRY = "/api/ghosts/cloud/autoscale-try?project=FSH&provider=aws"
st, k = call("/api/auth/keys?name=model", "POST", token=admin)
got = [call(TRY, "POST", token=t)[0] for t in (tok["reader"], tok["stranger"], None)]
st, r = call(TRY, "POST", token=k["key"])
check("Try now is for a signed-in project admin: not a member, a stranger or a key",
      got[0] == 403 and got[1] in (403, 404) and got[2] == 401
      and st == 403 and "a person" in str(r)
      and call(P, token=k["key"])[0] == 200, f"{got} {st} {r}")
check("...who is told when nothing waits", call(TRY, "POST", token=admin)[0] == 409)
check("signed out: refused", call(P)[0] == 401 and call(SITE)[0] == 401)
call("/api/site/cloud?provider=aws", "PUT", {"server_url": "https://oddjob.acme.example"},
     token=admin)
st, v = call(SITE, "PUT", {"enabled": False, "mode": "auto", "clouds": [
    {"provider": "aws", "enabled": True}]}, token=admin)
check("the site default is saved", st == 200 and v["source"] == "site"
      and v["clouds"][0]["enabled"], str(v)[:200])
st, v = call(P, "DELETE", token=admin)
check("a project then can follow it", st == 200 and v["source"] == "site", str(v)[:200])
check("removing the default works", call(SITE, "DELETE", token=admin)[0] == 200)
with connect() as c:
    rows = [r[0] for r in c.execute("SELECT detail FROM audit_events WHERE action = "
                                    "'cloud.autoscale_policy' AND detail NOT LIKE 'via slack%%' "
                                    "ORDER BY id").fetchall()]
check("every change is audited, with what it was and what it is",
      len(rows) == 7 and "aws 60%" in rows[0] and " -> " in rows[1]
      and rows[-1] == "removed the site default", str(rows))

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
