"""Trap / honeypot awareness (app/traps.py) and the verification gate.

Two things are asserted:

  the score   a conservative heuristic — a normal host is not flagged; an
              improbable port count, a banner faked across many ports, or a
              self-naming honeypot is. Pure, no DB.
  the gate    the roadmap's 4.2 test: a target flagged trap-likely CANNOT
              auto-promote a finding to `verified`, even when the evidence is
              present verbatim — it is recorded `cannot_confirm` instead. The
              same supported finding on a normal host DOES verify, so the gate
              is the only thing holding it back.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import asyncio  # noqa: E402

import httpx  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app import traps  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


# ---------------------------------------------------------- the score, pure
print("== the trap score is a conservative heuristic ==")
norm, _ = traps.score([80, 443],
                       [{"port": 80, "name": "http", "banner": "nginx"},
                        {"port": 443, "name": "https", "banner": "nginx 1.25"}],
                       [{"title": "Acme Store"}])
check("a normal host is not flagged", norm < traps.LIKELY_AT, norm)

many = [{"port": p, "name": "http", "banner": ""} for p in range(1, 30)]
sc_many, _ = traps.score([s["port"] for s in many], many, [])
check("an improbable port count raises the score",
      sc_many >= 0.5, sc_many)

uniform = [{"port": p, "name": "x", "banner": "SSH-2.0-trap"} for p in range(1, 7)]
sc_u, reasons_u = traps.score([s["port"] for s in uniform], uniform, [])
check("the same banner on many ports counts",
      any("same banner" in r for r in reasons_u), reasons_u)

bait_sc, _ = traps.score([80], [{"port": 80, "name": "http", "banner": ""}],
                         [{"title": "T-Pot Honeypot — welcome"}])
check("a self-naming honeypot is flagged likely",
      bait_sc >= traps.LIKELY_AT, bait_sc)

print("\n== active probe_tells reads trap tells from responses (pure) ==")
# A normal host: the absent path 404s, real pages differ, no honeypot words.
normal_probes = [
    {"label": "/", "status": 200, "body": "<html>Acme Store homepage</html>"},
    {"label": "/about", "status": 200, "body": "<html>About Acme, our team</html>"},
    {"label": "/zzx9-nope", "status": 404, "body": "Not Found", "expect_absent": True},
]
ns, _ = traps.probe_tells(normal_probes)
check("a normal host scores no active tells", ns == 0.0, ns)

answers_everything = [
    {"label": "/zzx9-nope", "status": 200, "expect_absent": True,
     "body": "<html>Welcome! You found the admin panel</html>"},
]
ae, ae_r = traps.probe_tells(answers_everything)
check("answering a path that should not exist is a tell",
      ae >= 0.5 and any("should not exist" in r for r in ae_r), (ae, ae_r))

canned = [
    {"label": "/a", "status": 200, "body": "X" * 200},
    {"label": "/b", "status": 200, "body": "X" * 200},
]
cs, cs_r = traps.probe_tells(canned)
check("a byte-identical response to different requests is a tell",
      cs >= 0.4 and any("canned responder" in r for r in cs_r), (cs, cs_r))

check("a retry of ONE probe is not mistaken for the canned tell",
      traps.probe_tells([{"label": "/a", "status": 200, "body": "X" * 200},
                         {"label": "/a", "status": 200, "body": "X" * 200}])[0]
      == 0.0)

check("a honeypot signature in a probe response is decisive",
      traps.probe_tells([{"label": "/", "status": 200,
                          "server": "cowrie SSH honeypot",
                          "body": "login:"}])[0] >= traps.LIKELY_AT)

check("tells are additive and capped at 1.0",
      traps.probe_tells(answers_everything + canned
                        + [{"label": "/x", "body": "t-pot " + "y" * 50}])[0] <= 1.0)
check("empty probe list is no tell, not a crash",
      traps.probe_tells([]) == (0.0, []))

# ------------------------------------------------------------- the gate setup
PW = "traps-test-password"
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": PW}).json()["access_token"]
call("/api/projects", "POST", {"name": "Traps", "code": "TRAP"}, admin)
for host in ("normal.acme.example", "trap.acme.example"):
    call("/api/targets?project=TRAP", "POST", {"host": host}, admin)
    call("/api/vulns?project=TRAP", "POST",
         {"host": host, "title": f"Reflected XSS on {host}"}, admin)

MARK = "ALERT(document.cookie)//acme-trap-marker"
BODY = f"<html><body><script>{MARK}</script></body></html>"


async def bind_and_id(host):
    """Create a bound, quotable response for the host's finding, so its
    evidence is SUPPORTED; return the vuln id."""
    from app.db import SessionLocal
    from app.models import Project, Target, Vuln, WebAsset, WebAssetFile
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "TRAP"))).scalar_one()
        t = (await s.execute(select(Target).where(
            Target.project_id == pr.id, Target.host == host))).scalar_one()
        v = (await s.execute(select(Vuln).where(Vuln.target_id == t.id))).scalars().first()
        asset = WebAsset(project_id=pr.id, target_id=t.id,
                         url=f"https://{host}/app.js", kind="script")
        s.add(asset)
        await s.flush()
        s.add(WebAssetFile(asset_id=asset.id, project_id=pr.id, origin="raw",
                           path="x.js", body=BODY))
        v.asset_id = asset.id
        await s.commit()
        return v.id, t.id


async def flag_trap(target_id):
    """Flag a target trap-likely the way reconcile would — directly, to
    isolate the GATE from the scorer."""
    from app import tags as taglib
    from app.db import SessionLocal
    async with SessionLocal() as s:
        s.add(taglib.new_row("target", target_id, traps.LIKELY_TAG, None))
        await s.commit()


async def status_of(vid):
    from app.db import SessionLocal
    from app.models import Vuln
    async with SessionLocal() as s:
        return (await s.execute(select(Vuln.verification_status)
                                .where(Vuln.id == vid))).scalar()


vid_norm, tid_norm = asyncio.run(bind_and_id("normal.acme.example"))
vid_trap, tid_trap = asyncio.run(bind_and_id("trap.acme.example"))
for vid in (vid_norm, vid_trap):
    call(f"/api/vulns/{vid}/evidence", "POST", {"quote": MARK}, admin)

print("\n== the SAME supported finding verifies on a normal host ==")
r = call(f"/api/vulns/{vid_norm}/verification", "PATCH", {"status": "verified"}, admin)
check("normal host: supported finding verifies", r.status_code == 200,
      (r.status_code, r.text[:200]))
check("its status is verified", asyncio.run(status_of(vid_norm)) == "verified",
      asyncio.run(status_of(vid_norm)))

print("\n== a trap-likely host CANNOT auto-promote to verified ==")
asyncio.run(flag_trap(tid_trap))
r = call(f"/api/vulns/{vid_trap}/verification", "PATCH", {"status": "verified"}, admin)
check("trap host: verify is refused (422)", r.status_code == 422,
      (r.status_code, r.text[:200]))
check("the refusal names the trap",
      "trap" in r.text.lower() or "honeypot" in r.text.lower(), r.text[:200])
check("and the finding is recorded cannot_confirm, not verified",
      asyncio.run(status_of(vid_trap)) == "cannot_confirm",
      asyncio.run(status_of(vid_trap)))

print("\n== reconcile tags and withdraws from the host's own signals ==")


async def reconcile_with(services):
    from app.db import SessionLocal
    from app.models import Project, Service, Target
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "TRAP"))).scalar_one()
        t = Target(project_id=pr.id, host="pot.acme.example", kind="host")
        s.add(t)
        await s.flush()
        for p in services:
            s.add(Service(target_id=t.id, port=p, name="http",
                          protocol="tcp", state="open", banner="SSH-2.0-trap"))
        await s.flush()
        first = await traps.reconcile(s, t)
        await s.commit()
        # Now strip the services and reconcile again: the flag withdraws.
        svcs = (await s.execute(select(Service).where(Service.target_id == t.id))).scalars().all()
        for sv in svcs:
            await s.delete(sv)
        await s.flush()
        second = await traps.reconcile(s, t)
        await s.commit()
        return first, second


first, second = asyncio.run(reconcile_with(list(range(1, 30))))
check("an improbable host is flagged likely", first["likely"] is True, first)
check("reconcile adds the trap:likely tag", traps.LIKELY_TAG in first["added"], first)
check("when the signals go away the flag is withdrawn",
      second["likely"] is False and traps.LIKELY_TAG in second["removed"], second)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
