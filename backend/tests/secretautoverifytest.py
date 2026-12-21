"""One kind name per credential, and automatic verification (issue #541).

What is asserted:

  the kinds      every detector name a deployment has been seen to store
                 maps to a DELIBERATE kind (an exact table, not "whatever
                 it title-cases to"); duplicates collapse to one group;
                 the scanner's own rule stays beside it as evidence.
  the queue      the worker queues a check only where an allow-listed
                 validator exists, marks the rest `skipped` without a
                 round trip, never has two outstanding per project, waits
                 for a Ghost, and is bounded per tick. It is NOT gated on
                 `validate_secrets` (owner's decision) -- the project here
                 has it OFF and checks still run.
  the verdict    live -> Live yes + triage true positive in the
                 validator's name; a person's triage is never overwritten;
                 dead -> Live no, triage untouched.
  trufflehog     a key its own verifier accepted lands as Live yes.

The validators are never called: a Ghost's result is posted by hand.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if key:
        r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            data = x.read()
            return x.status, (json.loads(data) if data else None)
    except urllib.error.HTTPError as e:
        data = e.read()
        try:
            return e.code, json.loads(data)
        except Exception:
            return e.code, data[:300]


from sqlalchemy import func, select  # noqa: E402

from app import secretautoverify as sav  # noqa: E402
from app import secretdetector as sd  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    AuditEvent,
    FindingSecret,
    Project,
    Target,
    Vuln,
)

#: Not shaped like any real key -- the secrets hook refuses a committed
#: credential. The validators are mocked, so the shape never matters.
FAKE = "<<not-a-real-key-for-autoverify>>"

print("\n--- every detector seen in a deployment maps deliberately ---")
EXPECTED = {
    "Base64 High Entropy String": "High Entropy String",
    "Hex High Entropy String": "High Entropy String",
    "Box": "Box",
    "GoogleGeminiAPIKey": "Google API Key",
    "JSON Web Token": "JSON Web Token",
    "kingfisher.alibabacloud.1": "Alibaba Cloud",
    "kingfisher.openweather.1": "OpenWeather",
    "kingfisher.rabbitmq.1": "RabbitMQ",
    "kingfisher.recaptcha.1": "reCAPTCHA",
    "kingfisher.sentry.4": "Sentry",
    "np.arn.1": "AWS Resource Name (ARN)",
    "np.generic.1": "Generic Secret",
    "np.generic.2": "Generic API Key",
    "np.generic.5": "Generic Password",
    "np.generic.6": "Generic Password",
    "np.generic.17": "Generic Password",
    "np.generic.18": "Generic Password",
    "np.google.8": "Google API Key",
    "np.jwt.1": "JSON Web Token",
    "np.linkedin.3": "LinkedIn",
    "np.youtube.1": "Google API Key",
    "np.zendesk.1": "Zendesk",
    "Privacy": "Privacy.com",
    "Secret Keyword": "Secret Keyword",
}
for raw, want in EXPECTED.items():
    got = sd.canonical_detector(raw)
    check(f"{raw!r} -> {want!r}", got == want, f"got {got!r}")
groups = {}
for raw in EXPECTED:
    groups.setdefault(sd.canonical_detector(raw), set()).add(raw)
check("the Google key spellings are ONE group",
      groups["Google API Key"] == {"GoogleGeminiAPIKey", "np.google.8", "np.youtube.1"})
check("24 stored spellings collapse to 17 kinds", len(groups) == 17, len(groups))
check("the generic kinds stay their own small set",
      {k for k in groups if k in sd.GENERIC_KINDS}
      == {"High Entropy String", "Generic Secret", "Generic API Key",
          "Generic Password", "Secret Keyword"})
check("an OAuth client id is not an API key",
      sd.canonical_detector("np.google.1") == "Google OAuth Client")
check("a JWT signing secret is not a JWT",
      sd.canonical_detector("np.jwt.2") == "JWT Signing Secret")
check("a rule id is still stored verbatim (the validator keys on it)",
      sd.stored_detector("np.google.8") == "np.google.8")

print("\n--- which kinds have a validator ---")
check("the rule list is loaded", len(sd.validatable_rules()) > 50,
      len(sd.validatable_rules()))
check("a titus rule with an allow-listed validator validates as itself",
      sd.validation_rule("np.google.8") == "np.google.8")
check("trufflehog's Gemini key validates as the Google API key rule",
      sd.validation_rule("GoogleGeminiAPIKey") == "np.google.5")
check("generic and entropy kinds have no validator",
      all(sd.validation_rule(d) is None for d in (
          "np.generic.17", "Base64 High Entropy String", "Secret Keyword",
          "np.jwt.1", "np.arn.1")))

admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "AUTOV", "name": "Auto verify"}, token=admin)
st, _ = call("/api/projects/AUTOV", "PATCH", {"validate_secrets": False}, token=admin)
check("the engagement has validate_secrets OFF", st == 200, st)
call("/api/targets?project=AUTOV", "POST", {"host": "app.acme.example"}, token=admin)
NAMES = ("Maps", "Generic", "Gemini", "Weather")
for n in NAMES:
    call("/api/vulns?project=AUTOV", "POST",
         {"host": "app.acme.example", "title": f"{n} key (unvalidated)",
          "severity": "low"}, token=admin)


async def plant():
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "AUTOV"))).scalar_one()
        rows = (await s.execute(
            select(Vuln).join(Target, Target.id == Vuln.target_id)
            .where(Target.project_id == pr.id))).scalars().all()
        by = {v.title.split(" ")[0]: v.id for v in rows}
        # Inserted in this order, so the newest is Weather: the worker
        # takes newest first.
        for n, det in (("Maps", "np.google.8"), ("Generic", "np.generic.17"),
                       ("Gemini", "GoogleGeminiAPIKey"),
                       ("Weather", "kingfisher.openweather.1")):
            s.add(FindingSecret(vuln_id=by[n], secret=FAKE, detector=det))
            await s.flush()
        await s.commit()
        return pr.id, by


PID, BY = asyncio.run(plant())
# A person triages the Gemini finding a false positive BEFORE any check.
st, _ = call(f"/api/vulns/{BY['Gemini']}/triage", "PATCH",
             {"triage": "false_positive", "note": "test fixture, not a key"},
             token=admin)
check("a person triages one finding", st == 200, st)


def tick(now):
    return asyncio.run(sav.project_tick(PID, LAST, now=now))


LAST: dict = {}
print("\n--- no Ghost online: nothing queued, the no-validator kind marked ---")
r = tick(1000.0)
check("the generic secret is marked skipped without a round trip", r["marked"] == 1, r)
check("nothing queued, and it says why",
      r["queued"] is None and "no Ghost online" in (r["why"] or ""), r)

st, en = call("/api/ghosts?project=AUTOV", "POST", {"name": "av-runner"}, token=admin)
GKEY = (en or {}).get("callback_key")
GID = ((en or {}).get("agent") or {}).get("id")


async def online():
    async with SessionLocal() as s:
        a = await s.get(Agent, GID)
        a.status = "online"
        await s.commit()


asyncio.run(online())

print("\n--- queued: serially, paced, not gated on validate_secrets ---")
r = tick(2000.0)
T1 = r["queued"]
check("a check is queued with the ROE switch OFF", T1 is not None, r)
r2 = tick(2001.0)
check("not a second one straight after (paced)", r2["queued"] is None, r2)
r3 = tick(9000.0)
check("not a second one while the first is outstanding",
      r3["queued"] is None and "outstanding" in (r3["why"] or ""), r3)


async def task(tid):
    async with SessionLocal() as s:
        t = await s.get(AgentTask, tid)
        ev = (await s.execute(select(AuditEvent).where(
            AuditEvent.action == "finding.secret.validate.auto"))).scalars().all()
        return t.args, [e.detail for e in ev]


args, details = asyncio.run(task(T1))
check("newest first: the Weather finding",
      json.loads(args) == {"vuln_id": BY["Weather"], "basis": "auto"}, args)
check("the value is in neither the args nor the audit entry",
      FAKE not in args and all(FAKE not in (d or "") for d in details))
check("an audit entry names the automatic basis",
      any("automatic verification" in (d or "") for d in details))


async def assign(tid):
    async with SessionLocal() as s:
        t = await s.get(AgentTask, tid)
        t.agent_id, t.status = GID, "running"
        await s.commit()


def run_and_answer(tid, status, validator):
    asyncio.run(assign(tid))
    st, rel = call(f"/api/ghosts/tasks/{tid}/secret", key=GKEY)
    out = {"secret_validation": {"status": status, "validator": validator,
                                 "contacted": ["api.fake.acme.example:443"]}}
    call(f"/api/ghosts/tasks/{tid}/result", "POST",
         {"status": "done", "output": json.dumps(out)}, key=GKEY)
    return st, rel


st, rel = run_and_answer(T1, "invalid", "fake-weather")
check("released to the Ghost although validate_secrets is off",
      st == 200 and rel.get("secret") == FAKE)
st, d = call(f"/api/vulns/{BY['Weather']}", token=admin)
det = (d or {}).get("secret_validation_detail") or {}
check("dead key: Live no", det.get("live") == "no")
check("... and triage untouched", d.get("triage") == "needs_investigating", d.get("triage"))
check("the detail carries the kind and the scanner's rule",
      det.get("type") == "OpenWeather"
      and det.get("detector_rule") == "kingfisher.openweather.1")

T2 = tick(20000.0)["queued"]
st, rel = run_and_answer(T2, "valid", "fake-google")
check("the Gemini key is handed over under the rule its validator keys on",
      # Never echo `rel`: it is the release response, value included.
      rel.get("detector") == "np.google.5")
st, d = call(f"/api/vulns/{BY['Gemini']}", token=admin)
check("live, but a person's false positive STANDS",
      ((d or {}).get("secret_validation_detail") or {}).get("live") == "yes"
      and d.get("triage") == "false_positive" and d.get("triage_by") == "root",
      (d.get("triage"), d.get("triage_by")))

T3 = tick(40000.0)["queued"]
run_and_answer(T3, "valid", "fake-google")
st, d = call(f"/api/vulns/{BY['Maps']}", token=admin)
check("live: triage true positive, in the validator's name",
      d.get("triage") == "true_positive"
      and d.get("triage_by") == "validator:fake-google", (d.get("triage"), d.get("triage_by")))
check("... with a note saying what verified it",
      "fake-google" in (d.get("triage_note") or "")
      and "api.fake.acme.example" in (d.get("triage_note") or ""), d.get("triage_note"))
st, rows = call("/api/secrets?project=AUTOV", token=admin)
mine = {r["vuln_id"]: r for r in rows or []}
check("the secrets list says Live per row",
      (mine.get(BY["Maps"], {}).get("live"), mine.get(BY["Weather"], {}).get("live"),
       mine.get(BY["Generic"], {}).get("live")) == ("yes", "no", "unknown"))
check("... and groups the Google spellings under one kind",
      mine.get(BY["Maps"], {}).get("detector") == mine.get(BY["Gemini"], {}).get("detector")
      == "Google API Key")
r = tick(60000.0)
check("nothing left to do", r["queued"] is None and r["marked"] == 0, r)

print("\n--- the backlog pass is bounded per tick ---")


async def plant_backlog(n):
    async with SessionLocal() as s:
        tg = (await s.execute(select(Target).where(
            Target.project_id == PID))).scalars().first()
        for i in range(n):
            v = Vuln(target_id=tg.id, title=f"backlog {i}", severity="low",
                     status="open")
            s.add(v)
            await s.flush()
            s.add(FindingSecret(vuln_id=v.id, secret=FAKE,
                                detector="Secret Keyword"))
        await s.commit()


async def unchecked():
    async with SessionLocal() as s:
        return (await s.execute(select(func.count()).select_from(FindingSecret)
                                .where(FindingSecret.validation_status.is_(None)))).scalar_one()


asyncio.run(plant_backlog(sav.SCAN_BATCH + 30))
r = tick(80000.0)
check("one tick marks at most SCAN_BATCH", r["marked"] == sav.SCAN_BATCH, r)
check("... and the rest wait for the next", asyncio.run(unchecked()) == 30)
tick(80001.0)
check("the next tick drains them", asyncio.run(unchecked()) == 0)

print("\n--- trufflehog's own verified verdict ---")


async def truffle():
    from app import assetscan, assetwork
    async with SessionLocal() as s:
        tg = (await s.execute(select(Target).where(
            Target.project_id == PID))).scalars().first()
        f = assetscan.Finding(
            scanner="trufflehog", rule="Box", title="Box credential (verified live)",
            severity="critical", path="app.js", line=3, detail="x",
            fingerprint="th-fixture-1", secret=FAKE, verified=True)
        await assetwork._file_vuln(s, tg.id, f, "https://app.acme.example/app.js")
        await s.commit()
        v = (await s.execute(select(Vuln).where(
            Vuln.external_id == "trufflehog:th-fixture-1"))).scalar_one()
        sec = (await s.execute(select(FindingSecret).where(
            FindingSecret.vuln_id == v.id))).scalar_one()
        return v.triage, v.triage_by, sec.validation_status, sec.validator


tri, by, status, validator = asyncio.run(truffle())
check("trufflehog-verified: Live yes, by trufflehog",
      status == "valid" and validator == "trufflehog:Box", (status, validator))
check("... and true positive in its name",
      tri == "true_positive" and by == "validator:trufflehog:Box", (tri, by))

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
