"""On-demand validation of one secret finding (issue #444).

What is asserted is the gate, not the HTTP shape:

  the authorisation  refused unless the engagement permits secret
                     validation OR the operator confirms -- and the
                     confirmation is in the audit log with a name.
  the value          never in the response, never in the task args,
                     released only to the Ghost holding the task, and
                     re-checked against the ROE at release.
  the generic door   the ordinary task routes refuse the kind, because
                     the release trusts the args the gate wrote.
  the verdict        recorded on the finding, re-scored, filterable --
                     and a failed task does not leave it `pending`.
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


def call(p, m="GET", b=None, token=None, key=None, raw=False):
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
            if raw:
                return x.status, data.decode()
            return x.status, (json.loads(data) if data else None)
    except urllib.error.HTTPError as e:
        data = e.read()
        if raw:
            return e.code, data.decode(errors="replace")
        try:
            return e.code, json.loads(data)
        except Exception:
            return e.code, data[:300]


from sqlalchemy import select  # noqa: E402

from app import secretvalidate  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    AgentTask,
    AuditEvent,
    FindingSecret,
    Project,
    Target,
    Vuln,
)

#: Not shaped like any real key -- the secrets hook refuses a committed
#: credential, and a fixture that looks like one is what it is for.
FAKE = "<<not-a-real-key-for-validation>>"
FAKE_CLOUD = "<<not-a-real-cloud-key>>"

print("\n--- the re-score rule, pure ---")
R = secretvalidate.rescore
check("valid -> high", R("low", "valid", "np.fake.1") == "high")
check("valid cloud/admin kind -> critical", R("low", "valid", "np.aws.1") == "critical")
check("valid never LOWERS a scanner critical", R("critical", "valid", "np.fake.1") == "critical")
check("invalid -> low", R("high", "invalid", "np.fake.1") == "low")
check("invalid leaves a public-by-design info alone", R("info", "invalid", "x") == "info")
check("undetermined moves nothing", R("medium", "undetermined", "np.aws.1") == "medium")
check("skipped moves nothing", R("low", "skipped", "x") == "low")
check("the title follows the verdict",
      secretvalidate.retitle("k in https://a.acme.example/ (unvalidated)", "valid")
      == "k in https://a.acme.example/ (confirmed live)")

admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "SVQ", "name": "Secret validation"},
     token=admin)
st, _ = call("/api/projects/SVQ", "PATCH", {"validate_secrets": False}, token=admin)
check("the engagement starts with secret validation OFF", st == 200, st)
call("/api/targets?project=SVQ", "POST", {"host": "one.acme.example"}, token=admin)
for title, sev in (("Generic key in https://one.acme.example/app.js (unvalidated)", "low"),
                   ("Cloud key in https://one.acme.example/cfg.js (unvalidated)", "low"),
                   ("Not a secret", "medium")):
    call("/api/vulns?project=SVQ", "POST",
         {"host": "one.acme.example", "title": title, "severity": sev},
         token=admin)


async def plant():
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == "SVQ"))).scalar_one()
        rows = (await s.execute(
            select(Vuln).join(Target, Target.id == Vuln.target_id)
            .where(Target.project_id == pr.id))).scalars().all()
        by = {v.title.split(" ")[0]: v.id for v in rows}
        s.add(FindingSecret(vuln_id=by["Generic"], secret=FAKE, detector="np.fake.1",
                            asset_url="https://one.acme.example/app.js"))
        s.add(FindingSecret(vuln_id=by["Cloud"], secret=FAKE_CLOUD, detector="np.aws.1",
                            asset_url="https://one.acme.example/cfg.js"))
        await s.commit()
        return by["Generic"], by["Cloud"], by["Not"]


VA, VB, VPLAIN = asyncio.run(plant())

print("\n--- who may ask ---")
call("/api/users", "POST", {"username": "sv-viewer", "password": "sv-viewer-pass-1"},
     token=admin)
viewer = call("/api/auth/login", "POST",
              {"username": "sv-viewer", "password": "sv-viewer-pass-1"})[1]["access_token"]
call("/api/projects/SVQ/acl", "POST", {"username": "sv-viewer", "role": "readonly"},
     token=admin)
st, _ = call(f"/api/vulns/{VA}/secret/validate", "POST", {"confirm": True}, token=viewer)
check("a readonly account cannot ask, even confirming", st == 403, st)

st, body = call(f"/api/vulns/{VA}/secret/validate", "POST", {}, token=admin)
check("without the ROE switch and without a confirmation: refused",
      st == 403 and "confirm" in json.dumps(body), st)

st, _ = call(f"/api/vulns/{VPLAIN}/secret/validate", "POST", {"confirm": True}, token=admin)
check("a finding with no stored credential has nothing to validate", st == 404, st)

print("\n--- an operator-confirmed request ---")
st, raw = call(f"/api/vulns/{VA}/secret/validate", "POST", {"confirm": True},
               token=admin, raw=True)
body = json.loads(raw) if st == 202 else {}
check("confirmed: queued", st == 202 and body.get("status") == "pending"
      and body.get("basis") == "operator", st)
check("...and the response carries no credential", FAKE not in raw and "secret" not in body)
TASK_A = body.get("task_id")

st, again = call(f"/api/vulns/{VA}/secret/validate", "POST", {"confirm": True}, token=admin)
check("asking twice does not queue twice",
      st == 202 and again.get("already_queued") is True
      and again.get("task_id") == TASK_A, st)


async def task_and_audit():
    async with SessionLocal() as s:
        t = await s.get(AgentTask, TASK_A)
        ev = (await s.execute(select(AuditEvent).where(
            AuditEvent.action == "finding.secret.validate.request"))).scalars().all()
        return t.kind, t.args, [e.detail for e in ev]


kind, args, details = asyncio.run(task_and_audit())
check("the task is a secret_validate", kind == "secret_validate")
check("its args name the finding and the basis and nothing else",
      json.loads(args) == {"vuln_id": VA, "basis": "operator"})
check("the value is not in the args", FAKE not in (args or ""))
check("the confirmation is in the audit log, with a name",
      any("operator confirmation by root" in (d or "") for d in details))
check("and the audit entry does not carry the value",
      all(FAKE not in (d or "") for d in details))

print("\n--- the generic task routes refuse the kind ---")
st, _ = call("/api/ghosts/tasks?project=SVQ", "POST",
             {"kind": "secret_validate", "args": {"vuln_id": VB, "basis": "operator"}},
             token=admin)
check("pooled task route refuses it", st == 422, st)
st, _ = call("/api/ghosts/tasks/bulk?project=SVQ", "POST",
             {"kind": "secret_validate", "subjects": ["one.acme.example"]}, token=admin)
check("bulk task route refuses it", st == 422, st)

print("\n--- the validation state is filterable ---")


def ids(q):
    st, page = call(f"/api/vulns?project=SVQ&{q}", token=admin)
    return st, {r["id"]: r.get("secret_validation") for r in (page or {}).get("items", [])}


st, got = ids("secret_validation=pending")
check("pending finds the queued one", st == 200 and set(got) == {VA}, sorted(got))
st, got = ids("secret_validation=not_run")
check("not_run finds the untouched secret", set(got) == {VB}, sorted(got))
st, got = ids("secret_validation=any")
check("any finds every secret finding, not the plain one", set(got) == {VA, VB}, sorted(got))
st, got = ids("")
check("a plain finding reads None, not not_run", got.get(VPLAIN) is None
      and got.get(VB) == "not_run", sorted(got))
st, _ = call("/api/vulns?project=SVQ&secret_validation=bogus", token=admin)
check("an unknown state is refused", st == 422, st)
st, got = ids("filters=" + urllib.request.quote(json.dumps(
    [{"field": "secret_validation", "op": "equals", "value": "pending"}])))
check("and the chained filter reaches it too", set(got) == {VA}, sorted(got))

print("\n--- release to the Ghost, and the verdict coming home ---")
st, en = call("/api/ghosts?project=SVQ", "POST", {"name": "sv-runner"}, token=admin)
GKEY = (en or {}).get("callback_key")
GID = ((en or {}).get("agent") or {}).get("id")
st, en2 = call("/api/ghosts?project=SVQ", "POST", {"name": "sv-bystander"}, token=admin)
OTHER = (en2 or {}).get("callback_key")


async def assign(tid, status="running"):
    async with SessionLocal() as s:
        t = await s.get(AgentTask, tid)
        t.agent_id, t.status = GID, status
        await s.commit()


st, _ = call(f"/api/ghosts/tasks/{TASK_A}/secret", key=GKEY)
check("not released while the task is merely queued", st in (404, 409), st)
asyncio.run(assign(TASK_A))
st, rel = call(f"/api/ghosts/tasks/{TASK_A}/secret", key=GKEY)
check("the Ghost holding the task gets the value and the detector",
      st == 200 and rel.get("secret") == FAKE and rel.get("detector") == "np.fake.1",
      st)
st, _ = call(f"/api/ghosts/tasks/{TASK_A}/secret", key=OTHER)
check("another Ghost on the same engagement does not", st == 404, st)
st, _ = call(f"/api/ghosts/tasks/{TASK_A}/secret", token=admin)
check("nor does a logged-in admin", st in (401, 403, 404), st)

out = {"secret_validation": {"status": "valid", "validator": "fake-validator",
                             "contacted": ["api.fake.acme.example:443"],
                             "message": "200"}}
st, _ = call(f"/api/ghosts/tasks/{TASK_A}/result", "POST",
             {"status": "done", "output": json.dumps(out),
              "summary": "secret_validate: valid"}, key=GKEY)
check("the result is accepted", st == 200, st)
st, d = call(f"/api/vulns/{VA}", token=admin)
det = (d or {}).get("secret_validation_detail") or {}
check("the finding says valid, by whom, contacting what",
      det.get("status") == "valid" and det.get("validator") == "fake-validator"
      and det.get("contacted") == ["api.fake.acme.example:443"], st)
check("re-scored: low -> high", d.get("severity") == "high", st)
check("retitled: (confirmed live)", d.get("title", "").endswith("(confirmed live)"),
      st)
check("who asked is on the finding", det.get("requested_by") == "root", st)
st, got = ids("secret_validation=valid")
check("one click: confirmed-live secrets", set(got) == {VA}, sorted(got))
st, rows = call("/api/secrets?project=SVQ", token=admin)
row = [r for r in (rows or []) if r["vuln_id"] == VA]
check("the secrets list carries the validation too",
      row and row[0].get("validation") == "valid"
      and row[0].get("validation_contacted") == ["api.fake.acme.example:443"],
      # Never the row itself: it carries the credential in clear.
      f"rows={len(row)}")
st, _ = call(f"/api/ghosts/tasks/{TASK_A}/secret", key=GKEY)
check("a finished task is not a standing grant", st == 409, st)

print("\n--- the ROE basis, re-checked at release ---")
call("/api/projects/SVQ", "PATCH", {"validate_secrets": True}, token=admin)
st, body = call(f"/api/vulns/{VB}/secret/validate", "POST", {}, token=admin)
check("with the ROE switch on, no confirmation is needed",
      st == 202 and body.get("basis") == "roe", st)
TASK_B = body.get("task_id")
asyncio.run(assign(TASK_B))
call("/api/projects/SVQ", "PATCH", {"validate_secrets": False}, token=admin)
st, _ = call(f"/api/ghosts/tasks/{TASK_B}/secret", key=GKEY)
check("switched off before the Ghost asked: not released", st == 403, st)
st, _ = call(f"/api/ghosts/tasks/{TASK_B}/result", "POST",
             {"status": "cancelled", "error": "not released"}, key=GKEY)
st, d = call(f"/api/vulns/{VB}", token=admin)
det = (d or {}).get("secret_validation_detail") or {}
check("a task that ended with no verdict leaves undetermined, not pending",
      det.get("status") == "undetermined", st)
check("...and moves no severity", d.get("severity") == "low", st)

call("/api/projects/SVQ", "PATCH", {"validate_secrets": True}, token=admin)
st, body = call(f"/api/vulns/{VB}/secret/validate", "POST", {}, token=admin)
TASK_C = body.get("task_id")
asyncio.run(assign(TASK_C))
out = {"secret_validation": {"status": "valid", "validator": "fake-cloud",
                             "contacted": ["api.cloud.acme.example:443"]}}
call(f"/api/ghosts/tasks/{TASK_C}/result", "POST",
     {"status": "done", "output": json.dumps(out)}, key=GKEY)
st, d = call(f"/api/vulns/{VB}", token=admin)
check("a live cloud key goes critical", d.get("severity") == "critical", st)

print("\n--- a re-crawl does not demote a verdict ---")


async def recrawl():
    from app.importers.model import ParsedVuln
    from app.routers.scans import _verdict_stands
    async with SessionLocal() as s:
        plain = ParsedVuln(host="one.acme.example", title="x", secret=FAKE)
        checked = ParsedVuln(host="one.acme.example", title="x", secret=FAKE,
                             secret_validation={"status": "invalid"})
        return (await _verdict_stands(s, VA, plain),
                await _verdict_stands(s, VA, checked),
                await _verdict_stands(s, VPLAIN, plain))


stands, newer, none = asyncio.run(recrawl())
check("an unvalidated re-import keeps the verdict's severity", stands is True)
check("a re-import that validated again wins", newer is False)
check("no verdict, nothing to keep", none is False)

print("\n--- one display name per kind of credential (secretdetector) ---")
from app import secretdetector as sd  # noqa: E402

C = sd.canonical_detector
check("the JWT trio collapse to one name",
      {C("JSON Web Token"), C("JWT"), C("np.jwt.1"), C("jwt"),
       C("JsonWebToken"), C("kingfisher.jwt.3")} == {"JSON Web Token"})
check("rule ids read as products",
      (C("kingfisher.alibabacloud.1"), C("kingfisher.openweather.1"),
       C("np.zendesk.1"), C("np.linkedin.3"), C("np.generic.17"))
      == ("Alibaba Cloud", "OpenWeather", "Zendesk", "LinkedIn",
          # titus names np.generic.17 "Generic Password in JavaScript
          # Object" (#541): a password, not an unnamed secret.
          "Generic Password"))
check("an unknown rule id is title-cased, not dropped",
      C("np.some_new-thing.4") == "Some New Thing", C("np.some_new-thing.4"))
check("case/space/hyphen-insensitive aliases",
      C("github_pat") == C("GitHub-PAT") == C("Github") == "GitHub"
      and C("AWS Access Key") == C("aws") == "AWS")
check("unknown free text passes through as stored",
      C("Box") == "Box" and C("manual") == "manual")
check("the entropy buckets DISPLAY as one kind (#541) ...",
      C("Base64 High Entropy String") == C("Hex High Entropy String")
      == "High Entropy String")
check("... but are STORED exact (assetscan's noise filters key on them)",
      sd.stored_detector("Base64 High Entropy String") == "Base64 High Entropy String"
      and sd.stored_detector("GoogleGeminiAPIKey") == "GoogleGeminiAPIKey")
check("None and blank stay None", C(None) is None and C("  ") is None)
check("stored: rule ids verbatim, free text canonical",
      sd.stored_detector("np.zendesk.1") == "np.zendesk.1"
      and sd.stored_detector("JWT") == "JSON Web Token"
      and sd.stored_detector(None) is None)
check("a live key stored under its display name still re-scores critical",
      R("low", "valid", "AWS") == "critical"
      and R("low", "valid", "Google Cloud") == "critical")

call("/api/targets?project=SVQ", "POST", {"host": "two.acme.example"}, token=admin)
for t in ("JwtA", "JwtB", "JwtC", "Zd"):
    call("/api/vulns?project=SVQ", "POST",
         {"host": "two.acme.example", "title": f"{t} token", "severity": "low"},
         token=admin)


async def plant_aliases():
    from app.importers.model import ParsedVuln
    from app.routers.scans import _keep_secret
    async with SessionLocal() as s:
        rows = (await s.execute(select(Vuln).where(
            Vuln.title.like("% token")))).scalars().all()
        by = {v.title.split(" ")[0]: v.id for v in rows}
        # Two planted as legacy rows hold them (verbatim), two through
        # the real write path.
        s.add(FindingSecret(vuln_id=by["JwtA"], secret=FAKE, detector="JWT"))
        s.add(FindingSecret(vuln_id=by["JwtB"], secret=FAKE, detector="np.jwt.1"))
        await _keep_secret(s, by["JwtC"], ParsedVuln(
            host="two.acme.example", title="x", secret=FAKE,
            secret_detector="JWT"))
        await _keep_secret(s, by["Zd"], ParsedVuln(
            host="two.acme.example", title="x", secret=FAKE,
            secret_detector="np.zendesk.1"))
        await s.commit()
        stored = {r.vuln_id: r.detector for r in (await s.execute(
            select(FindingSecret).where(FindingSecret.vuln_id.in_(
                list(by.values()))))).scalars()}
        return by, stored


BY, STORED = asyncio.run(plant_aliases())
check("the write path stores free text canonical",
      STORED[BY["JwtC"]] == "JSON Web Token", STORED[BY["JwtC"]])
check("...and a rule id verbatim, for the validator",
      STORED[BY["Zd"]] == "np.zendesk.1", STORED[BY["Zd"]])
st, rows = call("/api/secrets?project=SVQ", token=admin)
mine = {r["vuln_id"]: r for r in (rows or []) if r["vuln_id"] in BY.values()}
jwt_ids = {BY["JwtA"], BY["JwtB"], BY["JwtC"]}
check("the secrets list shows the JWT trio as ONE type",
      {mine[i]["detector"] for i in jwt_ids if i in mine} == {"JSON Web Token"}
      and len([i for i in jwt_ids if i in mine]) == 3,
      sorted((mine.get(i) or {}).get("detector") or "?" for i in jwt_ids))
check("a rule id shows its product, and keeps the rule beside it",
      mine.get(BY["Zd"], {}).get("detector") == "Zendesk"
      and mine.get(BY["Zd"], {}).get("detector_rule") == "np.zendesk.1")
check("no rule shown when the stored value IS the display name",
      mine.get(BY["JwtC"], {}).get("detector_rule") is None)
st, rows = call("/api/secrets?project=SVQ&filters=" + urllib.request.quote(
    json.dumps([{"field": "detector", "op": "equals",
                 "value": "JSON Web Token"}])), token=admin)
check("filtering on the shown name finds every spelling of it",
      st == 200 and {r["vuln_id"] for r in rows or []} == jwt_ids,
      f"{st} {sorted(r['vuln_id'] for r in rows or [])}")

call("/api/projects/SVQ", "PATCH", {"validate_secrets": True}, token=admin)
st, body = call(f"/api/vulns/{BY['Zd']}/secret/validate", "POST", {}, token=admin)
TASK_Z = (body or {}).get("task_id")
asyncio.run(assign(TASK_Z))
st, rel = call(f"/api/ghosts/tasks/{TASK_Z}/secret", key=GKEY)
check("the Ghost still gets the RULE ID its validator keys on, not the "
      "display name", st == 200 and rel.get("detector") == "np.zendesk.1",
      f"{st} {(rel or {}).get('detector')}")

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
