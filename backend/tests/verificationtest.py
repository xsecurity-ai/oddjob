"""Formal finding verification: POE level, status, verbatim quotes.

`verified` is the one finding state the server does not take on the
caller's word. It is a claim it CHECKS: a bound proof or captured
response must exist, and every evidence quote must appear in it
verbatim, with the response decoded (gzip/deflate) first.

What is asserted, and why none of it is the HTTP shape:

  the default    every finding that predates this is `unverified` with
                 POE `none` -- additive, nothing retro-verified.
  the quote      a quote that is NOT present verbatim cannot verify a
                 finding, and a quote that IS can. The whole model.
  the decode     a quote that lives inside a gzip or deflate response is
                 found once inflated, not missed. The one thing a naive
                 substring check gets wrong.
  the binding    a quote with nothing bound to check it against does not
                 verify anything -- "present in nothing" is not present.
  the bulk       the same verdict over a selection, with `verified`
                 enforced per finding so the supported ones land and the
                 rest are reported rather than refusing the batch.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import gzip
import json
import os
import urllib.error
import urllib.request
import zlib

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


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "VER", "name": "Verification"},
     token=admin)
for host in ("one.acme.example", "two.acme.example"):
    call("/api/targets?project=VER", "POST", {"host": host}, token=admin)

FINDINGS = [
    ("one.acme.example", "Reflected XSS in search"),
    ("one.acme.example", "Stored XSS in profile"),
    ("one.acme.example", "SQL error leak"),
    ("two.acme.example", "Open redirect"),
]
for host, title in FINDINGS:
    call("/api/vulns?project=VER", "POST", {"host": host, "title": title},
         token=admin)

from sqlalchemy import select  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Poc,
    Project,
    Target,
    Vuln,
    WebAsset,
    WebAssetFile,
)

# A marker that will only ever be in evidence we control, never in a
# scanner's own text -- so "found verbatim" means found where we put it.
MARK = "ALERT(document.cookie)//acme-xss-marker"
PLAIN_BODY = f"<html><body><script>{MARK}</script></body></html>"


async def ids_for(s, title):
    pr = (await s.execute(
        select(Project).where(Project.code == "VER"))).scalar_one()
    return (await s.execute(
        select(Vuln.id).join(Target, Target.id == Vuln.target_id)
        .where(Target.project_id == pr.id, Vuln.title == title))).scalars().all()


# ------------------------------------------------- the decode, directly
print("\n--- the body decoder inflates gzip and deflate before the check ---")


def decode_roundtrip():
    from app.verification import decode_body
    # Stored the way the column holds bytes: surrogate-escaped text.
    gz = gzip.compress(PLAIN_BODY.encode()).decode("utf-8", "surrogateescape")
    df = zlib.compress(PLAIN_BODY.encode()).decode("utf-8", "surrogateescape")
    # Raw DEFLATE: no zlib wrapper, the shape a `Content-Encoding: deflate`
    # response sometimes actually takes.
    co = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    raw_df = (co.compress(PLAIN_BODY.encode()) + co.flush()).decode(
        "utf-8", "surrogateescape")
    check("gzip inflates, so the quote is found after decode",
          MARK in decode_body(gz))
    check("zlib/deflate inflates, so the quote is found after decode",
          MARK in decode_body(df))
    check("raw deflate inflates, so the quote is found after decode",
          MARK in decode_body(raw_df))
    # A plain text body must pass straight through, never mangled.
    check("a plain text body is returned unchanged",
          decode_body(PLAIN_BODY) == PLAIN_BODY)
    # Failing side of the decode: a quote that is in NEITHER the raw nor
    # the inflated body stays absent -- decode does not invent a match.
    check("a quote absent from the decoded gzip body is not found",
          "not-in-here-at-all" not in decode_body(gz))
    # A corrupt gzip (right magic, broken stream) degrades to the stored
    # text rather than raising, so the check still runs.
    broken = ("\x1f\x8b" + "not actually gzip").encode(
        "utf-8", "surrogateescape").decode("utf-8", "surrogateescape")
    check("a corrupt compressed body degrades to its stored text",
          decode_body(broken) == broken)


decode_roundtrip()


# ------------------------------------------------- defaults are additive
print("\n--- existing findings default to unverified / none ---")
_, page = call("/api/vulns?project=VER", token=admin)
row = next(r for r in page["items"] if r["title"] == "Reflected XSS in search")
check("a fresh finding is unverified", row["verification_status"] == "unverified",
      row["verification_status"])
check("and its POE level is none", row["poe_level"] == "none", row["poe_level"])
check("proof strength label shown beside status", row["proof_strength"] == "None",
      row["proof_strength"])


# ------------------------------------------------- verified needs support
print("\n--- verified is refused without a bound, quoted proof ---")


async def bind_response(title, body_text):
    """Bind a captured asset carrying `body_text` to a finding.

    The bodies here are stored as text (which is how the column holds
    them -- a captured response arrives already decoded). The gzip and
    deflate DECODE is proved directly against `decode_body` above,
    because a raw compressed stream is not storable in a Postgres TEXT
    column (NUL and surrogate bytes); `bound_evidence` runs that same
    decoder over whatever text the column does hold.
    """
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == "VER"))).scalar_one()
        [vid] = await ids_for(s, title)
        v = await s.get(Vuln, vid)
        host = (await s.get(Target, v.target_id)).host
        asset = WebAsset(project_id=pr.id, target_id=v.target_id,
                         url=f"https://{host}/app-{vid}.js", kind="script")
        s.add(asset)
        await s.flush()
        s.add(WebAssetFile(asset_id=asset.id, project_id=pr.id, origin="raw",
                           path="x.js", body=body_text))
        v.asset_id = asset.id
        await s.commit()
        return vid


VID_XSS = asyncio.run(bind_response("Reflected XSS in search", PLAIN_BODY))

# No quotes yet: a binding alone does not verify.
code, body = call(f"/api/vulns/{VID_XSS}/verification", "PATCH",
                  {"status": "verified"}, token=admin)
check("verified with no evidence quotes is refused", code == 422, code)
check("and the refusal says why", isinstance(body, dict)
      and "evidence quotes" in (body.get("detail") or ""), body)

# A quote that is NOT in the body.
call(f"/api/vulns/{VID_XSS}/evidence", "POST",
     {"quote": "this string is nowhere in the response"}, token=admin)
code, body = call(f"/api/vulns/{VID_XSS}/verification", "PATCH",
                  {"status": "verified"}, token=admin)
check("verified with a quote that is absent is refused", code == 422, code)
check("the detail says the quote is not present verbatim",
      isinstance(body, dict) and "verbatim" in (body.get("detail") or ""), body)

_, detail = call(f"/api/vulns/{VID_XSS}", token=admin)
absent = detail["evidence_quotes"][0]
check("the absent quote is recorded as not present", absent["present"] is False,
      absent)
check("and the computed verification is not supported",
      detail["verification"]["supported"] is False, detail["verification"])
check("the finding is still unverified after a refused verify",
      detail["verification_status"] == "unverified",
      detail["verification_status"])


# ------------------------------------------------- a real verbatim quote
print("\n--- a verbatim quote in the bound response verifies the finding ---")
# Drop the absent quote first: the rule requires EVERY quote to be
# present, so a stray unmet one would (correctly) hold the finding back.
call(f"/api/vulns/{VID_XSS}/evidence/{absent['id']}", "DELETE", token=admin)
call(f"/api/vulns/{VID_XSS}/evidence", "POST", {"quote": MARK}, token=admin)
code, detail = call(f"/api/vulns/{VID_XSS}/verification", "PATCH",
                    {"status": "verified", "poe_level": "observed"}, token=admin)
check("verified succeeds once the verbatim quote is present and bound",
      code == 200 and detail["verification_status"] == "verified", code)
check("the POE level was set alongside it", detail["poe_level"] == "observed",
      detail["poe_level"])
check("proof strength label follows the POE level",
      detail["proof_strength"] == "Observed", detail["proof_strength"])
present = [q for q in detail["evidence_quotes"] if q["quote"] == MARK][0]
check("the real quote is recorded present", present["present"] is True, present)
check("the computed verification is supported and names the response source",
      detail["verification"]["supported"] is True
      and "response" in detail["verification"]["sources"],
      detail["verification"])


# ------------------------------------------------- more bound responses
print("\n--- further findings bound to a captured response ---")
VID_STORED = asyncio.run(bind_response("Stored XSS in profile", PLAIN_BODY))
call(f"/api/vulns/{VID_STORED}/evidence", "POST", {"quote": MARK}, token=admin)
code, detail = call(f"/api/vulns/{VID_STORED}/verification", "PATCH",
                    {"status": "verified"}, token=admin)
check("a second bound-response finding verifies on its quote",
      code == 200 and detail["verification_status"] == "verified", code)

VID_SQL = asyncio.run(bind_response("SQL error leak", PLAIN_BODY))
call(f"/api/vulns/{VID_SQL}/evidence", "POST", {"quote": MARK}, token=admin)
code, detail = call(f"/api/vulns/{VID_SQL}/verification", "PATCH",
                    {"status": "verified"}, token=admin)
check("and a third does too", code == 200
      and detail["verification_status"] == "verified", code)


# ------------------------------------------------- proof (Poc) binding
print("\n--- a quote in a bound PROOF verifies too, with no response ---")


async def bind_proof(title):
    async with SessionLocal() as s:
        [vid] = await ids_for(s, title)
        v = await s.get(Vuln, vid)
        s.add(Poc(target_id=v.target_id, vuln_id=vid, title="proof",
                  status="unconfirmed",
                  template=f"id: x\ninfo:\n  name: {MARK}\n"))
        await s.commit()
        return vid


VID_REDIR = asyncio.run(bind_proof("Open redirect"))
call(f"/api/vulns/{VID_REDIR}/evidence", "POST", {"quote": MARK}, token=admin)
code, detail = call(f"/api/vulns/{VID_REDIR}/verification", "PATCH",
                    {"status": "verified"}, token=admin)
check("a verbatim quote in the bound proof verifies the finding",
      code == 200 and detail["verification_status"] == "verified", code)
check("and the source is named as the proof",
      "proof" in detail["verification"]["sources"], detail["verification"])


# ------------------------------------------------- evidence removal
print("\n--- removing the quote leaves verified unsupported ---")
qid = [q for q in detail["evidence_quotes"] if q["quote"] == MARK][0]["id"]
code, _ = call(f"/api/vulns/{VID_REDIR}/evidence/{qid}", "DELETE", token=admin)
check("the quote is removed", code == 204, code)
_, detail = call(f"/api/vulns/{VID_REDIR}", token=admin)
check("the stored status stays verified (a person must change it)",
      detail["verification_status"] == "verified", detail["verification_status"])
check("but the recomputed verification is no longer supported",
      detail["verification"]["supported"] is False, detail["verification"])


# ------------------------------------------------- bulk, enforced per id
print("\n--- bulk status, with verified enforced per finding ---")
# cannot_confirm is a free judgement: it applies to every id.
ids_all = [VID_XSS, VID_STORED, VID_SQL, VID_REDIR]
code, body = call("/api/vulns/verification", "POST",
                  {"ids": ids_all, "status": "cannot_confirm"}, token=admin)
check("a bulk cannot_confirm applies to the whole selection",
      code == 200 and body["changed"] == 4, body)

# Now bulk-verify a mix: VID_XSS and VID_STORED still carry a present
# quote; VID_REDIR lost its quote above, so it must not verify.
code, body = call("/api/vulns/verification", "POST",
                  {"ids": [VID_XSS, VID_STORED, VID_REDIR], "status": "verified"},
                  token=admin)
check("bulk verify lands the supported findings", body["changed"] == 2, body)
check("and reports the unsupported one rather than refusing the batch",
      VID_REDIR in body["unsupported"], body)


print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
