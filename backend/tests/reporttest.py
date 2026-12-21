"""The report store: revisions, packs, attachments, sharing, lint, export.

The pieces this suite exists to keep true, one section each:

  * a save built on a stale revision is a 409, not a silent overwrite
  * a report in one engagement is not reachable from another
  * archived reports leave the working list and come back
  * the lint refuses internal tool references and internal finding ids, and
    SHARE and DOWNLOAD refuse while it does
  * an uploaded image is re-encoded so its metadata does not survive, and
    traversal, SVG and a declared-MIME mismatch are refused
  * the zip holds report.md and the attachment directories
  * the password-protected zip opens with the right password and fails with
    the wrong one
  * a pack pin does not move when the pack is edited, and import/export is a
    lossless round trip
  * share state moves Never shared -> Shared -> Changed since shared
  * a file is reachable only by somebody who can read its report

Everything runs against a throwaway Postgres database and the real server.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import io
import json
import os
import struct
import sys
import urllib.error
import urllib.request
import zipfile
import zlib

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None, raw=False,
         files=None, form=None):
    """One request. `raw` returns (status, bytes, headers)."""
    headers = {}
    data = None
    if files is not None:
        boundary = "----reportsuiteboundary"
        parts = []
        for k, v in (form or {}).items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; '
                         f'name="{k}"\r\n\r\n{v}\r\n'.encode())
        name, content, ctype = files
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; '
                     f'name="file"; filename="{name}"\r\n'
                     f'Content-Type: {ctype}\r\n\r\n'.encode() + content + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        data = b"".join(parts)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(BASE + path, method=method, data=data, headers=headers)
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=120) as x:
            d = x.read()
            if raw:
                return x.status, d, dict(x.headers)
            if not d:
                return x.status, None
            return x.status, (json.loads(d) if d[:1] in (b"[", b"{") else d)
    except urllib.error.HTTPError as e:
        d = e.read()
        if raw:
            return e.code, d, dict(e.headers)
        try:
            return e.code, json.loads(d)
        except Exception:                                   # noqa: BLE001
            return e.code, d[:400]


def _hdr(headers, name):
    """A header by name, whatever case the client stored it under.

    `http.client` lowercases the keys of a response it parsed via urlopen,
    while the server sends `Content-Disposition`. Reading the literal name
    would pass only when those happen to agree.
    """
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return ""


def png_with_metadata(w=4, h=4):
    """A real PNG carrying a tEXt chunk, for the sanitiser to remove."""
    def chunk(t, d):
        return (struct.pack(">I", len(d)) + t + d
                + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x10\x60\xa0" * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"tEXt", b"Author\x00operator-laptop-gps-51.5N")
            + chunk(b"tIME", struct.pack(">HBBBBB", 2026, 12, 13, 1, 2, 3))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


# =============================================================== fixtures
_st, _setup = call("/api/auth/setup", "POST",
                   {"username": "root", "password": "root-password-1",
                    "email": "root@example.com"})
# A re-run against a database that already has the first user. runtests.py
# always hands a fresh one, but a developer running the suite by hand does
# not, and a KeyError here reads as a broken suite rather than a stale db.
admin = (_setup or {}).get("access_token") or call(
    "/api/auth/login", "POST",
    {"username": "root", "password": "root-password-1"})[1]["access_token"]

# Unique per run. runtests.py always hands a freshly-created database, but
# a developer running the suite by hand does not, and re-running it must
# not fail on "the pack already exists" from the previous run. The codes
# are still the example vocabulary CLAUDE.md asks for.
import uuid as _uuid  # noqa: E402

RUN = _uuid.uuid4().hex[:6].upper()
P1, P2 = f"ACME{RUN}", f"FALCON{RUN}"
for code, name in ((P1, "ACME portal assessment"),
                   (P2, "FALCON internal review")):
    st, _ = call("/api/projects", "POST",
                 {"code": code, "name": name, "client": code}, token=admin)
    if st not in (201, 409):
        print(f"cannot create {code}: {st} {_}")
        raise SystemExit(1)

st, starters = call("/api/reports/packs/starters", token=admin)
by_slug = {s["slug"]: s for s in starters}
check("two starter packs ship", len(starters) == 2, [s["slug"] for s in starters])
check("they are seeded as rows", all(s["seeded"] for s in starters))
finding_starter = by_slug["individual-finding"]

print("\n== packs: the starter is readable and read-only ==")
st, starter = call(f"/api/reports/packs/{finding_starter['id']}", token=admin)
check("the starter reads", st == 200, st)
docs = {d["path"]: d["text"] for d in starter["documents"]}
check("it carries a template and a voice", "template.md" in docs and "voice.md" in docs,
      sorted(docs))
check("its required sections are the finding's headings",
      "Impact and severity" in starter["manifest"]["required_sections"],
      starter["manifest"]["required_sections"])
check("its severity labels are named, not blank",
      starter["manifest"]["severities"]["high"] == "High")
st, body = call(f"/api/reports/packs/{finding_starter['id']}/revisions", "POST",
                {"name": "x", "manifest": starter["manifest"],
                 "documents": starter["documents"]}, token=admin)
check("the starter cannot be edited in place", st == 403, st)

print("\n== packs: clone into a project ==")
st, cloned = call(f"/api/reports/packs/{finding_starter['id']}/clone", "POST",
                  {"name": f"ACME finding pack {RUN}", "project": P1}, token=admin)
check("cloned", st == 201, st)
check("the clone is editable (not builtin)", cloned["builtin"] is False)
acme_pack = cloned["id"]
st, dup = call(f"/api/reports/packs/{finding_starter['id']}/clone", "POST",
               {"name": f"ACME finding pack {RUN}", "project": P1}, token=admin)
check("a second clone with the same name is refused, naming why",
      st == 409 and "already exists" in json.dumps(dup), dup)

# =========================================================== the report
print("\n== a report: created, saved, conflicted ==")
fixtures = _pathlib.Path(__file__).with_name("fixtures") / "reports"
st, report_target = call(f"/api/targets?project={P1}", "POST",
                         {"host": "portal.example.com"}, token=admin)
check("a target for the report", st == 201, st)
st, rep = call(f"/api/reports?project={P1}", "POST",
               {"title": "Guest metadata exposure", "pack_revision_id": cloned["latest_revision_id"],
                "target_ids": [report_target["id"]], "severity": "high",
                "markdown": (fixtures / "finding.md").read_text(encoding="utf-8")},
               token=admin)
check("created", st == 201, st)
check("at revision 1", rep["revision"] == 1, rep.get("revision"))
check("pinned to the pack revision", rep["pack_revision_id"] == cloned["latest_revision_id"])
rid = rep["id"]

st, saved = call(f"/api/reports/{rid}", "PUT",
                 {"expected_revision": 1,
                  "markdown": "# Guest metadata exposure\n\n## Impact and severity\n"
                              "An unauthenticated visitor can read another guest's "
                              "contact details.\n", "change_note": "write the impact"},
                 token=admin)
check("a save on the current revision appends", st == 200 and saved["revision"] == 2,
      f'{st} {saved.get("revision")}')
st, stale_body = call(f"/api/reports/{rid}", "PUT",
                      {"expected_revision": 1, "markdown": "# clobber\n"}, token=admin)
check("a save on a stale revision is refused", st == 409, st)
detail = stale_body.get("detail") if isinstance(stale_body, dict) else {}
detail = detail if isinstance(detail, dict) else {}
check("...and names the revision it is actually at",
      detail.get("current_revision") == 2, detail)
st, after = call(f"/api/reports/{rid}", token=admin)
check("...and the text is untouched", after["revision"] == 2 and "read another guest" in after["markdown"])

st, revs = call(f"/api/reports/{rid}/revisions", token=admin)
check("both revisions are kept, newest first",
      [r["revision"] for r in revs] == [2, 1], [r["revision"] for r in revs])
check("each revision can be read back",
      call(f"/api/reports/{rid}/revisions/1", token=admin)[1]["markdown"].startswith("# Guest"))
st, restored = call(f"/api/reports/{rid}/restore?revision=1&expected_revision=2", "POST",
                    token=admin)
check("restoring an old revision APPENDS rather than rewinding",
      st == 200 and restored["revision"] == 3, f'{st} {restored.get("revision")}')
st, revs = call(f"/api/reports/{rid}/revisions", token=admin)
check("...so revision 2 is still there",
      [r["revision"] for r in revs] == [3, 2, 1], [r["revision"] for r in revs])

print("\n== the lint refuses what must not reach a customer ==")
bad_md = ("# Finding\n\n## Impact and severity\n"
          "See finding 123 and VULN-12; call /api/projects.\n"
          "Oddjob found it on http://localhost:8080.\n"
          "Authorization: Bearer SYNTHETIC_REPORT_LINT_SAMPLE\n")
st, bad = call(f"/api/reports/{rid}", "PUT",
               {"expected_revision": 3, "markdown": bad_md}, token=admin)
rules = {f["rule"] for f in bad["lint"]["findings"]}
check("the save is accepted but the lint has errors",
      st == 200 and bad["lint"]["errors"] > 0, bad["lint"]["errors"])
check("an internal finding id is caught", "internal-id" in rules, sorted(rules))
check("an internal request path is caught", "internal-url" in rules, sorted(rules))
check("the tool's own name is caught", "oddjob-reference" in rules, sorted(rules))
check("a private host is caught", "internal-host" in rules, sorted(rules))
check("a synthetic bearer token is caught", "token" in rules, sorted(rules))
lines = {f["rule"]: f["line"] for f in bad["lint"]["findings"]}
# The bad_md is: line 1 "# Finding", 2 blank, 3 "## Impact...",
# 4 "See finding 123 and VULN-12; call /api/projects.", 5 "Oddjob found
# it on http://localhost:8080.", 6 the key. A line number that is off by
# one sends the reader to the wrong place in a document they edit by hand.
check("the finding id is reported on its line", lines.get("internal-id") == 4, lines)
check("the private host is reported on its line", lines.get("internal-host") == 5, lines)

st, shared = call(f"/api/reports/{rid}/share", "POST",
                  {"recipient": "ACME team", "channel": "email"}, token=admin)
check("sharing is refused while the lint has errors", st == 409, st)
st, unshared = call(f"/api/reports/{rid}/share", "POST",
                    {"expected_revision": bad["revision"], "shared": False}, token=admin)
check("lint errors do not stop clearing a share flag",
      st == 200 and not unshared["shared_with_customer"], st)
st, z, _h = call(f"/api/reports/{rid}/download", raw=True, token=admin)
check("downloading is refused while the lint has errors", st == 409, st)

print("\n== obfuscation does not get past the lint ==")
obf = ("# Finding\n\n## Impact and severity\n"
       "Hidden /**[o&#100;djob](/x)** and a full-width ／ａｐｉ／ｒｅｐｏｒｔｓ here.\n")
st, obf_r = call(f"/api/reports/{rid}", "PUT",
                 {"expected_revision": 4, "markdown": obf}, token=admin)
obf_rules = {f["rule"] for f in obf_r["lint"]["findings"]}
check("an HTML entity obfuscation is decoded and caught",
      "oddjob-reference" in obf_rules, sorted(obf_rules) if st == 200 else st)
check("a full-width path is folded and caught", "internal-url" in obf_rules,
      sorted(obf_rules) if st == 200 else st)

print("\n== clean text shares and downloads ==")
clean = ("# Guest metadata exposure\n\n## Identifier and title\nACME-2026-001\n\n"
         "## Impact and severity\nAn unauthenticated visitor can read another "
         "guest's contact details from the booking summary.\n\n"
         "## Evidence\nThe response below shows the record ids of two unrelated "
         "guests, retrieved with no session.\n\n"
         "## Remediation and retest\nScope every booking lookup to the session's "
         "own guest id, then repeat the request.\n")
st, clean_r = call(f"/api/reports/{rid}", "PUT",
                   {"expected_revision": 5, "markdown": clean}, token=admin)
check("the clean draft has no errors", st == 200 and clean_r["lint"]["errors"] == 0,
      clean_r["lint"] if st == 200 else st)

print("\n== attachments: refused, and sanitised ==")
rev = clean_r["revision"]
png = png_with_metadata()
st, svg = call(f"/api/reports/{rid}/files", "POST",
               files=("shot.svg", b'<svg xmlns="http://www.w3.org/2000/svg"></svg>',
                      "image/svg+xml"),
               form={"kind": "image", "expected_revision": str(rev)}, token=admin)
check("SVG is refused", st == 422 and "SVG" in json.dumps(svg), svg)

st, trav = call(f"/api/reports/{rid}/files", "POST",
                files=("../../etc/passwd.png", png, "image/png"),
                form={"kind": "image", "expected_revision": str(rev)}, token=admin)
check("a path in the name is refused", st == 422 and "path" in json.dumps(trav), trav)

st, mism = call(f"/api/reports/{rid}/files", "POST",
                files=("shot.png", b"#!/bin/sh\necho hi\n", "image/png"),
                form={"kind": "image", "expected_revision": str(rev)}, token=admin)
check("a file whose bytes are not what it claims is refused", st == 422, mism)

st, img = call(f"/api/reports/{rid}/files", "POST",
               files=("shot.png", png, "image/png"),
               form={"kind": "image", "expected_revision": str(rev),
                     "caption": "the booking summary"}, token=admin)
check("a PNG is accepted", st == 201, img)
st, with_img = call(f"/api/reports/{rid}", token=admin)
check("upload appends a revision without changing the previous snapshot",
      st == 200 and with_img["revision"] == rev + 1
      and not call(f"/api/reports/{rid}/revisions/{rev}", token=admin)[1]["files"])
rev = with_img["revision"]
check("...landed in images/", img["path"].startswith("images/"), img.get("path"))
shot_path = img["path"]

st, blob, hdrs = call(f"/api/reports/{rid}/files/{img['id']}", raw=True, token=admin)
check("the stored image downloads", st == 200, st)
check("its metadata is gone", b"tEXt" not in blob and b"operator-laptop" not in blob
      and b"tIME" not in blob, f"{len(blob)} bytes")
check("it is still a PNG", blob[:8] == b"\x89PNG\r\n\x1a\n")
check("it is served as an attachment",
      "attachment" in _hdr(hdrs, "Content-Disposition"))

observation = (fixtures / "observation.txt").read_bytes()
st, companion = call(f"/api/reports/{rid}/files", "POST",
                     files=("observation.txt", observation, "text/plain"),
                     form={"kind": "companion", "expected_revision": str(rev)},
                     token=admin)
check("a companion file is accepted", st == 201, companion)
check("...under companion/", companion["path"].startswith("companion/"), companion.get("path"))
st, contents, headers = call(f"/api/reports/{rid}/files/{companion['id']}", raw=True, token=admin)
check("the companion is downloadable as stored bytes", st == 200 and contents == observation)
check("the companion is served as an attachment without sniffing",
      "attachment" in _hdr(headers, "Content-Disposition")
      and _hdr(headers, "X-Content-Type-Options") == "nosniff")
rev += 1

st, big = call(f"/api/reports/{rid}/files", "POST",
               files=("huge.png", png + b"\0" * (13 * 1024 * 1024), "image/png"),
               form={"kind": "image", "expected_revision": str(rev)}, token=admin)
check("an oversized upload is refused", st == 422, st)

st, same = call(f"/api/reports/{rid}/files", "POST",
                files=("shot.png", png, "image/png"),
                form={"kind": "image", "expected_revision": str(rev)}, token=admin)
check("the same image again is stored once and gets a distinct path",
      st == 201 and same["sha256"] == img["sha256"]
      and same["path"] != shot_path, (st, same.get("path"), shot_path))

# Attachments carry to the next revision.
st, nxt = call(f"/api/reports/{rid}", "PUT",
               {"expected_revision": rev + 1, "title": "Guest metadata exposure"}, token=admin)
check("saving keeps the attachments", st == 200
      and {f["path"] for f in nxt["files_detail"]} >= {shot_path, companion["path"]},
      [f["path"] for f in nxt["files_detail"]])

print("\n== the zip holds the deliverable ==")
st, z, hdrs = call(f"/api/reports/{rid}/download", raw=True, token=admin)
check("the zip downloads", st == 200, st)
_cd = _hdr(hdrs, "Content-Disposition")
check("it is served as an attachment ending .zip",
      "attachment" in _cd and ".zip" in _cd, _cd)
zf = zipfile.ZipFile(io.BytesIO(z))
names = zf.namelist()
check("it has report.md", "report.md" in names, names)
check("it has the image under images/", shot_path in names, names)
check("the zip includes the companion unchanged",
      companion["path"] in names and zf.read(companion["path"]) == observation, names)
check("report.md is the markdown", zf.read("report.md").decode().startswith("# Guest"))
check("the image in the zip is sanitised too",
      b"tEXt" not in zf.read(shot_path))

print("\n== the password-protected zip ==")
sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
from app.reports import zipbundle  # noqa: E402

PASSWORD = "correct horse battery"
st, enc, hdrs = call(f"/api/reports/{rid}/download", "POST",
                     {"password": PASSWORD}, raw=True, token=admin)
check("encrypted download succeeds", st == 200, st)
check("it is a zip", zipfile.is_zipfile(io.BytesIO(enc)))
got = zipbundle.read_encrypted(enc, PASSWORD)
check("with the right password it opens", "report.md" in got, sorted(got))
check("...and holds the image", shot_path in got)
try:
    zipbundle.read_encrypted(enc, "the wrong password")
    check("the wrong password is refused", False, "it opened!")
except Exception as e:                                   # noqa: BLE001
    check("the wrong password is refused", True, type(e).__name__)
st, short = call(f"/api/reports/{rid}/download", "POST", {"password": "short"},
                 token=admin)
check("a short password is refused", st == 422, st)

print("\n== share state moves, and says which copy the customer has ==")
st, fresh = call(f"/api/reports?project={P1}", token=admin)
row = next(r for r in fresh if r["id"] == rid)
check("before sharing it is 'never shared'", row["share_state"] == "", row["share_state"])
check("before review the decision is pending", row["approved"] is False
      and row["review_state"] == "pending" and row["reviewed_by"] is None)
st, stale = call(f"/api/reports/{rid}/review", "POST",
                 {"expected_revision": row["revision"] - 1, "approved": True}, token=admin)
check("approval refuses a stale revision",
      st == 409 and stale["detail"]["current_revision"] == row["revision"], stale)
st, reviewed = call(f"/api/reports/{rid}/review", "POST",
                    {"expected_revision": row["revision"], "approved": True}, token=admin)
check("interactive approval records the reviewed revision and reviewer without sharing",
      st == 200 and reviewed.get("revision") == row["revision"]
      and reviewed.get("approved") is True and reviewed.get("review_state") == "approved"
      and reviewed.get("reviewed_by") == "root" and reviewed.get("reviewed_at")
      and reviewed.get("shared_with_customer") is False, reviewed)
st, _ = call(f"/api/reports/{rid}/share", "POST",
             {"recipient": "ACME security team", "expected_revision": row["revision"] - 1},
             token=admin)
check("recording a share from a stale dialog is refused", st == 409, st)
st, sh = call(f"/api/reports/{rid}/share", "POST",
              {"recipient": "ACME security team", "channel": "email",
               "expected_revision": row["revision"], "note": "sent with the weekly pack"},
              token=admin)
check("sharing a clean report is recorded", st == 200, st)
check("it now reads 'shared' without changing the approval",
      sh["share_state"] == "shared" and sh["shared_with_customer"] and sh["approved"], sh)
revision = sh["revision"]
st, detail = call(f"/api/reports/{rid}", token=admin)
st, rows = call(f"/api/reports?project={P1}", token=admin)
row = next(r for r in rows if r["id"] == rid)
check("list and detail both reflect current approval and sharing",
      all(row[k] == detail[k] == sh[k] for k in (
          "approved", "review_state", "reviewed_by", "reviewed_at", "shared_with_customer",
          "share_state", "last_shared_at")))
st, revoked = call(f"/api/reports/{rid}/review", "POST",
                   {"expected_revision": revision, "approved": False}, token=admin)
check("revoking approval does not clear sharing",
      st == 200 and revoked["review_state"] == "revoked" and not revoked["approved"]
      and revoked["shared_with_customer"], revoked)
st, stale = call(f"/api/reports/{rid}/share", "POST",
                 {"expected_revision": revision - 1, "shared": False}, token=admin)
check("clearing a share from a stale revision is refused", st == 409, stale)
call(f"/api/reports/{rid}/review", "POST",
     {"expected_revision": revision, "approved": True}, token=admin)
st, unshared = call(f"/api/reports/{rid}/share", "POST",
                    {"expected_revision": revision, "shared": False}, token=admin)
check("clearing sharing does not clear approval or erase the share timestamp",
      st == 200 and not unshared["shared_with_customer"] and unshared["share_state"] == ""
      and unshared["approved"] and unshared["last_shared_at"] == sh["last_shared_at"], unshared)
st, no_revision = call(f"/api/reports/{rid}/share", "POST", {"shared": False}, token=admin)
check("a toggle without a revision is refused", st == 422, no_revision)
st, remark = call(f"/api/reports/{rid}/share", "POST",
                  {"expected_revision": revision}, token=admin)
check("sharing defaults to true and needs no recipient label",
      st == 200 and remark["shared_with_customer"], remark)
st, edited = call(f"/api/reports/{rid}", "PUT",
                  {"expected_revision": sh["revision"],
                   "markdown": clean + "\nOne more sentence.\n"}, token=admin)
check("editing after sharing reads 'changed since shared'",
      edited["share_state"] == "changed" and not edited["shared_with_customer"], edited)
check("editing clears the current approval and reviewer metadata",
      not edited["approved"] and edited["review_state"] == "pending"
      and edited["reviewed_by"] is None and edited["reviewed_at"] is None)
st, acts = call(f"/api/reports/{rid}/activity", token=admin)
kinds = [a["kind"] for a in acts]
check("the activity log has the share and the edits",
      "share" in kinds and "edit" in kinds and "create" in kinds, kinds[:8])
share = next(a for a in acts if a["kind"] == "share" and a["recipient"])
check("the share records who it went to and how",
       share["recipient"] == "ACME security team" and share["channel"] == "email")
check("prior decisions survive with the actor and original revision",
      {"approve", "revoke", "share", "unshare"} <= {a["kind"] for a in acts
       if a["revision"] == revision and a["actor"] == "root"})

print("\n== a pack pin does not move when the pack is edited ==")
st, packs = call(f"/api/reports/packs?project={P1}", token=admin)
mine = next(p for p in packs if p["id"] == acme_pack)
st, pack = call(f"/api/reports/packs/{acme_pack}", token=admin)
new_manifest = dict(pack["manifest"])
new_manifest["required_sections"] = new_manifest["required_sections"] + ["Retest evidence"]
st, newrev = call(f"/api/reports/packs/{acme_pack}/revisions", "POST",
                  {"name": pack["name"], "manifest": new_manifest,
                   "expected_revision": pack["latest_revision"],
                   "documents": pack["documents"], "note": "add a retest section"},
                  token=admin)
check("the pack gains a revision", st == 201, st)
check("...numbered after the old one",
      newrev["latest_revision"] == (mine["latest_revision"] or 1) + 1,
      newrev.get("latest_revision"))
st, again = call(f"/api/reports/{rid}", token=admin)
check("the report is still pinned to the OLD revision",
      again["pack_revision_id"] == cloned["latest_revision_id"],
      again.get("pack_revision_id"))
st, usage = call(f"/api/reports/packs/{acme_pack}/usage", token=admin)
check("the pack's usage shows the report behind the newest revision",
       any(u["report_id"] == rid and u["behind"] for u in usage), usage)
st, pack_shared = call(f"/api/reports/{rid}/share", "POST",
                       {"expected_revision": again["revision"], "shared": True}, token=admin)
check("a clean revision may be shared before review",
      st == 200 and pack_shared["shared_with_customer"] and not pack_shared["approved"])
call(f"/api/reports/{rid}/review", "POST",
     {"expected_revision": again["revision"], "approved": True}, token=admin)
st, upg = call(f"/api/reports/{rid}/upgrade?pack_revision_id="
               f"{newrev['latest_revision_id']}&expected_revision={again['revision']}",
               "POST", token=admin)
check("upgrading moves the pin, appending a revision",
       st == 200 and upg["revision"] == again["revision"] + 1
       and upg["pack_revision_id"] == newrev["latest_revision_id"], st)
check("upgrading preserves attachments but clears current review and sharing",
      {f["path"] for f in upg["files_detail"]} == {f["path"] for f in again["files_detail"]}
      and not upg["approved"] and not upg["shared_with_customer"])

print("\n== attachment changes cannot change an approved or shared snapshot ==")
revision = upg["revision"]
call(f"/api/reports/{rid}/review", "POST", {"expected_revision": revision, "approved": True}, token=admin)
call(f"/api/reports/{rid}/share", "POST", {"expected_revision": revision}, token=admin)
st, added = call(f"/api/reports/{rid}/files", "POST",
                 files=("appendix.txt", b"A short appendix.\n", "text/plain"),
                 form={"kind": "companion", "expected_revision": str(revision)}, token=admin)
st, after_add = call(f"/api/reports/{rid}", token=admin)
check("attaching clears current review and sharing without changing the prior snapshot",
      after_add["revision"] == revision + 1 == added["revision"]
      and not after_add["approved"] and not after_add["shared_with_customer"]
      and added["path"] not in {f["path"] for f in call(
          f"/api/reports/{rid}/revisions/{revision}", token=admin)[1]["files"]})
revision = after_add["revision"]
call(f"/api/reports/{rid}/review", "POST", {"expected_revision": revision, "approved": True}, token=admin)
call(f"/api/reports/{rid}/share", "POST", {"expected_revision": revision}, token=admin)
st, _ = call(f"/api/reports/{rid}/files/{added['id']}?expected_revision={revision}", "DELETE", token=admin)
_, after_remove = call(f"/api/reports/{rid}", token=admin)
check("detaching clears current review and sharing while retaining the historical file",
      st == 204 and after_remove["revision"] == revision + 1
      and not after_remove["approved"] and not after_remove["shared_with_customer"]
      and added["path"] not in {f["path"] for f in after_remove["files_detail"]}
      and added["path"] in {f["path"] for f in call(
          f"/api/reports/{rid}/revisions/{revision}", token=admin)[1]["files"]})

print("\n== a pack exports as a directory and imports back losslessly ==")
st, exp, _h = call(f"/api/reports/packs/{acme_pack}/export", raw=True, token=admin)
check("export succeeds", st == 200, st)
ez = zipfile.ZipFile(io.BytesIO(exp))
check("it carries pack.json", "pack.json" in ez.namelist(), ez.namelist())
check("...and the documents as files", "template.md" in ez.namelist(), ez.namelist())
pack_json = json.loads(ez.read("pack.json"))
docs = {n: ez.read(n).decode() for n in ez.namelist()
        if n != "pack.json"}
st, imported = call(f"/api/reports/packs/import?project={P2}", "POST",
                    {**pack_json, "documents": docs}, token=admin)
check("import into another engagement succeeds", st == 201, imported)
st, back = call(f"/api/reports/packs/{imported['id']}", token=admin)
check("the imported manifest matches", back["manifest"] == pack_json["manifest"])
check("the imported documents match",
      {d["path"]: d["text"] for d in back["documents"]} == docs)

st, tampered = call(f"/api/reports/packs/import?project={P2}", "POST",
                    {**pack_json, "documents": {**docs, "template.md": "# edited\n"}},
                    token=admin)
check("an export edited after export is refused by its sha256",
      st == 422 and "sha256" in json.dumps(tampered), tampered)

print("\n== archiving takes it out of the list, and brings it back ==")
st, arch = call(f"/api/reports/{rid}/archive", "POST", token=admin)
check("archive succeeds for an admin", st == 200 and arch["archived_at"], st)
st, live = call(f"/api/reports?project={P1}", token=admin)
check("it is gone from the working list", all(r["id"] != rid for r in live))
st, archived = call(f"/api/reports?project={P1}&archived=true", token=admin)
check("...and in the archive", any(r["id"] == rid for r in archived))
st, un = call(f"/api/reports/{rid}/unarchive", "POST", token=admin)
check("unarchive brings it back", st == 200 and un["archived_at"] is None, st)

print("\n== project isolation ==")
call("/api/users", "POST", {"username": f"falconer{RUN}", "password": "falconer-pass-1"},
     token=admin)
fal = call("/api/auth/login", "POST",
           {"username": f"falconer{RUN}", "password": "falconer-pass-1"})[1]["access_token"]
call(f"/api/projects/{P2}/acl", "POST", {"username": f"falconer{RUN}", "role": "user"},
     token=admin)
check("another engagement cannot read this report",
      call(f"/api/reports/{rid}", token=fal)[0] == 404)
check("...nor its revisions", call(f"/api/reports/{rid}/revisions", token=fal)[0] == 404)
check("...nor download it", call(f"/api/reports/{rid}/download", token=fal)[0] == 404)
check("...nor read one of its files",
      call(f"/api/reports/{rid}/files/{img['id']}", token=fal)[0] == 404)
check("...nor save it",
       call(f"/api/reports/{rid}", "PUT", {"expected_revision": 1, "markdown": "x"},
            token=fal)[0] == 404)
check("...nor sign it off", call(f"/api/reports/{rid}/review", "POST",
      {"expected_revision": after_remove["revision"], "approved": True}, token=fal)[0] == 404)
check("...nor clone this engagement's pack",
      call(f"/api/reports/packs/{acme_pack}/clone", "POST", {"project": P2},
           token=fal)[0] == 404)
check("...nor see its reports in a list",
      all(r["id"] != rid for r in call(f"/api/reports?project={P2}", token=fal)[1]))

print("\n== roles ==")
call("/api/users", "POST", {"username": f"reader{RUN}", "password": "reader-pass-1"},
     token=admin)
reader = call("/api/auth/login", "POST",
              {"username": f"reader{RUN}", "password": "reader-pass-1"})[1]["access_token"]
call(f"/api/projects/{P1}/acl", "POST", {"username": f"reader{RUN}", "role": "readonly"},
     token=admin)
check("a readonly member can read", call(f"/api/reports/{rid}", token=reader)[0] == 200)
check("...and download", call(f"/api/reports/{rid}/download", token=reader)[0] == 200)
check("...but not save",
      call(f"/api/reports/{rid}", "PUT", {"expected_revision": 1, "markdown": "x"},
            token=reader)[0] == 403)
for endpoint, decision in (("review", {"approved": True}), ("share", {"shared": True})):
    check(f"a readonly member cannot {endpoint}", call(f"/api/reports/{rid}/{endpoint}", "POST",
          {"expected_revision": after_remove["revision"], **decision}, token=reader)[0] == 403)
check("...nor create",
       call(f"/api/reports?project={P1}", "POST", {"title": "x",
            "pack_revision_id": cloned["latest_revision_id"],
            "target_ids": [report_target["id"]]}, token=reader)[0] == 403)
check("...nor archive (admin only)",
      call(f"/api/reports/{rid}/archive", "POST", token=reader)[0] == 403)
check("a readonly member cannot clone a report type into the project",
      call(f"/api/reports/packs/{finding_starter['id']}/clone", "POST",
           {"project": P1}, token=reader)[0] == 403)
check("a readonly member cannot import a report type into the project",
      call(f"/api/reports/packs/import?project={P1}", "POST",
           {**pack_json, "documents": docs}, token=reader)[0] == 403)

print("\n== report tools ==")
import asyncio as _asyncio  # noqa: E402

import oddjob_mcp as _mcp  # noqa: E402

_, key = call("/api/auth/keys?name=reports-test", "POST", token=admin)
observation_text = observation.decode("utf-8")
for endpoint, flag in (("review", "approved"), ("share", "shared")):
    for value in (True, False):
        st, refused = call(f"/api/reports/{rid}/{endpoint}", "POST",
                           {"expected_revision": after_remove["revision"], flag: value},
                           token=key["key"])
        check(f"a site admin API key cannot set {flag}={value}",
              st == 403 and "interactive session" in refused.get("detail", ""), refused)


async def _report_tools():
    base_token = _mcp._req_base_var.set(BASE)
    key_token = _mcp._req_key_var.set(key["key"])
    try:
        listing = await _mcp.reports_list(P1)
        check("MCP lists the project's reports", any(r["id"] == rid for r in listing))
        index = await _mcp.pack_index(P1)
        check("MCP lists the report types", any(p["id"] == acme_pack for p in index["items"]))
        doc = await _mcp.pack_read(acme_pack, "template.md")
        check("MCP reads one document from a report type", "text" in doc)
        current = await _mcp.report_read(rid)
        saved = await _mcp.report_save(rid, current["revision"], change_note="Reviewed fixture")
        check("MCP saves against the expected revision", saved.get("revision") == current["revision"] + 1)
        attached = await _mcp.report_attach(rid, saved["revision"], "mcp-observation.txt",
                                            content_text=observation_text)
        check("MCP attaches inert text without a category",
              attached.get("path") == "attachments/mcp-observation.txt")
        same_revision = attached["revision"]
        choices = await _asyncio.gather(*(
            _mcp.report_save(rid, same_revision, change_note=note)
            for note in ("First review", "Second review")
        ))
        check("concurrent saves accept one revision and reject the other as stale",
              sum(result.get("revision") == same_revision + 1 for result in choices) == 1
              and sum(result.get("error") == "HTTP 409" for result in choices) == 1)
    finally:
        _mcp._req_key_var.reset(key_token)
        _mcp._req_base_var.reset(base_token)


_asyncio.run(_report_tools())

print("\n== the guide is the shipped skill ==")
st, guide = call("/api/reports/guide", token=admin)
check("the guide reads", st == 200 and guide["skill"] == "oddjob-reports", st)
check("it says what must not appear in a report",
      "oddjob-reference" in guide["instructions"])

print("\n== blob storage says whether it is encrypted ==")
st, storage = call("/api/reports/blob-storage", token=admin)
check("the storage answer is given", st == 200 and "encrypted" in storage, storage.get("encrypted"))
check("with no key configured it says plainly that files are plain",
      storage["encrypted"] is True or "PLAIN" in storage.get("note", "").upper(),
      storage.get("note"))

print("\n== the list does not load report bodies ==")
# A body is up to 512 KB. Forty of them in a list is the slow query that
# renders as "there are no reports" -- the worst way for slowness to fail.
import time as _time  # noqa: E402

from sqlalchemy import select as _sel  # noqa: E402

from app.agent.tools import build as _build_tools  # noqa: E402
from app.db import SessionLocal as _Session  # noqa: E402
from app.models import Project as _Project  # noqa: E402
from app.models import Report as _Report  # noqa: E402
from app.models import ReportRevision as _Rev  # noqa: E402
from app.models import User as _User  # noqa: E402


async def _assistant_report_tools():
    async with _Session() as session:
        project = await session.scalar(_sel(_Project).where(_Project.code == P1))
        user = await session.scalar(_sel(_User).where(_User.username == f"reader{RUN.lower()}"))
        tools = {tool.name: tool for tool in _build_tools(
            session, project, user, allow_writes=True, role="readonly")}
        stored = await tools["report_read"].fn(report_id=rid)
        check("the in-product assistant can read a report in the conversation's project",
              stored.get("id") == rid)
        check("the in-product assistant offers no report writes to a readonly member",
              not {"report_save", "report_attach"}.intersection(tools))


_asyncio.run(_assistant_report_tools())

_BIG = "# big\n\n" + ("x" * 200_000)


async def _plant(n):
    async with _Session() as s:
        pr = (await s.execute(_sel(_Project).where(_Project.code == P1))).scalar_one()
        for i in range(n):
            r = _Report(project_id=pr.id, title=f"bulk report {i}", slug=f"bulk-{i}",
                        revision=1, pack_revision_id=None)
            s.add(r)
            await s.flush()
            s.add(_Rev(report_id=r.id, revision=1, title=r.title, markdown=_BIG,
                       sha256="0" * 64, source="create"))
        await s.commit()


_asyncio.run(_plant(20))
_t0 = _time.monotonic()
st, rows = call(f"/api/reports?project={P1}", token=admin)
_took = _time.monotonic() - _t0
bulk = [r for r in rows if str(r["title"]).startswith("bulk report")]
check("the list answers", st == 200, st)
check("with every report", len(bulk) == 20, len(bulk))
check(f"and does not load the bodies ({_took:.2f}s)", _took < 2.5, f"{_took:.2f}s")
check("a body is never in the list response",
      all("markdown" not in r for r in bulk), list(bulk[0])[:6])

print(f"\n{'=' * 56}\n  {ok} passed, {fail} failed\n{'=' * 56}")
raise SystemExit(1 if fail else 0)
