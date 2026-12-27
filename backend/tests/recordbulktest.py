"""Reading many records at once, and making one change to many.

A bulk read has to return what the one-record routes do, never a credential's
value, and account for every id asked about. A bulk change has to follow each
record's own rules, say what became of every row, and leave alone what it was
not asked about, what moved since it was read, and what the caller cannot see.

*.acme.example and documentation addresses only.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json
import os
import threading
import urllib.error
import urllib.request

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
SECRET = "synthetic-value-for-tests"
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {str(extra)[:400]}")


def call(path, method="GET", body=None, token=None):
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=120) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:600].decode()


def sql(text, *args):
    with connect() as con:
        cur = con.execute(text, args)
        return cur.fetchall() if cur.description else None


def one(text, *args):
    return sql(text, *args)[0][0]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code in ("BULK", "OTHER"):
    call("/api/projects", "POST", {"code": code, "name": code, "client": "ACME"}, token=admin)


def person(name, **roles):
    call("/api/users", "POST", {"username": name, "password": f"{name}-password-1",
                               "email": f"{name}@acme.example"}, token=admin)
    for project, role in roles.items():
        call(f"/api/projects/{project}/acl", "POST", {"username": name, "role": role}, token=admin)
    return call("/api/auth/login", "POST",
                {"username": name, "password": f"{name}-password-1"})[1]["access_token"]


viewer = person("viewer", BULK="readonly")
member = person("member", BULK="user")
split = person("split", BULK="user", OTHER="readonly")
stranger = person("nobody")


def read(kind, token=None, project="BULK", **body):
    return call(f"/api/bulk/read?project={project}", "POST", {"kind": kind, **body},
                token=token or admin)


def patch(kind, fields, token=None, **body):
    return call("/api/bulk/patch", "POST", {"kind": kind, "fields": fields, **body},
                token=token or admin)


def by_result(answer):
    out = {}
    for r in answer["results"]:
        out.setdefault(r["result"], []).append(r["id"])
    return out


N = 120
for code, n in (("BULK", N), ("OTHER", 3)):
    sql("INSERT INTO targets (project_id, host, kind, hacked, created_at, updated_at) "
        "SELECT p.id, 'h' || lpad(g::text, 4, '0') || '.' || lower(p.code) || '.acme.example', "
        "'host', false, now(), now() FROM generate_series(1, %s) g, projects p WHERE p.code = %s",
        n, code)
    sql("INSERT INTO vulns (target_id, title, severity, status, triage, scanner, description, "
        "external_id, created_at, updated_at) SELECT t.id, 'Example issue ' || t.id, "
        "CASE WHEN t.id %% 2 = 0 THEN 'high' ELSE 'low' END, 'open', 'needs_investigating', "
        "'nuclei', repeat('d', 100), 'x-' || t.id, now(), now() "
        "FROM targets t JOIN projects p ON p.id = t.project_id WHERE p.code = %s", code)
    sql("INSERT INTO services (target_id, port, protocol, state, name, created_at, updated_at) "
        "SELECT t.id, 443, 'tcp', 'open', 'https', now(), now() "
        "FROM targets t JOIN projects p ON p.id = t.project_id WHERE p.code = %s", code)
    sql("INSERT INTO credentials (project_id, host, username, secret, kind, validated, created_at, "
        "updated_at) SELECT id, 'h0001.acme.example', 'someone', %s, 'password', 'none', now(), "
        "now() FROM projects WHERE code = %s", SECRET, code)


def ids_of(table, code):
    where = ("project_id = p.id" if table in ("targets", "credentials") else
             "target_id IN (SELECT id FROM targets WHERE project_id = p.id)")
    return [r[0] for r in sql(f"SELECT x.id FROM {table} x, projects p "
                              f"WHERE p.code = %s AND x.{where} ORDER BY x.id", code)]


T, V, S = (ids_of(t, "BULK") for t in ("targets", "vulns", "services"))
OT, OV = ids_of("targets", "OTHER"), ids_of("vulns", "OTHER")

print("== reading ==")
st, page = read("vulns", ids=V[:5])
check("findings by id", st == 200 and [i["id"] for i in page["items"]] == V[:5], page)
check("the shape every bulk read has",
      set(page) == {"kind", "items", "missing", "errors", "has_more", "next_cursor", "truncated"},
      set(page))
single = call(f"/api/vulns/{V[0]}", token=admin)[1]
bulk_row = page["items"][0]
check("a row says what the one-record route says",
      all(single[k] == v for k, v in bulk_row.items() if k in single),
      {k: (v, single.get(k)) for k, v in bulk_row.items() if single.get(k, v) != v})
listed = {t["id"]: t for t in call("/api/targets?project=BULK&limit=500", token=admin)[1]["items"]}
st, page = read("targets", ids=T[:3])
check("a target is what the list says",
      st == 200 and page["items"] == [listed[i] for i in T[:3]], page)
st, page = read("vulns", ids=[*V[:2], *OV, 999999, 0, -4, 2**40])
check("another project's ids are missing like ones that do not exist",
      st == 200 and len(page["items"]) == 2
      and set(page["missing"]) == {*OV, 999999, 0, -4, 2**40} and page["errors"] == [], page)
check("a stranger is told there is no such project",
      read("vulns", token=stranger)[0] == 404)
check("a viewer may read", read("vulns", token=viewer, limit=1)[0] == 200)

seen, missing, pages, cursor = [], [], 0, None
asked = [*V, 999999]
while True:
    st, page = read("vulns", ids=asked, limit=25, cursor=cursor)
    seen += [i["id"] for i in page["items"]]
    missing += page["missing"]
    pages += 1
    cursor = page["next_cursor"]
    if not cursor:
        break
check("a walk by id returns each once and each missing id once",
      seen == V and missing == [999999] and pages == 5, (len(seen), missing, pages))
seen, cursor, added = [], None, 0
while True:
    st, page = read("services", limit=30, cursor=cursor)
    seen += [i["id"] for i in page["items"]]
    if added < 2:
        added += 1
        sql("INSERT INTO services (target_id, port, protocol, state, created_at, updated_at) "
            "VALUES (%s, %s, 'tcp', 'closed', now(), now())", T[0], 9000 + added)
    cursor = page["next_cursor"]
    if not cursor:
        break
check("a walk is complete while rows are added", seen[:N] == S and len(seen) == len(set(seen)),
      len(seen))
sql("DELETE FROM services WHERE port > 9000")
check("a cursor for another kind is refused",
      read("vulns", cursor="services:5")[0] == 422 and read("vulns", cursor="x")[0] == 422)
st, page = read("vulns", where={"severity": "high", "host_contains": "BULK.acme"}, limit=1000)
check("by condition", st == 200 and [i["id"] for i in page["items"]] == [
    i for i, t in zip(V, T, strict=True) if t % 2 == 0], page)
check("a condition a kind does not have is refused and named",
      "cannot be filtered by severity" in str(read("targets", where={"severity": "high"})[1]))
check("% and _ in a condition are literal",
      read("vulns", where={"title_contains": "%"})[1]["items"] == [])
check("limits are said", read("vulns", ids=list(range(1, 5002)))[0] == 422
      and read("vulns", limit=1001)[0] == 422 and read("vulns", max_bytes=2**24)[0] == 422)
st, page = read("vulns", ids=V[:3], max_chars=10)
check("a long text is cut and named", all(
    i["description"] == "d" * 10 and "description" in i["cut"] for i in page["items"]), page)
st, page = read("vulns", ids=V, max_bytes=4096)
check("a page ends at max_bytes and continues",
      st == 200 and page["truncated"] and page["has_more"] and 0 < len(page["items"]) < 10, page)

print("== credentials ==")
for who, token in (("admin", admin), ("viewer", viewer)):
    st, page = read("credentials", token=token)
    check(f"no value for {who}, and that there is one",
          st == 200 and len(page["items"]) == 1 and SECRET not in json.dumps(page)
          and page["items"][0]["secret_set"] is True and "secret" not in page["items"][0], page)

print("== the other kinds ==")
host = one("SELECT host FROM targets WHERE id = %s", T[0])
st, made = call(f"/api/targets/BULK/{host}/logbook", "POST",
                {"action": "tried the example page", "outcome": "failure", "tags": ["one"]},
                token=member)
mine = made["id"]
theirs = call(f"/api/targets/BULK/{host}/logbook", "POST",
              {"action": "tried it as root", "outcome": "failure"}, token=admin)[1]["id"]
st, page = read("logbook", token=member)
check("log book entries, with who may edit each", st == 200 and
      {i["id"]: i["can_edit"] for i in page["items"]} == {mine: True, theirs: False}, page)
web = one("INSERT INTO web_addresses (target_id, url, scheme, path, method, status_code, crawled, "
          "has_login, url_hash, exchange_hash, request, response, created_at, updated_at) VALUES "
          "(%s, %s, 'https', '/', 'GET', 200, true, false, 'a', 'b', %s, %s, now(), now()) "
          "RETURNING id", T[0], f"https://{host}/", f"GET / HTTP/1.1\r\nHost: {host}\r\nCookie: sid={SECRET}\r\n\r\n",
          "HTTP/1.1 200 OK\r\nServer: example\r\n\r\nbody")
st, page = read("web", headers=True)
check("web pages with headers, credentials withheld", st == 200
      and page["items"][0]["status_line"].startswith("HTTP/1.1 200")
      and SECRET not in json.dumps(page), page)
check("web pages without them", "response_headers" not in read("web")[1]["items"][0])
st, poc = call("/api/pocs?project=BULK", "POST", {"host": host, "title": "Example proof"},
               token=admin)
sql("UPDATE pocs SET verdict = 'what it said', target_url = 'https://a.acme.example/x' "
    "WHERE id = %s", poc["id"])
check("a proof, and what a viewer may not read of it",
      read("pocs")[1]["items"][0]["verdict"] == "what it said"
      and "what it said" not in json.dumps(read("pocs", token=viewer)[1]))
st, page = read("scope")
check("scope, reports and software answer when empty", all(
    read(k)[0] == 200 and read(k)[1]["items"] == [] for k in ("scope", "reports", "software")))
sql("INSERT INTO known_software (project_id, name, name_key, document, created_at, updated_at) "
    "SELECT id, 'Example', 'example', %s, now(), now() FROM projects WHERE code = 'BULK'",
    json.dumps({"name": "Example", "pad": "p" * 9000}))
check("a dossier whole", read("software")[1]["items"][0]["dossier"]["name"] == "Example")
st, page = read("software", max_bytes=2048)
check("a row too big for the page is an error, not a loss",
      st == 200 and page["items"] == [] and len(page["errors"]) == 1 and not page["has_more"], page)

print("== turns ==")
codes, gate = [], threading.Barrier(8)


def hammer():
    gate.wait()
    codes.append(read("vulns", limit=1000)[0])


threads = [threading.Thread(target=hammer) for _ in range(8)]
[t.start() for t in threads]
[t.join() for t in threads]
check("too many at once are told to wait, and nothing breaks", set(codes) <= {200, 429}, codes)
check("and the turns come back", read("vulns", limit=1)[0] == 200)

print("== changing: what the UI sends ==")
st, out = patch("vulns", {"severity": "medium"}, ids=V[:3])
check("ids and fields still work, with the old answer",
      st == 200 and (out["requested"], out["changed"], out["skipped"], out["errors"]) == (3, 3, 0, [])
      and out["kind"] == "vulns", out)
check("a severity is marked as a person's",
      sql("SELECT DISTINCT severity, severity_source, scanner_severity IS NOT NULL FROM vulns "
          "WHERE id = ANY(%s)", V[:3]) == [("medium", "operator", True)])
check("and is on the timeline, as the one-finding route does",
      one("SELECT count(*) FROM events WHERE source = ANY(%s)", [f"vuln:{i}" for i in V[:3]]) == 3)
st, out = patch("vulns", {"severity": "medium"}, ids=V[:3])
check("the same again changes nothing", out["changed"] == 0
      and set(by_result(out)) == {"unchanged"}, out)
st, out = patch("vulns", {"remediation": "Update it."}, ids=V[:1])
check("a remediation is marked as written by hand",
      one("SELECT remediation_source FROM vulns WHERE id = %s", V[0]) == "manual")
for kind, fields, why in (
        ("vulns", {"severity": "awful"}, "severity is one of"),
        ("vulns", {"triage": "maybe"}, "triage is one of"),
        ("vulns", {"triage_note": "why"}, "needs triage"),
        ("vulns", {"target_id": OT[0]}, "cannot bulk-set"),
        ("vulns", {"status": None}, "cannot be cleared"),
        ("targets", {"project_id": 1}, "cannot bulk-set"),
        ("targets", {"color": "no such color"}, ""),
        ("targets", {"alive": "perhaps"}, "alive"),
        ("credentials", {"secret": "x"}, "cannot bulk-set"),
        ("logbook", {"outcome": "great"}, "outcome")):
    st, out = patch(kind, fields, ids=[1])
    check(f"{kind} refuses {fields}", st == 422 and why in str(out), (st, out))

print("== changing: who may ==")
st, out = patch("vulns", {"status": "closed"}, token=split, ids=[V[5], OV[0], 999999])
r = by_result(out)
check("each row on its own project's role",
      r == {"changed": [V[5]], "refused": [OV[0]], "missing": [999999]}, out)
st, out = patch("vulns", {"status": "closed"}, token=member, ids=[V[6], OV[0], 999999])
check("a row they cannot see is missing, and nothing hints at it",
      by_result(out) == {"changed": [V[6]], "missing": [OV[0], 999999]}
      and str(OV[0]) not in str(out["errors"]), out)
check("nothing of the other project moved",
      one("SELECT count(*) FROM vulns WHERE id = ANY(%s) AND status <> 'open'", OV) == 0)
st, out = patch("vulns", {"status": "closed"}, token=viewer, ids=V[:2])
check("a viewer changes nothing", out["changed"] == 0
      and by_result(out) == {"refused": V[:2]}, out)
st, out = patch("vulns", {"status": "closed"}, project="BULK", ids=[V[7], OV[0]])
check("with a project, a row outside it is missing even to an admin",
      by_result(out) == {"changed": [V[7]], "missing": [OV[0]]}, out)
check("a project they cannot see does not exist",
      patch("vulns", {"status": "x"}, token=stranger, project="BULK", ids=[1])[0] == 404)
st, out = patch("logbook", {"tags": ["seen"]}, token=member, ids=[mine, theirs])
check("a log book entry: its author or an admin",
      by_result(out) == {"changed": [mine], "refused": [theirs]}, out)

print("== changing: by condition ==")
sev = {"title_contains": "example issue", "severity": "high"}
high = one("SELECT count(*) FROM vulns v JOIN targets t ON t.id = v.target_id "
           "JOIN projects p ON p.id = t.project_id WHERE p.code = 'BULK' AND severity = 'high'")
verdict = {"triage": "false_positive", "triage_note": "same page on every host"}
st, dry = patch("vulns", verdict, project="BULK", where=sev, dry_run=True)
check("a dry run counts and shows a sample", st == 200 and dry["dry_run"]
      and dry["matched"] == dry["changed"] == high and len(dry["sample"]) == 10
      and "Example issue" in dry["sample"][0]["label"], dry)
check("and changes nothing at all",
      one("SELECT count(*) FROM vulns WHERE triage = 'false_positive'") == 0
      and one("SELECT count(*) FROM events WHERE summary LIKE '%%false_positive%%'") == 0)
for stated in (None, high - 1):
    st, out = patch("vulns", verdict, project="BULK", where=sev, confirm_count=stated)
    check(f"confirm_count={stated} is refused, naming the count",
          st == 409 and str(high) in str(out), out)
check("and nothing changed", one("SELECT count(*) FROM vulns WHERE triage = 'false_positive'") == 0)
before = one("SELECT count(*) FROM audit_events WHERE action = 'vulns.bulk_edit'")
st, out = patch("vulns", verdict, project="BULK", where=sev, confirm_count=high)
check("the right count goes through", st == 200 and out["changed"] == high, out)
check("with who and why on each finding", one(
    "SELECT count(*) FROM vulns WHERE triage = 'false_positive' AND triage_by = 'root' "
    "AND triage_note = %s", verdict["triage_note"]) == high)
rows = sql("SELECT project_code, detail FROM audit_events WHERE action = 'vulns.bulk_edit' "
           "ORDER BY id")[before:]
check("and one audit entry for the batch", len(rows) == 1 and rows[0][0] == "BULK"
      and f"{high} vulns" in rows[0][1] and verdict["triage_note"] in rows[0][1], rows)
check("ten or fewer need no count", patch(
    "vulns", {"status": "open"}, project="BULK", where={"external_id": f"x-{T[5]}"})[1]["changed"] == 1)
for body, why in (({"where": sev}, "needs a `project`"), ({"project": "BULK", "where": {}}, "empty"),
                  ({"project": "BULK"}, "one of the two"),
                  ({"project": "BULK", "ids": [1], "where": sev}, "one of the two"),
                  ({"project": "BULK", "where": sev, "max_rows": 5}, "at most 5"),
                  ({"project": "BULK", "where": {"color": "red"}}, "cannot be filtered"),
                  ({"project": "BULK", "ids": [1], "expected": {"2": "2026-01-01T00:00:00Z"}},
                   "expected")):
    st, out = patch("vulns", {"status": "x"}, **body)
    check(f"refused: {why}", st == 422 and why in str(out), (st, out))

print("== changing: a stale caller ==")
stamps = {str(i["id"]): i["updated_at"] for i in read("vulns", ids=V[20:23])[1]["items"]}
call(f"/api/vulns/{V[21]}", "PATCH", {"title": "Changed by somebody else"}, token=admin)
st, out = patch("vulns", {"status": "re-test"}, ids=V[20:23], expected=stamps)
check("the row that moved is left alone and the others are written",
      by_result(out) == {"changed": [V[20], V[22]], "conflict": [V[21]]}, out)
check("it kept what the other person wrote",
      sql("SELECT title, status FROM vulns WHERE id = %s", V[21])[0][0] == "Changed by somebody else"
      and one("SELECT status FROM vulns WHERE id = %s", V[21]) != "re-test")

print("== changing: the other kinds ==")
st, out = patch("targets", {"color": "red", "notes": "see the log book"}, ids=T[:4])
check("targets, with the note on each timeline", out["changed"] == 4 and one(
    "SELECT count(*) FROM events WHERE kind = 'note' AND target_id = ANY(%s) "
    "AND detail = 'see the log book'", T[:4]) == 4, out)
check("services", patch("services", {"name": "http-alt"}, ids=S[:2])[1]["changed"] == 2)
check("web pages", patch("web", {"notes": "looked at"}, ids=[web])[1]["changed"] == 1)
st, out = patch("credentials", {"validated": "works"}, ids=ids_of("credentials", "BULK"))
check("credentials, without saying a value", out["changed"] == 1 and SECRET not in json.dumps(out))
call("/api/projects/BULK/scope", "POST", {"text": "*.acme.example\n192.0.2.0/24"}, token=admin)
scope = {i["value"]: i["id"] for i in read("scope")[1]["items"]}
if len(scope) != 2:
    sql("INSERT INTO project_scope (project_id, kind, value, included, include_subdomains, "
        "created_at, updated_at) SELECT p.id, v.k, v.v, true, false, now(), now() FROM projects p, "
        "(VALUES ('wildcard', '*.acme.example'), ('cidr', '192.0.2.0/24')) v(k, v) "
        "WHERE p.code = 'BULK' ON CONFLICT DO NOTHING")
    scope = {i["value"]: i["id"] for i in read("scope")[1]["items"]}
check("scope needs an admin", patch("scope", {"included": False}, token=member, project="BULK",
                                   ids=list(scope.values()))[0] == 403)
st, out = patch("scope", {"include_subdomains": True}, project="BULK", ids=list(scope.values()))
check("scope refuses what its own route refuses, a row at a time",
      st == 200 and set(by_result(out)) == {"refused"}, out)
check("scope", patch("scope", {"included": False}, project="BULK",
                     ids=list(scope.values()))[1]["changed"] == 2)

print("== assigning credentials ==")
cred = ids_of("credentials", "BULK")[0]
hosts = [r[0] for r in sql("SELECT host FROM targets WHERE id = ANY(%s) ORDER BY id", T[:3])]


def assign(token, hosts, creds):
    return call("/api/credentials/targets?project=BULK", "PUT",
                {"hosts": hosts, "credential_ids": creds}, token=token)


check("a viewer may not", assign(viewer, hosts, [cred])[0] == 403)
st, out = assign(member, [*hosts, "none.acme.example"], [cred])
check("many hosts in one request", st == 200 and out["changed"] == 3
      and out["results"][3]["result"] == "missing" and SECRET not in json.dumps(out), out)
check("the same again changes nothing", assign(member, hosts, [cred])[1]["changed"] == 0)
check("another project's credential is not here",
      assign(admin, hosts, ids_of("credentials", "OTHER"))[0] == 404)
check("each has it", one("SELECT count(*) FROM target_credentials WHERE credential_id = %s",
                         cred) == 3)
st, out = call(f"/api/credentials/targets/BULK/{hosts[0]}", "PUT", {"credential_ids": []},
               token=member)
check("the one-host route still takes them off", st == 200 and out == [] and one(
    "SELECT count(*) FROM target_credentials WHERE credential_id = %s", cred) == 2, out)

print("== a shared host ==")
call(f"/api/targets/OTHER/{one('SELECT host FROM targets WHERE id = %s', OT[0])}/share", "POST",
     {"project": "BULK"}, token=admin)
st, page = read("vulns", ids=[OV[0]], token=member)
check("is read from either side", [i["id"] for i in page["items"]] == [OV[0]], page)
st, out = patch("vulns", {"status": "closed"}, token=member, ids=[OV[0]])
check("and changed by a role on either side", out["changed"] == 1, out)

print("== held for validation ==")
quiet = V[40:44]
marked = {"title_contains": "waiting for a proof"}
for state, i in zip(("candidate", "validating", "awaiting_approval", "false_positive"), quiet,
                    strict=True):
    sql("UPDATE vulns SET validation_state = %s, title = 'Waiting for a proof' WHERE id = %s",
        state, i)
shown = V[44]
sql("UPDATE vulns SET validation_state = 'validated', title = 'Waiting for a proof' "
    "WHERE id = %s", shown)
held_poc = one("INSERT INTO pocs (target_id, vuln_id, title, status, held, language, created_at, "
               "updated_at) SELECT target_id, id, 'Unread proof', 'pending', true, 'bash', now(), "
               "now() FROM vulns WHERE id = %s RETURNING id", quiet[0])
st, page = read("vulns", ids=[*quiet, shown])
check("a held finding is missing by id, a validated one is not",
      [i["id"] for i in page["items"]] == [shown] and page["missing"] == quiet, page)
st, page = read("vulns", where=marked)
check("and is not found by condition", [i["id"] for i in page["items"]] == [shown], page)
everything, cursor = [], None
while True:
    page = read("vulns", limit=50, cursor=cursor)[1]
    everything += [i["id"] for i in page["items"]]
    cursor = page["next_cursor"]
    if not cursor:
        break
check("nor in a walk of them all", not set(quiet) & set(everything) and shown in everything)
st, page = read("pocs", ids=[held_poc])
check("nor is its proof", page["items"] == [] and page["missing"] == [held_poc]
      and "Unread proof" not in json.dumps(read("pocs")[1]), page)
st, out = patch("vulns", {"status": "closed"}, project="BULK", where=marked, dry_run=True)
check("a preview does not count them", out["matched"] == 1 and len(out["results"]) == 1, out)
st, out = patch("vulns", {"status": "found-by-bulk"}, ids=quiet)
check("and they cannot be changed", by_result(out) == {"missing": quiet} and one(
    "SELECT count(*) FROM vulns WHERE status = 'found-by-bulk'") == 0, out)
st, out = patch("pocs", {"notes": "x"}, ids=[held_poc])
check("nor can the proof", by_result(out) == {"missing": [held_poc]}, out)
sql("DELETE FROM pocs WHERE id = %s", held_poc)
sql("UPDATE vulns SET validation_state = NULL WHERE id = ANY(%s)", [*quiet, shown])

print("== in the trash ==")
gone_t, gone_v = T[60], V[61]
gone = {"targets": [gone_t], "vulns": [V[60], gone_v], "services": [S[60]]}
gone_host = one("SELECT host FROM targets WHERE id = %s", gone_t)
starter = call("/api/reports/packs/starters", token=admin)[1][0]
call("/api/reports/packs/import?project=BULK", "POST", starter, token=admin)
st, report = call("/api/reports?project=BULK", "POST",
                  {"title": "Example report", "target_ids": [T[62]], "vuln_ids": [V[62]]}, token=admin)
check("a report to delete", st in (200, 201), (st, report))
gone["reports"] = [report["id"]]
check("it reads before", len(read("reports", ids=gone["reports"])[1]["items"]) == 1)
sql("UPDATE reports SET archived_at = now() WHERE id = %s", report["id"])   # or it is refused
sts = [call(f"/api/targets/BULK/{gone_host}", "DELETE", token=admin)[0],
       call(f"/api/vulns/{gone_v}", "DELETE", token=admin)[0],
       call(f"/api/reports/{report['id']}?project=BULK", "DELETE", token=admin)[0]]
check("deleted into the trash", all(x in (200, 204) for x in sts) and one(
    "SELECT count(*) FROM trash_items WHERE state = 'trashed'") == 3, sts)
for kind, ids in gone.items():
    st, page = read(kind, ids=ids)
    check(f"{kind}: missing by id", page["items"] == [] and page["missing"] == sorted(ids), page)
    if kind != "reports":
        st, out = patch(kind, {"notes": "x"} if kind != "vulns" else {"status": "x"}, ids=ids)
        check(f"{kind}: cannot be changed", set(by_result(out)) == {"missing"}, out)
check("and no condition finds one", read("vulns", where={"host": gone_host})[1]["items"] == []
      and gone_t not in [i["id"] for i in read("targets", limit=1000)[1]["items"]])
V = [i for i in V if i not in gone["vulns"]]

print("== collateral ==")
aside = T[70]
sql("INSERT INTO discovered_assets (project_id, target_id, kind, value, value_hash, source, barred, "
    "times_seen, first_seen, last_seen, moved_at, created_at, updated_at) SELECT project_id, id, 'host', host, md5(host), 'dns', false, 1, now(), now(), now(), now(), now() FROM targets "
    "WHERE id = %s", aside)
name = {"host_contains": one("SELECT host FROM targets WHERE id = %s", aside)}
check("a target moved to Collateral Damage is not picked up by condition",
      read("targets", where=name)[1]["items"] == []
      and aside not in [i["id"] for i in read("targets", limit=1000)[1]["items"]]
      and patch("targets", {"os": "x"}, project="BULK", where=name)[1]["matched"] == 0)
check("but is there by id", len(read("targets", ids=[aside])[1]["items"]) == 1)
entry = next(i for v, i in scope.items() if v.startswith("*"))
st, out = patch("scope", {"included": True}, project="BULK", ids=[entry])
check("a scope edit that allows it brings it back, as the one-entry route does",
      out["changed"] == 1 and len(read("targets", where=name)[1]["items"]) == 1, out)

print("== nothing says that a hidden row exists ==")
sql("INSERT INTO pocs (target_id, title, status, held, language, created_at, updated_at) "
    "VALUES (%s, 'Hidden proof', 'pending', false, 'bash', now(), now())", OT[2])
hidden = {"targets": OT[2], "vulns": OV[2], "services": ids_of("services", "OTHER")[2],
          "pocs": one("SELECT id FROM pocs WHERE title = 'Hidden proof'"),
          "credentials": ids_of("credentials", "OTHER")[0]}
NOBODY = 999_999


def same(path, body, token=member):
    """The answers about a hidden row and about no row, with the id taken out."""
    said = []
    for i in (body["hidden"], NOBODY):
        st, out = call(path, "POST", {**body["send"], "ids": [i]}, token=token)
        said.append((st, json.dumps(out).replace(str(i), "ID")))
    return said[0] == said[1] and said[0][0] == 200, said


for kind, i in hidden.items():
    good, said = same("/api/bulk/delete", {"hidden": i, "send": {"kind": kind}})
    check(f"bulk delete, {kind}", good and "1 id(s) did not exist" in said[0][1], said)
    good, said = same("/api/bulk/patch", {"hidden": i, "send": {
        "kind": kind, "fields": {"status": "x"} if kind == "vulns" else {"notes": "x"}}})
    check(f"bulk change, {kind}", good, said)
good, said = same("/api/vulns/triage", {"hidden": hidden["vulns"], "send": {
    "triage": "needs_investigating"}})
check("triage", good, said)
for kind, word in (("targets", "target"), ("vulns", "vuln"), ("services", "service")):
    for path in ("/api/tags", "/api/tags/remove"):
        good, said = same(f"{path}?project=BULK", {"hidden": hidden[kind], "send": {
            "type": word, "tags": ["x"]}})
        check(f"{path}, {word}", good, said)
check("and they are all still there", all(one(
    f"SELECT count(*) FROM {k} WHERE id = %s", i) == 1 for k, i in hidden.items()))
st, out = call("/api/bulk/delete", "POST",
               {"kind": "services", "ids": [S[90], S[90], hidden["services"], 2**40]}, token=member)
check("one of theirs still goes, and each id counts once", st == 200 and out["changed"] == 1
      and out["errors"] == ["2 id(s) did not exist"], out)
st, out = call("/api/bulk/delete", "POST", {"kind": "vulns", "ids": [V[90]]}, token=viewer)
check("a row they can see is refused, with their role", out["changed"] == 0
      and "you have readonly" in out["errors"][0], out)
st, out = call("/api/bulk/delete", "POST", {"kind": "vulns", "ids": [OV[0]]}, token=member)
check("so is one on a host shared with them", out["changed"] == 0
      and "another project holds this" in out["errors"][0], out)

print("== triage by id ==")
false_positives = one("SELECT count(*) FROM vulns WHERE triage = 'false_positive' "
                      "AND id = ANY(%s)", V)
st, out = call("/api/vulns/triage", "POST",
               {"ids": [*V, OV[1], 999999], "triage": "needs_investigating"}, token=member)
check("many findings, each refused one named", st == 200
      and set(out["refused"]) == {OV[1], 999999} and out["changed"] == false_positives > 0, out)
check("too many ids are refused, not dropped",
      call("/api/vulns/triage", "POST", {"ids": list(range(1, 5002)),
                                         "triage": "needs_investigating"}, token=member)[0] == 422)

print("== releasing tasks ==")
ghost = call("/api/ghosts?project=BULK", "POST", {"name": "scan-1"}, token=admin)[1]["agent"]["id"]


def task(kind, status, agent, code="BULK"):
    return one("INSERT INTO agent_tasks (project_id, agent_id, kind, args, status, attempts, "
               "created_at, updated_at) SELECT id, %s, %s, '{}', %s, 0, now(), now() "
               "FROM projects WHERE code = %s RETURNING id", agent, kind, status, code)


held, pooled, run = task("nmap", "queued", ghost), task("nmap", "queued", None), task(
    "nmap", "done", ghost)
far = task("nmap", "queued", None, "OTHER")
check("a viewer may not", call("/api/ghosts/tasks/unpin?project=BULK", "POST", {"ids": [held]},
                               token=viewer)[0] == 403)
st, out = call("/api/ghosts/tasks/unpin?project=BULK", "POST",
               {"ids": [held, pooled, run, far]}, token=member)
check("each task on its own", st == 200 and out["unpinned"] == 1
      and [r["result"] for r in out["results"]] == ["unpinned", "already in the pool", "refused",
                                                   "missing"], out)
check("the one-task route still works", call(
    f"/api/ghosts/tasks/{task('nmap', 'queued', ghost)}/unpin?project=BULK", "POST",
    token=member)[1]["unpinned"] is True)

print("== the tools ==")
key = call("/api/auth/keys?name=mcp", "POST", token=admin)[1]["key"]


def tool(name, **args):
    return call("/api/tools/run", "POST", {"tool": name, "project": "BULK", "args": args},
                token=key)[1]


out = tool("get_records", kind="vulns", ids=[V[0], OV[2]])
check("get_records", [i["id"] for i in out["items"]] == [V[0]] and out["missing"] == [OV[2]], out)
out = tool("get_records", kind="credentials")
check("get_records gives no credential value", out["items"] and SECRET not in json.dumps(out), out)
out = tool("update_findings", ids=V[:51], status="closed")
check("at most 50 ids", "at most 50" in str(out.get("error")), out)
out = tool("update_findings", where_severity="low", status="closed", dry_run=True)
check("at most 50 by condition", "at most 50" in str(out.get("error")), out)
where = {"where_host_contains": "h001", "status": "closed"}
out = tool("update_findings", **where, dry_run=True)
check("a dry run waits for nobody", out.get("ok") and out["result"]["matched"] == 10
      and not out.get("approval_required"), out)
out = tool("update_findings", **where)
check("without the count it ends before anybody is asked",
      "confirm_count=10" in str(out.get("error")) and "approval_id" not in out, out)
out = tool("update_findings", **where, confirm_count=10)
check("the change waits for a person", out.get("approval_required") is True, out)
shown = one("SELECT preview FROM approvals WHERE id = %s", out["approval_id"])
check("who is shown what would change", "of 10 finding(s)" in shown and "Example issue" in shown,
      shown)
check("and it has not happened", tool("update_findings", **where, dry_run=True)[
    "result"]["changed"] > 0)
call(f"/api/approvals/{out['approval_id']}/decide?project=BULK", "POST",
     {"decision": "approve"}, token=admin)
out = tool("update_findings", **where, confirm_count=10)
check("once approved it runs", out.get("ok") and out["result"]["changed"] > 0, out)
out = tool("update_targets", where_host_contains="h001", os="Example OS", confirm_count=3)
check("so does a wrong one", "confirm_count=10" in str(out.get("error"))
      and "approval_id" not in out, out)
check("nothing to change is said", "something to change" in str(tool("update_targets", ids=T[:1])))
check("nor is no row", "needs ids" in str(tool("update_targets", os="x")))
check("another project's row is not here",
      "no such finding here" in str(tool("update_findings", ids=[OV[1]], status="x")))
out = tool("update_findings", ids=[V[30]], remediation="Upgrade it", dry_run=False)
check("one row does not wait", out.get("ok") and out["result"]["changed"] == 1, out)
out = tool("update_findings", ids=[V[30]], status="closed", dry_run=False)
check("unless edit_finding would: closing one does",
      out.get("approval_required") is True, out)

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
