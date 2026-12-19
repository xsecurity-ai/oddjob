"""Response headers of captured exchanges: read one, search the estate (#431).

Part 1 is `app/webheaders.py` as pure functions: the head parser, the
redaction, what is copied into the search table. Part 2 drives a server:
an httpx import, the fingerprint sweep that indexes the headers, the
per-exchange route, the estate search (present, value substring, absent),
its refusals and its ACL.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import json  # noqa: E402
import os  # noqa: E402

import httpx  # noqa: E402

from app import webheaders as W  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8014")
ok = fail = 0


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


NTLM = ("HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-IIS/10.0\r\n"
        "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\n"
        "Date: Thu, 01 Jan 2026 00:00:00 GMT\r\nContent-Length: 0\r\n"
        "Set-Cookie: ASPSESSIONID=SECRETVALUE123; path=/; HttpOnly\r\n\r\n")
HSTS = ("HTTP/1.1 200 OK\r\nServer: nginx\r\n"
        "Strict-Transport-Security: max-age=31536000\r\n"
        "X-Folded: one\r\n  two\r\nContent-Type: text/html\r\n\r\n"
        "<html><title>ok</title>Not-A-Header: in the body</html>")
REQ = ("GET /owa/ HTTP/1.1\r\nHost: mail.acme.example\r\n"
       "Authorization: Bearer abcdefghijkl\r\nCookie: sid=s3cr3t; theme=dark\r\n"
       "User-Agent: test\r\n\r\n")

print("\n--- parsing ---")
start, hs = W.split_head(NTLM)
check("status line", start == "HTTP/1.1 401 Unauthorized", start)
check("repeated headers are both kept",
      [v for n, v in hs if n == "WWW-Authenticate"] == ["Negotiate", "NTLM"], hs)
_, hs2 = W.split_head(HSTS)
check("obs-fold continuation is joined", ("X-Folded", "one two") in hs2, hs2)
check("the body is not read as headers", all(n != "Not-A-Header" for n, _ in hs2), hs2)
check("no response, no head", W.split_head(None) is None and W.split_head("") is None)
body_only = W.exchange_headers(None, "<html>just a body</html>")
check("a body without a status line has NO recorded headers (null, not [])",
      body_only["response_headers"] is None and body_only["status_line"] is None, body_only)

print("\n--- redaction ---")
ex = W.exchange_headers(REQ, NTLM)
req = {h["name"]: h["value"] for h in ex["request_headers"]}
check("Authorization keeps its scheme, loses its secret",
      req["Authorization"] == "Bearer <redacted 12 chars>", req)
check("Cookie keeps names, loses values",
      req["Cookie"] == "sid=<redacted 6 chars>; theme=<redacted 4 chars>", req)
check("an ordinary request header is untouched", req["User-Agent"] == "test")
check("request line", ex["request_line"] == "GET /owa/ HTTP/1.1", ex["request_line"])
sc = next(h["value"] for h in ex["response_headers"] if h["name"] == "Set-Cookie")
check("Set-Cookie keeps name and flags, loses the value",
      sc == "ASPSESSIONID=<redacted 14 chars>; path=/; HttpOnly"
      and "SECRETVALUE123" not in json.dumps(ex), sc)

print("\n--- what is indexed ---")
rows = W.index_rows(7, 3, NTLM)
names = [r["name"] for r in rows]
check("names lowercased, noise skipped",
      names == ["server", "www-authenticate", "www-authenticate", "set-cookie"], names)
check("indexed Set-Cookie is redacted too",
      all("SECRETVALUE123" not in r["value"] for r in rows), rows)
check("carries the exchange and target", all(r["web_address_id"] == 7
      and r["target_id"] == 3 for r in rows))
check("a body-only response indexes nothing", W.index_rows(1, 1, "<html/>") == [])
check("value cap", len(W.index_rows(1, 1, "HTTP/1.1 200 OK\r\nX-Big: "
                                    + "a" * 9000 + "\r\n\r\n")[0]["value"]) == W.VALUE_CAP)

# =====================================================================
# Part 2 -- a server.
# =====================================================================
client = httpx.Client(base_url=BASE, timeout=60)


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


print("\n--- server, users, projects ---")
admin = call("/api/auth/setup", "POST", {"username": "root", "password": "headers-pass-1"}
             ).json()["access_token"]
for name in ("writer", "outsider"):
    call("/api/users", "POST", {"username": name, "password": "headers-pass-1"}, admin)
tok = {n: call("/api/auth/login", "POST", {"username": n, "password": "headers-pass-1"}
               ).json()["access_token"] for n in ("writer", "outsider")}
for code in ("ACME", "FALCON"):
    call("/api/projects", "POST", {"code": code, "name": code, "members": [
        {"username": "writer", "role": "user"}] if code == "ACME" else []}, admin)


def line(host, path, response, request=None, status=None):
    return json.dumps({
        "url": f"https://{host}{path}", "input": host, "host": host, "port": "443",
        "scheme": "https", "status_code": status or int(response.split(" ")[1]),
        "method": "GET",
        "request": request or f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n",
        "response": response})


content = "\n".join([line("mail.acme.example", "/owa/", NTLM, REQ),
                     line("www.acme.example", "/", HSTS),
                     line("bare.acme.example", "/", "<html>body only</html>", status=200)])
r = call("/api/scans/import?project=ACME", "POST",
         {"content": content, "format": "httpx", "mode": "open"}, admin)
check("httpx exchanges imported", r.status_code == 200, r.text[:300])
r = call("/api/scans/import?project=FALCON", "POST",
         {"content": line("other.falcon.example", "/", NTLM), "format": "httpx",
          "mode": "open"}, admin)
check("a second engagement has an NTLM host too", r.status_code == 200, r.text[:300])


def search(q, token=admin):
    return call(f"/api/web/headers/search?{q}", token=token)


before = search("project=ACME&name=WWW-Authenticate").json()
check("before the sweep: nothing indexed, and it SAYS so",
      before["total"] == 0 and before["unindexed"] >= 3 and "note" in before, before)

run = call("/api/software/fingerprints/run?project=ACME&dry_run=false", "POST",
           token=tok["writer"]).json()
check("the sweep indexes the headers", run.get("headers_indexed", 0) >= 3, run)

found = search("project=ACME&name=www-authenticate&value=ntlm").json()
check("NTLM found, case-insensitively, on the right host",
      found["total"] == 1 and found["items"][0]["host"] == "mail.acme.example"
      and found["items"][0]["value"] == "NTLM" and found["unindexed"] == 0, found)
check("...per-host summary", found["hosts"] == [{"host": "mail.acme.example",
                                                   "exchanges": 1}], found["hosts"])
check("...never another engagement's host",
      all(i["host"].endswith("acme.example") for i in found["items"]))
both = search("project=ACME&name=WWW-Authenticate").json()
check("name only: both challenges", both["total"] == 2, both)
anyname = search("project=ACME&value=nginx").json()
check("value only, any header", anyname["total"] == 1
      and anyname["items"][0]["header"] == "server", anyname)
literal = search("project=ACME&value=%25").json()
check("a % in the value is literal, not a wildcard", literal["total"] == 0, literal)
missing = search("project=ACME&name=Strict-Transport-Security&absent=true").json()
hosts = {i["host"] for i in missing["items"]}
check("absent: the host without HSTS, not the one with it",
      "mail.acme.example" in hosts and "www.acme.example" not in hosts, missing)
check("...and not the body-only exchange (no head is not evidence)",
      "bare.acme.example" not in hosts, hosts)

r = search("project=ACME&name=Date")
check("an unindexed name is refused, not answered 'absent'", r.status_code == 422
      and "not indexed" in r.text, r.text)
check("absent needs a name", search("project=ACME&absent=true").status_code == 422)
check("nothing to search for is refused", search("project=ACME").status_code == 422)

print("\n--- ACL ---")
check("an outsider cannot search ACME",
      search("project=ACME&name=Server", tok["outsider"]).status_code == 404)
pre = search("name=www-authenticate&value=NTLM").json()
check("FALCON not swept yet: its exchange is counted as unindexed",
      pre["unindexed"] == 1 and "note" in pre, pre)
call("/api/software/fingerprints/run?project=FALCON&dry_run=false", "POST", token=admin)
everything = search("name=www-authenticate&value=NTLM").json()
check("admin across every project sees both engagements",
      {i["host"] for i in everything["items"]}
      == {"mail.acme.example", "other.falcon.example"}, everything)
mine = search("name=www-authenticate&value=NTLM", tok["writer"]).json()
check("a member across all projects sees only their engagement",
      {i["host"] for i in mine["items"]} == {"mail.acme.example"}, mine)
none = search("name=server", tok["outsider"]).json()
check("an outsider across all projects sees nothing", none["total"] == 0, none)

print("\n--- one exchange ---")
wid = found["items"][0]["web_id"]
r = call(f"/api/web/{wid}/headers", token=tok["writer"])
h = r.json()
check("per-exchange headers", r.status_code == 200
      and h["status_line"] == "HTTP/1.1 401 Unauthorized"
      and {"name": "Date", "value": "Thu, 01 Jan 2026 00:00:00 GMT"}
      in h["response_headers"], h)
check("...request headers redacted", any(
    x["name"] == "Authorization" and x["value"] == "Bearer <redacted 12 chars>"
    for x in h["request_headers"]) and "s3cr3t" not in r.text, h["request_headers"])
check("an outsider gets 404", call(f"/api/web/{wid}/headers",
                                   token=tok["outsider"]).status_code == 404)
check("a missing exchange is 404", call("/api/web/999999/headers",
                                        token=admin).status_code == 404)

print("\n--- re-indexing is idempotent ---")
again = call("/api/software/fingerprints/run?project=ACME&dry_run=false", "POST",
             token=tok["writer"]).json()
after = search("project=ACME&name=www-authenticate").json()
check("a second sweep does not duplicate header rows", after["total"] == 2, (again, after))

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
