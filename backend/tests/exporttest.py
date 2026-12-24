"""Table exports: PDF, and CSV or PDF by email with the outsider warning."""
import email
import os
import socketserver
import threading

import httpx

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8011")
PORT = int(os.environ.get("ODDJOB_TEST_SMTP_PORT", "8026"))
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)
INBOX: list[bytes] = []


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


class Sink(socketserver.StreamRequestHandler):
    def handle(self):
        def say(s):
            self.wfile.write((s + "\r\n").encode())

        say("220 test")
        data = None
        for line in self.rfile:
            if data is not None:
                if line == b".\r\n":
                    INBOX.append(b"".join(data))
                    data = None
                    say("250 OK")
                else:
                    data.append(line[1:] if line.startswith(b"..") else line)
                continue
            word = line[:4].upper()
            if word == b"DATA":
                data = []
                say("354 go")
            elif word == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 OK")


socketserver.ThreadingTCPServer.allow_reuse_address = True
sink = socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Sink)
threading.Thread(target=sink.serve_forever, daemon=True).start()


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


PASSWORD = "export-test-password"
admin = call("/api/auth/setup", "POST", {"username": "root", "password": PASSWORD}
             ).json()["access_token"]
tokens = {}
for name in ("writer", "reader", "outsider"):
    call("/api/users", "POST", {"username": name, "password": PASSWORD,
                                "email": f"{name}@acme.example"}, admin)
    tokens[name] = call("/api/auth/login", "POST", {
        "username": name, "password": PASSWORD}).json()["access_token"]
call("/api/projects", "POST", {"code": "ACME", "name": "ACME", "members": [
    {"username": "writer", "role": "user"}, {"username": "reader", "role": "readonly"}]}, admin)

TABLE = {"title": "vulns", "columns": ["Host", "Title"],
         "rows": [["a.acme.example", "=HYPERLINK(1) <b> & é"], ["b.acme.example", "x" * 5000]]}
send = {**TABLE, "project": "ACME", "format": "csv", "to": "reader@acme.example"}

r = call("/api/exports/pdf", "POST", TABLE, tokens["reader"])
check("a PDF is rendered", r.status_code == 200 and r.content.startswith(b"%PDF"), r.text[:200])
check("signed out gets nothing", call("/api/exports/pdf", "POST", TABLE).status_code == 401)

got = {u["email"] for u in call("/api/exports/recipients?project=ACME",
                                token=tokens["writer"]).json()["items"]}
check("recipients are the project's people",
      {"writer@acme.example", "reader@acme.example"} <= got and "outsider@acme.example" not in got,
      str(got))
check("an outsider cannot list them", call("/api/exports/recipients?project=ACME",
      token=tokens["outsider"]).status_code == 404)

r = call("/api/exports/email", "POST", send, tokens["writer"])
check("before SMTP is set up it says so", r.status_code == 503, r.text[:200])
draft = {"smtp.host": "127.0.0.1", "smtp.port": PORT, "smtp.security": "none",
         "smtp.from_address": "noreply@acme.example"}
tok = call("/api/settings/test/smtp", "POST", {"values": draft, "to": "a@acme.example"},
           admin).json().get("token")
call("/api/settings", "PATCH", {"values": draft, "test_tokens": {"smtp": tok}}, admin)

check("readonly cannot send", call("/api/exports/email", "POST", send,
      tokens["reader"]).status_code == 403)
check("two addresses in one field are refused", call("/api/exports/email", "POST",
      {**send, "to": "a@acme.example,b@acme.example"}, tokens["writer"]).status_code == 422)

before = len(INBOX)
r = call("/api/exports/email", "POST", send, tokens["writer"])
check("a member is sent to at once", r.status_code == 200 and not r.json()["external"], r.text[:200])
msg = email.message_from_bytes(INBOX[-1])
files = {p.get_filename(): p.get_payload(decode=True) for p in msg.walk() if p.get_filename()}
check("the CSV is attached and formulas are defused",
      len(INBOX) == before + 1 and b"\"'=HYPERLINK(1)" in files.get("vulns.csv", b""), str(files)[:200])

stranger = {**send, "to": "someone@elsewhere.example", "format": "pdf"}
before = len(INBOX)
r = call("/api/exports/email", "POST", stranger, tokens["writer"])
check("an outside address is warned about, not sent",
      r.status_code == 409 and len(INBOX) == before, r.text[:200])
r = call("/api/exports/email", "POST", {**stranger, "confirm_external": True}, tokens["writer"])
msg = email.message_from_bytes(INBOX[-1])
check("confirmed, it is sent as a PDF", r.status_code == 200 and r.json()["external"]
      and any(p.get_content_type() == "application/pdf" for p in msg.walk()), r.text[:200])
log = call("/audit/log?action=export.email&limit=100", token=admin).text
check("sends are audited with the outsider marked", "not a project member" in log, log[:300])

r = call("/api/exports/pdf", "POST", token=admin, body={
    "title": "tall", "columns": ["a\n" * 200, "b"], "rows": [["x\n" * 200, "y\n" * 2000]]})
check("a cell of many short lines still fits a page", r.status_code == 200, r.text[:200])

r = call("/api/exports/pdf", "POST", token=admin, body={
    "title": "other scripts", "columns": ["\u9805\u76ee"], "rows": [["\u8106\u5f31\u6027 \u0423\u044f\u0437 \ucde8\uc57d <b>"]]})
check("text Helvetica lacks gets a font that has it",
      r.status_code == 200 and b"STSong" in r.content and b"HYSMyeongJo" in r.content, r.text[:200])
r = call("/api/exports/pdf", "POST", token=admin, body={
    "title": "huge", "columns": ["a"], "rows": [["x" * 20000]] * 1800})
check("an oversized body is refused unread", r.status_code == 413, r.text[:200])

r = call("/api/exports/email", "POST", token=admin, body={**send, "site_wide": True})
check("a member of the project is outside a site-wide log", r.status_code == 409, r.text[:200])
r = call("/api/exports/email", "POST", token=tokens["writer"], body={**send, "site_wide": True})
check("only a site admin can send one", r.status_code == 403, r.text[:200])

sink.shutdown()
print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
