"""Source code repositories (app/repos/).

Everything is local: a real `git http-backend` behind TLS on loopback, and
repositories built here, most of them hostile. What is asserted:

  authorisation   a shared host is never "in scope", an API key cannot
                  confirm, and another project's repository does not exist
  addresses       what may be named, and what this server may connect to
  the copy        links, submodules, hooks, traversal and bombs leave
                  nothing on disk that was not a plain file inside it
  the credential  in no URL, row, log, argument list or answer
  results         findings with file, line and commit, once each, and a
                  verdict flagged when the code under it changed
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
import ssl
import stat
import subprocess
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None, ghost=None, raw=None, ctype=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if raw is not None:
        r.data = raw
        r.add_header("Content-Type", ctype)
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if ghost:
        r.add_header("X-Ghost-Key", ghost)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            data = x.read()
            return x.status, (json.loads(data) if data else None)
    except urllib.error.HTTPError as e:
        data = e.read()
        try:
            return e.code, json.loads(data)
        except ValueError:
            return e.code, data[:300].decode("utf-8", "replace")


def upload(project, data, name="src", token=None, **form):
    edge = "----oddjobtest"
    parts = []
    for k, v in {"name": name, "confirm_authorized": "true", **form}.items():
        parts.append(f'--{edge}\r\nContent-Disposition: form-data; name="{k}"'
                     f"\r\n\r\n{v}\r\n".encode())
    parts.append(f'--{edge}\r\nContent-Disposition: form-data; name="file"; '
                 f'filename="a.zip"\r\nContent-Type: application/octet-stream'
                 f"\r\n\r\n".encode() + data + b"\r\n")
    parts.append(f"--{edge}--\r\n".encode())
    return call(f"/api/repositories/upload?project={project}", "POST", token=token,
                raw=b"".join(parts), ctype=f"multipart/form-data; boundary={edge}")


from dulwich.objects import Blob, Commit, Tag, Tree  # noqa: E402
from dulwich.repo import Repo  # noqa: E402
from sqlalchemy import select, text  # noqa: E402

from app import assetscan, assetwork  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    AgentTask,
    AuditEvent,
    Project,
    Repository,
    RepositoryPull,
    Vuln,
)
from app.repos import codemap, guard, paths, scans, service, urls  # noqa: E402
from app.repos import work as repo_work  # noqa: E402

TMP = _pathlib.Path(tempfile.mkdtemp(prefix="oddjob-repotest-"))
#: Not shaped like a real token, and unique enough to grep for.
TOKEN = "not-a-real-token-4471-for-tests"
F, X, L, SUB, D = 0o100644, 0o100755, 0o120000, 0o160000, 0o040000


# ------------------------------------------------------------ synthetic git
def tree(store, spec):
    """{name: bytes | (mode, bytes) | dict} -> tree id. Names are not checked."""
    t = Tree()
    for name, v in spec.items():
        n = name if isinstance(name, bytes) else name.encode()
        if isinstance(v, dict):
            t[n] = (D, tree(store, v))
        elif isinstance(v, tuple) and v[0] == SUB:
            t[n] = (SUB, v[1])
        else:
            mode, data = v if isinstance(v, tuple) else (F, v)
            b = Blob.from_string(data)
            store.add_object(b)
            t[n] = (mode, b.id)
    store.add_object(t)
    return t.id


def build(name, *specs, branch=b"main"):
    where = TMP / "git" / name
    where.mkdir(parents=True)
    r = Repo.init_bare(str(where))
    parent = None
    ids = []
    for i, spec in enumerate(specs):
        c = Commit()
        c.tree = spec if isinstance(spec, bytes) else tree(r.object_store, spec)
        c.parents = [parent] if parent else []
        c.author = c.committer = b"Test <test@acme.example>"
        c.author_time = c.commit_time = 1_700_000_000 + i
        c.author_timezone = c.commit_timezone = 0
        c.message = b"synthetic"
        r.object_store.add_object(c)
        parent = c.id
        ids.append(c.id.decode())
        r.refs[b"refs/heads/" + branch] = c.id
    r.refs.set_symbolic_ref(b"HEAD", b"refs/heads/" + branch)
    return r, ids


SEEN: list[tuple[str, str]] = []


class GitServer(BaseHTTPRequestHandler):
    """git http-backend over TLS. `/private/` wants the token."""
    protocol_version = "HTTP/1.1"

    def handle(self):
        with contextlib.suppress(OSError):
            super().handle()

    def log_message(self, *a):
        pass

    def _go(self):
        path, _, query = self.path.partition("?")
        SEEN.append((self.path, self.headers.get("Authorization") or ""))
        n = int(self.headers.get("Content-Length") or 0)
        if self.headers.get("Transfer-Encoding") == "chunked":
            body = b""
            while size := int(self.rfile.readline(), 16):
                body += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
        else:
            body = self.rfile.read(n)
        if path.startswith("/redir-"):
            where, rest = path[1:].split("/", 1)
            to = {"redir-meta": "https://169.254.169.254/", "redir-http":
                  "http://127.0.0.1/", "redir-loop": f"https://127.0.0.1:{PORT}/redir-loop/",
                  "redir-other": f"https://localhost:{PORT}/"}[where]
            return self._say(302, b"", Location=to + rest + "?" + query)
        if path.startswith("/private/") and self.headers.get("Authorization") != \
                "Basic " + base64.b64encode(f"git:{TOKEN}".encode()).decode():
            return self._say(401, b"no", **{"WWW-Authenticate": "Basic"})
        env = {"PATH": os.environ["PATH"], "GIT_PROJECT_ROOT": str(TMP / "git"),
               "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path.replace("/private/", "/", 1),
               "QUERY_STRING": query, "REQUEST_METHOD": self.command,
               "CONTENT_TYPE": self.headers.get("Content-Type") or "",
               "CONTENT_LENGTH": str(len(body)), "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
               "GIT_CONFIG_VALUE_0": "*",
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding") or "",
               "GIT_PROTOCOL": self.headers.get("Git-Protocol") or ""}
        out = subprocess.run(["git", "http-backend"], input=body, env=env,
                             capture_output=True, check=False).stdout
        head, _, data = out.partition(b"\r\n\r\n")
        h = dict(x.split(": ", 1) for x in head.decode().split("\r\n") if ": " in x)
        self._say(int(h.pop("Status", "200").split()[0]), data, **h)

    def _say(self, status, data, **h):
        self.send_response(status)
        for k, v in h.items():
            self.send_header(k, v.replace("\r", "").replace("\n", ""))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-keyout", TMP / "key.pem", "-out", TMP / "ca.pem", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
               check=True, capture_output=True)
_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
_ctx.load_cert_chain(TMP / "ca.pem", TMP / "key.pem")
_srv = ThreadingHTTPServer(("127.0.0.1", 0), GitServer)
_srv.socket = _ctx.wrap_socket(_srv.socket, server_side=True)
PORT = _srv.server_address[1]
threading.Thread(target=_srv.serve_forever, daemon=True).start()
GIT = f"https://127.0.0.1:{PORT}"
os.environ["SSL_CERT_FILE"] = str(TMP / "ca.pem")


def drain():
    """Run the worker here, against the suite's database, until it is idle."""
    async def go():
        while await repo_work.Worker().tick():
            pass
    asyncio.run(go())


def row(model, **by):
    async def go():
        async with SessionLocal() as s:
            q = select(model)
            for k, v in by.items():
                q = q.where(getattr(model, k) == v)
            return (await s.execute(q.order_by(model.id.desc()))).scalars().first()
    return asyncio.run(go())


print("\n--- what an address may be ---")
for bad in ("file:///etc/passwd", "ext::sh -c id", "git://git.acme.example/a/b",
            "http://git.acme.example/a/b", "--upload-pack=x", "/etc/passwd",
            "https://user:pw@git.acme.example/a/b", f"https://{TOKEN}@github.com/a/b",
            "https://git.acme.example/a/../../b", "https://git.acme.example/",
            "https://git.acme.example/a b", "https://git.acme.example/a%0ab",
            "fd::17/x", "https://github.com/onlyowner", "ssh://a:b@git.acme.example/x/y"):
    try:
        urls.parse(bad)
        check(f"refused: {bad[:30]}", False)
    except urls.BadLocation as e:
        check(f"refused, without repeating it: {bad[:24]!r}",
              TOKEN not in str(e) and "pw@" not in str(e))
a = urls.parse("https://github.com/Acme/App.git")
check("ssh, https and a copied page are one repository", len({x.key for x in (
    a, urls.parse("git@github.com:acme/app"), urls.parse("https://github.com/acme/app/tree/main/src"),
    urls.parse("ssh://git@github.com/acme/app.git"))}) == 1)
check("azure's three spellings are one repository", len({urls.parse(u).key for u in (
    "https://dev.azure.com/acme/proj/_git/app", "https://acme.visualstudio.com/proj/_git/app",
    "git@ssh.dev.azure.com:v3/acme/proj/app")}) == 1)
check("gitlab subgroups are kept", urls.parse(
    "https://gitlab.com/g/sub/app/-/tree/main").label == "g/sub/app")
check("links go to the line at the commit", urls.web_link(
    "github", a.url, "a" * 40, "src/a b.py", 7)
    == f"https://github.com/Acme/App/blob/{'a' * 40}/src/a%20b.py#L7")
for bad in ("-x", "a..b", "x.lock", "a@{1}", "a b"):
    with contextlib.suppress(urls.BadLocation):
        urls.check_ref(bad)
        check(f"ref refused {bad}", False)
check("exposed .git is read out of a finding", urls.exposed_git(
    None, "matched https://www.acme.example/app/.git/config here")
    == "https://www.acme.example/app/.git")
check("...and a repository address is not one", urls.exposed_git(
    "https://github.com/acme/app.git", "https://x.acme.example/.github/x") is None)

print("\n--- where this server may connect ---")
with mock.patch.dict(os.environ, {"ODDJOB_ALLOW_LOOPBACK_TARGETS": "0"}):
    for ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "192.168.1.1",
               "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe",
               "2002:7f00:1::", "0.0.0.0", "224.0.0.1"):
        fam = 10 if ":" in ip else 2
        with mock.patch("socket.getaddrinfo", return_value=[(fam, 1, 6, "", (ip, 443))]):
            try:
                guard.resolve("git.acme.example", 443)
                check(f"{ip} refused", False)
            except guard.Blocked:
                check(f"{ip} refused", True)
    two = [(2, 1, 6, "", ("8.8.8.8", 443)), (2, 1, 6, "", ("10.0.0.5", 443))]
    with mock.patch("socket.getaddrinfo", return_value=two):
        try:
            guard.resolve("git.acme.example", 443)
            check("one public and one private address refused", False)
        except guard.Blocked:
            check("one public and one private address refused", True)

print("\n--- who may add what ---")
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
for code in ("RP", "RQ"):
    call("/api/projects", "POST", {"code": code, "name": code}, token=admin)
call("/api/projects/RP/scope", "POST", {"lines": ["127.0.0.1", "github.com", "git.acme.example",
                                                  "*.acme.example"]}, token=admin)
for u, role, proj in (("reader", "readonly", "RP"), ("other", "user", "RQ")):
    call("/api/users", "POST", {"username": u, "password": f"{u}-password-1"}, token=admin)
    call(f"/api/projects/{proj}/acl", "POST", {"username": u, "role": role}, token=admin)
login = {u: call("/api/auth/login", "POST", {"username": u, "password": f"{u}-password-1"}
                 )[1]["access_token"] for u in ("reader", "other")}
st, k = call("/api/auth/keys?name=mcp", "POST", token=admin)
KEY = (k or {}).get("key")
check("an API key was minted for the test", bool(KEY), (st, list(k or {})))

RP = "/api/repositories?project=RP"
st, d = call("/api/repositories/check?project=RP", "POST",
             {"url": "https://github.com/someone/else"}, token=admin)
check("a shared host is not in scope even when it is on the list",
      st == 200 and d["in_scope"] is False and d["confirmable"] is True, (st, d))
st, gh = call(RP, "POST", {"url": "https://github.com/someone/else"}, token=admin)
check("it can be recorded unconfirmed", st == 201 and gh["authorized_at"] is None, st)
st, d = call(f"/api/repositories/{gh['id']}/pull", "POST", {}, token=admin)
check("...and is not pulled", st == 403 and "confirm" in json.dumps(d), (st, d))
st, d = call(f"/api/repositories/{gh['id']}/authorize", "POST", {}, token=KEY)
check("an API key cannot confirm", st == 403, (st, d))
st, d = call(RP, "POST", {"url": "https://github.com/a/keyed", "confirm_authorized": True}, token=KEY)
check("...nor while adding", st == 403, (st, d))
st, d = call(f"/api/repositories/{gh['id']}/authorize", "POST", {}, token=admin)
check("a person can, and is recorded", st == 200 and d["authorized_by"] == "root"
      and d["authorized_basis"] == "confirmed", (st, d))
ev = row(AuditEvent, action="repository.authorize")
check("...in the audit log too", ev is not None and "root confirmed" in ev.detail)
st, d = call(RP, "POST", {"url": "git@github.com:Someone/Else.git"}, token=admin)
check("the same repository twice is refused", st == 409, (st, d))
st, d = call(RP, "POST", {"url": f"https://x:{TOKEN}@github.com/a/b"}, token=admin)
check("a token in the address is refused and not repeated",
      st == 422 and TOKEN not in json.dumps(d), st)
st, d = call(RP, "POST", {"url": "https://github.com/a/b", "credential": TOKEN}, token=admin)
check("a token in the wrong field is not echoed", st == 422 and TOKEN not in json.dumps(d), (st, d))
call("/api/projects/RP/scope", "POST", {"lines": ["barred.acme.example"], "included": False}, token=admin)
st, d = call(RP, "POST", {"url": "https://barred.acme.example/a/b", "confirm_authorized": True},
             token=admin)
check("the out-of-scope list wins over a confirmation", st == 403, (st, d))

print("\n--- other people's projects ---")
for m, p, b in (("GET", "", None), ("PATCH", "", {"notes": "x"}), ("DELETE", "?confirm=else", None),
                ("POST", "/pull", {}), ("POST", "/scan", {"tools": ["semgrep"]}),
                ("GET", "/files", None), ("GET", "/file?path=a", None), ("GET", "/search?q=ab", None),
                ("GET", "/leads", None), ("GET", "/dependencies", None), ("GET", "/findings", None),
                ("POST", "/authorize", {}), ("POST", "/links", {"target_id": 1})):
    st, _ = call(f"/api/repositories/{gh['id']}{p}", m, b, token=login["other"])
    check(f"{m} {p.split('?')[0] or '/'} answers 404 outside the project", st == 404, st)
st, _ = call(RP, token=login["other"])
check("and the list does too", st == 404, st)
st, _ = call(f"/api/repositories/{gh['id']}", token=login["reader"])
check("a reader sees the record", st == 200, st)
st, _ = call(f"/api/repositories/{gh['id']}/files", token=login["reader"])
check("...and not the source", st == 403, st)
st, _ = call(f"/api/repositories/{gh['id']}/pull", "POST", {}, token=login["reader"])
check("...and cannot pull", st == 403, st)

print("\n--- a pull by this server ---")
V1 = {"README.md": b"# app\n", "src": {"app.py": b"import os\n\n@app.get('/api/users')\ndef u():\n"
                                                 b"    return eval(x)\n",
                                       "old.py": b"KEY = 'removed-later'\n"},
      "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
          "": {}, "node_modules/left-pad": {"version": "1.0.0"}}}).encode()}
V2 = {**V1, "src": {"app.py": V1["src"]["app.py"], "api.js":
                    b"app.post('/login', h)\nfetch('https://api.acme.example:8443/v1')\n"}}
repo_a, ids = build("team/app", V1, V2)
st, r = call(RP, "POST", {"url": f"{GIT}/private/team/app", "access": "client_provided",
                          "credential": {"kind": "token", "secret": TOKEN}}, token=admin)
check("a host on the scope list needs no confirmation",
      st == 201 and r["authorized_basis"] == "scope", (st, r))
RID = r["id"]
check("the answer says there is a token and not what it is",
      r["credential"] == "token" and TOKEN not in json.dumps(r))
st, p = call(f"/api/repositories/{RID}/pull", "POST", {"then_scan": []}, token=admin)
check("queued, and says who will fetch it", st == 202 and p["source"] == "Oddjob server", (st, p))
st, d = call(f"/api/repositories/{RID}/pull", "POST", {}, token=admin)
check("a second pull while one is running is refused", st == 409, st)

real_exec, argvs, envs = asyncio.create_subprocess_exec, [], []


async def spy(*a, **kw):
    argvs.append(a)
    envs.append(kw.get("env") or {})
    return await real_exec(*a, **kw)

with mock.patch("asyncio.create_subprocess_exec", spy):
    drain()
st, r = call(f"/api/repositories/{RID}", token=admin)
check("pulled: ready at the head commit", r["status"] == "ready" and r["commit"] == ids[1],
      (r["status"], r["status_detail"]))
check("shallow by default", r["commits"] == 1, r["commits"])
check("the default branch was learned", r["default_branch"] == "main", r["default_branch"])
check("the token went to the server", any(a for _, a in SEEN))
check("...and is in no URL", all(TOKEN not in p for p, _ in SEEN))
check("...no argument list", all(TOKEN not in " ".join(map(str, a)) for a in argvs))
check("...and no environment", all(TOKEN not in json.dumps(e) for e in envs))
check("the worker is not given this server's secret",
      all("ODDJOB_SECRET" not in e and "ODDJOB_DATABASE_URL" not in e for e in envs) and envs)
snap = paths.root() / str(row(Project, code="RP").id) / str(RID)
every = [f for f in paths.root().rglob("*") if f.is_file()]
check("the token is in no file kept", all(TOKEN.encode() not in f.read_bytes() for f in every))
check("only plain, non-executable files were written", all(
    stat.S_ISREG(f.lstat().st_mode) and not f.lstat().st_mode & 0o111 for f in every))
check("the pack that arrived is gone", not list((paths.root() / "incoming").iterdir()))

st, d = call(f"/api/repositories/{RID}/files", token=admin)
check("files are listed, directories first",
      [e["name"] for e in d["entries"]] == ["src", "README.md", "package-lock.json"], d)
st, d = call(f"/api/repositories/{RID}/file?path=src/app.py", token=admin)
check("a file is read", st == 200 and d["lines"][2] == "@app.get('/api/users')", (st, d))
for p in ("../manifest.json", "/etc/passwd", "src/../../git/config", ".git/config", "src"):
    st, _ = call(f"/api/repositories/{RID}/file?path={urllib.request.quote(p)}", token=admin)
    check(f"{p} is not a file of it", st == 404, st)
st, d = call(f"/api/repositories/{RID}/search?q=EVAL(", token=admin)
check("search finds text whatever its case",
      [(m["path"], m["line"]) for m in d["matches"]] == [("src/app.py", 5)], d)

st, leads = call(f"/api/repositories/{RID}/leads", token=admin)
got = {(x["kind"], x["value"], x["detail"]) for x in leads}
check("routes and hosts are suggested", {("route", "/api/users", "GET"), ("route", "/login", "POST"),
      ("host", "api.acme.example", "8443")} <= got, got)
st, t = call("/api/targets?project=RP", token=admin)
check("...and none became a target", "api.acme.example" not in json.dumps(t))
host = next(x for x in leads if x["kind"] == "host")
st, d = call(f"/api/repositories/{RID}/leads/{host['id']}", "POST", {"action": "link"}, token=admin)
check("linking needs a target that exists", st == 409, st)
st, tg = call("/api/targets?project=RP", "POST", {"host": "api.acme.example"}, token=admin)
st, d = call(f"/api/repositories/{RID}/leads/{host['id']}", "POST", {"action": "link"}, token=admin)
check("then it links", st == 200 and d["target_id"] == tg["id"], (st, d))
st, d = call(f"{RP}&target_id={tg['id']}", token=admin)
check("and the target lists its repository", [x["id"] for x in d] == [RID], d)
st, d = call(f"/api/repositories/{RID}/dependencies", token=admin)
check("dependencies are listed", [(x["ecosystem"], x["name"], x["version"], x["advisories"])
                                  for x in d] == [("npm", "left-pad", "1.0.0", None)], d)

print("\n--- a wrong or refused fetch says so and leaks nothing ---")


def pull(path, ref=None, cred=None, **more):
    """Add, pull and drain one repository. -> its detail."""
    body = {"url": f"{GIT}/{path}", "ref": ref}
    if cred:
        body["credential"] = {"kind": "token", "secret": cred}
    st, r = call(RP, "POST", body, token=admin)
    assert st == 201, (st, r)
    st, d = call(f"/api/repositories/{r['id']}/pull", "POST", more, token=admin)
    assert st == 202, (st, d)
    drain()
    return call(f"/api/repositories/{r['id']}", token=admin)[1]


BAD = "wrong-token-998-for-tests"
d = pull("private/team/none", cred=BAD)
check("a refused token is explained", d["status"] == "failed" and "refused" in d["status_detail"], d["status_detail"])
check("...without naming it", BAD not in json.dumps(d))
build("team/redirected", {"a.txt": b"a\n"})
build("team/other", {"a.txt": b"a\n"})
SEEN.clear()
for kind, why in (("redir-meta", "private"), ("redir-http", "https"), ("redir-loop", "too many")):
    d = pull(f"{kind}/team/redirected", cred=BAD)
    check(f"{kind} is not followed", d["status"] == "failed" and why in d["status_detail"], d["status_detail"])
SEEN.clear()
d = pull("redir-other/team/redirected", cred=BAD)
check("a redirect to another origin is followed after checking it", d["status"] == "ready", d["status_detail"])
check("...and the token stays behind", all(not a for p, a in SEEN if not p.startswith("/redir")) and SEEN)

print("\n--- credentials are bound to their host ---")
OTHER = GIT.replace("127.0.0.1", "localhost")
CRED = {"kind": "token", "secret": TOKEN}


def fetch(rid):
    """Pull now, whatever the outcome. -> the repository's detail."""
    st, d = call(f"/api/repositories/{rid}/pull", "POST", {}, token=admin)
    assert st == 202, (st, d)
    drain()
    return call(f"/api/repositories/{rid}", token=admin)[1]


def good(d):
    return d["status"] == "ready" and not d["status_detail"]


async def _set(rid, **values):
    async with SessionLocal() as s:
        r = await s.get(Repository, rid)
        r.authorized_basis = "confirmed"         # so that only the binding is left to refuse
        for k, v in values.items():
            setattr(r, k, v)
        await s.commit()


build("team/bound", {"a.txt": b"a\n"})
st, d = call(RP, "POST", {"url": f"{GIT}/private/team/keyed", "credential": CRED}, token=KEY)
check("an API key cannot give a repository a credential", st == 403
      and row(Repository, name="keyed") is None, (st, d))
st, b = call(RP, "POST", {"url": f"{GIT}/private/team/bound", "credential": CRED}, token=admin)
BID, path = b["id"], f"/api/repositories/{b['id']}"
check("it is bound to scheme, host and port", row(Repository, id=BID).cred_host == GIT,
      row(Repository, id=BID).cred_host)
for body in ({"credential": CRED}, {"credential": None}, {"url": f"{GIT}/private/team/elsewhere"},
             {"url": f"{OTHER}/private/team/bound"}):
    st, d = call(path, "PATCH", body, token=KEY)
    check(f"an API key cannot change its {next(iter(body))}", st == 403, (st, d))
b = row(Repository, id=BID)
check("...and nothing changed", (b.url, b.cred_kind, b.cred_host) ==
      (f"{GIT}/private/team/bound", "token", GIT))
check("it works on its own host", good(fetch(BID)))

# The address changed under it by some other way than the route.
SEEN.clear()
asyncio.run(_set(BID, url=f"{OTHER}/private/team/bound"))
d = fetch(BID)
check("it is not sent to another host", "failed" in (d["status_detail"] or "") and "another host" in
      d["status_detail"] and not SEEN, (d["status_detail"], SEEN))
asyncio.run(_set(BID, cred_host=OTHER))
d = fetch(BID)
check("...nor when the record of its host was changed too", "failed" in (d["status_detail"] or "")
      and "cannot be opened" in d["status_detail"] and not SEEN, (d["status_detail"], SEEN))
asyncio.run(_set(BID, url=f"https://127.0.0.1:{PORT + 1}/private/team/bound", cred_host=GIT))
d = fetch(BID)
check("another port is another server", "another host" in (d["status_detail"] or ""), d["status_detail"])
asyncio.run(_set(BID, url=f"{GIT}/private/team/bound"))


async def stored():
    from app.models import Credential
    async with SessionLocal() as s:
        c = Credential(project_id=(await s.get(Repository, BID)).project_id,
                       username="git", secret=TOKEN)
        s.add(c)
        await s.commit()
        return c.id
cid = asyncio.run(stored())
st, d = call(path, "PATCH", {"credential": {"kind": "token", "credential_id": cid}}, token=KEY)
check("an API key cannot attach a stored one either", st == 403, (st, d))
st, d = call(path, "PATCH", {"credential": {"kind": "token", "credential_id": cid}}, token=admin)
check("a person can", st == 200 and row(Repository, id=BID).cred_host == GIT
      and good(fetch(BID)), (st, d))
SEEN.clear()
asyncio.run(_set(BID, url=f"{OTHER}/private/team/bound"))
d = fetch(BID)
check("a stored one is held to its host as well", "failed" in (d["status_detail"] or "") and not SEEN, d["status_detail"])
asyncio.run(_set(BID, url=f"{GIT}/private/team/bound"))



async def unstore():
    from app.models import Credential
    async with SessionLocal() as s:
        await s.delete(await s.get(Credential, cid))
        await s.commit()
asyncio.run(unstore())
call(path, "PATCH", {"credential": CRED}, token=admin)
build("team/renamed", {"a.txt": b"a\n"})
st, d = call(path, "PATCH", {"url": f"{GIT}/private/team/renamed"}, token=admin)
check("a person changes the address; on the same host the credential stays",
      st == 200 and d["credential"] == "token" and good(fetch(BID)), (st, d))
st, d = call(path, "PATCH", {"url": f"{OTHER}/private/team/renamed"}, token=admin)
b = row(Repository, id=BID)
check("on another host it is forgotten", st == 200 and d["credential"] is None and
      (b.cred_sealed, b.credential_id, b.cred_username, b.cred_host) == (None,) * 4, (st, d))
st, _ = call(f"{path}/authorize", "POST", {}, token=admin)
SEEN.clear()
d = fetch(BID)
check("...and nothing is sent there", "failed" in (d["status_detail"] or "") and SEEN
      and all(not a for _, a in SEEN), d["status_detail"])
st, d = call(path, "PATCH", {"url": "https://github.com/acme/moved"}, token=admin)
check("an address out of scope has to be authorized again", st == 200
      and d["authorized_at"] is None, (st, d))
st, d = call(f"{path}/pull", "POST", {}, token=admin)
check("...before it is read", st == 403, (st, d))
st, d = call(path, "PATCH", {"url": "https://barred.acme.example/a/b"}, token=admin)
check("...and a barred one is refused", st == 403, (st, d))

SEEN.clear()
st, r = call(RP, "POST", {"url": f"{GIT}/redir-other/private/team/bound", "credential": CRED}, token=admin)
d = fetch(r["id"])
there = [a for p, a in SEEN if not p.startswith("/redir")]
check("a redirect to another host gets no credential", d["status"] == "failed" and there
      and not any(there) and any(a for p, a in SEEN if p.startswith("/redir")), (d["status_detail"], SEEN))
build("team/withsub", {"a.txt": b"a\n", "sub": (SUB, b"1" * 40), ".gitmodules":
                       f'[submodule "sub"]\n\tpath = sub\n\turl = {OTHER}/team/bound\n'.encode()})
SEEN.clear()
st, r = call(RP, "POST", {"url": f"{GIT}/private/team/withsub", "credential": CRED}, token=admin)
d = fetch(r["id"])
check("a submodule is not fetched, with a credential or without", d["status"] == "ready"
      and all(p.startswith("/private/team/withsub") for p, _ in SEEN), (d["status_detail"], SEEN))

d = pull("team/other", ref="nope")
check("an unknown branch is said", "no branch or tag" in (d["status_detail"] or ""), d["status_detail"])

print("\n--- a hostile repository ---")
deep: dict = {"x": b"deep\n"}
for _ in range(80):
    deep = {"d": deep}
hostile = {
    "ok.txt": b"fine\n", "run.sh": (X, b"#!/bin/sh\ntouch pwned\n"),
    "link": (L, b"/etc/passwd"), "up": (L, b"../../../../secret"),
    ".gitattributes": b"* filter=evil diff=evil\n",
    ".gitmodules": b'[submodule "x"]\n\tpath = x\n\turl = ext::sh -c "touch pwned"\n',
    "vendored": (SUB, b"a" * 40), "..": {"escape.txt": b"out\n"},
    ".git": {"hooks": {"post-checkout": (X, b"#!/bin/sh\ntouch pwned\n")}},
    "GIT~1": b"x\n", ".GIT": {"config": b"[core]\n"}, "a\\b": b"x\n",
    b"bad\xff": b"x\n", "nl\nx": b"x\n", "C:evil": b"x\n", "deep": deep, "big.bin": b"\0" * (6 << 20),
    "lfs.psd": b"version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n"}
build("evil/links", hostile)
d = pull("evil/links")
check("it is pulled", d["status"] == "ready", d["status_detail"])
names = {e["name"] for e in call(f"/api/repositories/{d['id']}/files", token=admin)[1]["entries"]}
check("only plain files with safe names are in it", names == {
    "ok.txt", "run.sh", ".gitattributes", ".gitmodules", "GIT~1", "lfs.psd"}, names)
check("what was left out is counted", d["skipped"].get("symbolic link") == 2
      and d["skipped"].get("submodule") == 1 and d["skipped"].get("file too large") == 1
      and d["skipped"].get("git metadata") == 2 and d["skipped"].get("unsafe path") == 5, d["skipped"])
every = list(paths.root().rglob("*"))
check("no link of any kind is on disk", not any(f.is_symlink() for f in every))
check("nothing ran and nothing escaped", not [f for f in TMP.rglob("*") if f.name == "pwned"]
      and not [f for f in every if f.name in ("pwned", "escape.txt", "post-checkout")])

r, _ = build("evil/bomb", {"seed": b"x\n"})
t = tree(r.object_store, {f"f{i}": b"boom" for i in range(10)})
for _ in range(10):
    up = Tree()
    for i in range(10):
        up[f"d{i}".encode()] = (D, t)
    r.object_store.add_object(up)
    t = up.id
c = r[r.head()].copy()
c.tree = t
r.object_store.add_object(c)
r.refs[b"refs/heads/main"] = c.id
d = pull("evil/bomb")
check("a tree that names itself 10^11 times is refused", d["status"] == "failed"
      and "files" in d["status_detail"], d["status_detail"])
call("/api/settings", "PATCH", {"values": {"repos.max_mb": 1}}, token=admin)
build("evil/large", {f"{i}.txt": os.urandom(400_000) for i in range(5)})
d = pull("evil/large")
check("a download over the limit is refused", d["status"] == "failed" and "1 MB limit" in d["status_detail"], d["status_detail"])
build("evil/squash", {f"{i}.txt": bytes([65 + i]) * 900_000 for i in range(5)})
d = pull("evil/squash")
check("and one that unpacks over it", d["status"] == "failed" and "unpacked" in d["status_detail"], d["status_detail"])
check("a failed pull leaves no files", not (paths.root() / str(row(Project, code="RP").id)
                                            / str(d["id"])).exists()
      or not list((paths.root() / str(row(Project, code="RP").id) / str(d["id"])).iterdir()))

print("\n--- archives ---")


def arc(files, link=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, v in files:
            i = zipfile.ZipInfo(n)
            i.compress_type = zipfile.ZIP_DEFLATED
            if v is None:
                i.external_attr = (stat.S_IFLNK | 0o777) << 16
                v = b"/etc/passwd"
            z.writestr(i, v)
    return b.getvalue()


def up(data, **form):
    st, r = upload("RP", data, token=admin, **form)
    if st != 201:
        return {"status": st, "status_detail": json.dumps(r)}
    drain()
    return call(f"/api/repositories/{r['id']}", token=admin)[1]


d = up(arc([("app-main/a.py", b"x = 1\n"), ("app-main/../../evil.txt", b"x"), ("/abs.txt", b"x"),
            ("app-main/link", None), ("app-main/sub\\x", b"x"), ("app-main/.git/config", b"x")]))
names = {e["name"] for e in call(f"/api/repositories/{d['id']}/files", token=admin)[1]["entries"]}
check("a zip's wrapper directory is dropped and only safe files kept", names == {"a.py"}, (names, d["status_detail"]))
check("...the rest counted", d["skipped"].get("unsafe path") == 3 and d["skipped"].get("symbolic link") == 1, d["skipped"])
check("nothing was written outside", not list(paths.root().rglob("evil.txt")) and not list(paths.root().rglob("abs.txt")))
d = up(arc([(f"{i}.txt", b"\0" * 1_000_000) for i in range(30)]))
check("a zip bomb is refused", d["status"] == "failed" and "unpacked" in d["status_detail"], d["status_detail"])
d = up(arc([("big.txt", b"A" * 20_000_000), ("a", b"a")]))
check("one huge member is left out", d["status"] == "ready" and d["skipped"] == {"file too large": 1}, (d["status_detail"], d.get("skipped")))
b = io.BytesIO()
with tarfile.open(fileobj=b, mode="w:gz") as t:
    for n, typ, link in (("dev", tarfile.CHRTYPE, ""), ("fifo", tarfile.FIFOTYPE, ""),
                         ("hard", tarfile.LNKTYPE, "/etc/passwd"), ("soft", tarfile.SYMTYPE, "/etc"),
                         ("soft/passwd", tarfile.REGTYPE, ""), ("ok", tarfile.REGTYPE, "")):
        i = tarfile.TarInfo(n)
        i.type, i.linkname = typ, link
        i.size = 2 if typ == tarfile.REGTYPE else 0
        t.addfile(i, io.BytesIO(b"ok") if i.size else None)
d = up(b.getvalue())
check("a tar's devices, pipes and links are left out", d["status"] == "ready"
      and d["file_count"] == 2 and d["skipped"] == {"unusual entry": 2, "symbolic link": 2}, (d["status_detail"], d.get("skipped")))
b = io.BytesIO()
with tarfile.open(fileobj=b, mode="w:gz") as t:
    i = tarfile.TarInfo("zeros")
    i.size = 200 << 20
    t.addfile(i, io.BytesIO(bytes(200 << 20)))
d = up(b.getvalue())
check("a tar bomb is refused", d["status"] == "failed" and "unpacked" in d["status_detail"], d["status_detail"])
d = up(b"not an archive at all")
check("something else is refused in words", d["status"] == "failed" and "not a zip or tar" in d["status_detail"], d["status_detail"])
d = up(b"x" * (2 << 20))
check("an upload over the limit is refused", d["status"] == 413, d["status"])
st, _ = upload("RP", arc([("a", b"a")]), token=admin, confirm_authorized="false")
check("an upload needs the confirmation", st == 422, st)
call("/api/settings", "PATCH", {"values": {"repos.max_mb": 500}}, token=admin)

print("\n--- by a Ghost ---")
st, en = call("/api/ghosts?project=RP", "POST", {"name": "rp-one"}, token=admin)
GKEY, GID = en["callback_key"], en["agent"]["id"]
OTHER = call("/api/ghosts?project=RP", "POST", {"name": "rp-two"}, token=admin)[1]["callback_key"]
st, d = call("/api/ghosts/tasks?project=RP", "POST", {"kind": "repo_pull", "args": {"repository_id": RID}}, token=admin)
check("the generic task route refuses the kind", st == 422, st)


def ghost(sql, **kw):
    async def go():
        async with SessionLocal() as s:
            await s.execute(text(sql), kw)
            await s.commit()
    asyncio.run(go())


ghost("UPDATE agents SET last_seen=now(), status='online', outbound_ip='198.51.100.7', "
      "runner_kinds='[\"repo_pull\"]' WHERE id=:i", i=GID)
st, p = call(f"/api/repositories/{RID}/pull", "POST", {}, token=admin)
check("a Ghost is the default when one is online, and its address is said",
      st == 202 and p["via"] == "ghost" and p["source_ip"] == "198.51.100.7", (st, p))
TID = p["task_id"]
task = row(AgentTask, id=TID)
check("the task says which repository and nothing else", json.loads(task.args) == {
    "repository_id": RID, "pull_id": p["id"], "repository": "private/team/app"}, task.args)
st, _ = call(f"/api/ghosts/tasks/{TID}/repository", ghost=GKEY)
check("nothing is released before it runs", st == 409, st)
ghost("UPDATE agent_tasks SET status='running' WHERE id=:i", i=TID)
st, _ = call(f"/api/ghosts/tasks/{TID}/repository", ghost=OTHER)
check("another Ghost gets nothing", st == 404, st)
st, m = call(f"/api/ghosts/tasks/{TID}/repository", ghost=GKEY)
check("the Ghost holding it gets the address and the token", st == 200 and m["secret"] == TOKEN
      and m["username"] == "git", st)
ev = row(AuditEvent, action="repository.credential.release")
check("which is audited, without the value", ev is not None and "rp-one" in ev.detail and TOKEN not in ev.detail)
work = TMP / "ghostcopy.git"
subprocess.run(["git", "clone", "-q", "--bare", str(TMP / "git/team/app"), str(work)], check=True)
pack = subprocess.run(["git", "-C", str(work), "pack-objects", "--all", "--stdout"], input=b"",
                      capture_output=True, check=True).stdout
half = len(pack) // 2
part = f"/api/ghosts/tasks/{TID}/repository/part"
for at, data in ((0, pack[:half]), (0, pack[:half]), (half, pack[half:])):
    st, d = call(part, "POST", {"offset": at, "data": base64.b64encode(data).decode()}, ghost=GKEY)
check("pieces are taken, and a resend is harmless", d == {"have": len(pack)}, d)
st, d = call(part, "POST", {"offset": 600 << 20, "data": "aGk="}, ghost=GKEY)
check("a piece past the limit is refused", st == 413, st)
meta = {"object": ids[1], "sha256": hashlib.sha256(pack).hexdigest(), "refs": {"refs/heads/main": ids[1]},
        "shallow": [], "default_branch": "main"}
st, _ = call(f"/api/ghosts/tasks/{TID}/result", "POST", {"status": "done", "output": json.dumps(meta),
                                                         "summary": "ok"}, ghost=GKEY)
drain()
st, r = call(f"/api/repositories/{RID}", token=admin)
check("the Ghost's copy is unpacked, with its history", r["status"] == "ready" and r["commits"] == 2,
      (r["status"], r["status_detail"], r["commits"]))
check("the pull says from where", r["pulls"][0]["source"].startswith("rp-one") and r["pulls"][0]["changed_files"] == 0, r["pulls"][0])


def ghost_pull(meta, data=b"PACKjunk"):
    p = call(f"/api/repositories/{RID}/pull", "POST", {}, token=admin)[1]
    ghost("UPDATE agent_tasks SET status='running' WHERE id=:i", i=p["task_id"])
    call(f"/api/ghosts/tasks/{p['task_id']}/repository/part", "POST",
         {"offset": 0, "data": base64.b64encode(data).decode()}, ghost=GKEY)
    call(f"/api/ghosts/tasks/{p['task_id']}/result", "POST",
         {"status": "done", "output": json.dumps(meta)}, ghost=GKEY)
    drain()
    return call(f"/api/repositories/{RID}", token=admin)[1]


d = ghost_pull({**meta, "object": "../../x"})
check("a malformed answer fails the pull and keeps the old copy",
      d["status"] == "ready" and "did not arrive" in d["status_detail"], d["status_detail"])
d = ghost_pull(meta)
check("a damaged copy is noticed", "damaged" in (d["status_detail"] or ""), d["status_detail"])
d = ghost_pull({**meta, "sha256": hashlib.sha256(b"PACKjunk").hexdigest()})
check("junk that is not a pack is an error, not a crash", "could not be read" in (d["status_detail"] or ""), d["status_detail"])
p = call(f"/api/repositories/{RID}/pull", "POST", {}, token=admin)[1]
ghost("UPDATE project_scope SET included=false WHERE value='127.0.0.1'")
ghost("UPDATE agent_tasks SET status='running' WHERE id=:i", i=p["task_id"])
st, d = call(f"/api/ghosts/tasks/{p['task_id']}/repository", ghost=GKEY)
check("taken out of scope since: the token is not released", st == 403, (st, d))
st, d = call(f"/api/repositories/{RID}/files", token=admin)
check("...and the copy is not readable", st == 403, st)
ghost("UPDATE project_scope SET included=true WHERE value='127.0.0.1'")
ghost("UPDATE agent_tasks SET status='cancelled' WHERE id=:i", i=p["task_id"])
drain()
check("a cancelled task ends the pull", row(RepositoryPull, id=p["id"]).status == "failed")
ghost("UPDATE agents SET last_seen=now()-interval '1 day' WHERE id=:i", i=GID)

print("\n--- scanning the copy ---")


async def fake_batch(items, tools=assetwork.ALL_TOOLS):
    """Stands in for the binaries, which a developer's machine lacks."""
    out = {}
    for i, path, body in items:
        out[i] = []
        for n, ln in enumerate(body.split("\n"), 1):
            for word, scanner, secret in (("eval(", "opengrep", None),
                                          ("removed-later", "trufflehog", "removed-later")):
                if word in ln and scanner in tools:
                    out[i].append(assetscan.Finding(
                        scanner=scanner, rule=f"test-{scanner}", title=f"test-{scanner} in {path}",
                        severity="high", path=path, line=n, detail="found", fingerprint="same", secret=secret))
    return out, True


def scan(rid, **body):
    st, d = call(f"/api/repositories/{rid}/scan", "POST", body, token=admin)
    assert st == 202, (st, d)
    with mock.patch.object(scans, "scan_batch", fake_batch), \
            mock.patch.object(assetscan, "available", lambda: {"opengrep": True, "trufflehog": True}), \
            mock.patch.object(assetscan, "rules_for", lambda p: ["r"] if p.endswith((".py", ".js")) else []):
        drain()
    return call(f"/api/repositories/{rid}", token=admin)[1]["scans"][0]


s = scan(RID, tools=["semgrep"])
check("semgrep runs on the copy", s["status"] == "done" and s["findings"] == 1 and s["new_findings"] == 1, s)
st, fs = call(f"/api/repositories/{RID}/findings", token=admin)
F1 = fs[0]
check("the finding has file, line and commit", (F1["file_path"], F1["line_number"], F1["repo_commit"])
      == ("src/app.py", 5, ids[1]), F1)
s = scan(RID, tools=["semgrep"])
check("again: the same finding, not another", s["new_findings"] == 0 and s["findings"] == 1, s)
s = scan(RID, tools=["trufflehog"], history=True)
st, fs = call(f"/api/repositories/{RID}/findings", token=admin)
old = next(f for f in fs if f["scanner"] == "trufflehog")
check("a secret removed from the files is found in history, at its commit",
      old["file_path"] == "src/old.py" and old["repo_commit"] == ids[0], old)
st, v = call(f"/api/vulns/{old['id']}", token=admin)
check("...stored as a secret and not in the text", v["has_secret"] and "removed-later" not in json.dumps(v), v.get("title"))
st, v = call("/api/projects/RP/scope/violations", token=admin)
check("the repository's own row is not a scope violation", "private/team/app" not in json.dumps(v))

print("\n--- the code changes under a verdict ---")
st, _ = call(f"/api/vulns/{F1['id']}/triage", "PATCH", {"triage": "false_positive"}, token=admin)
v = row(Vuln, id=F1["id"])
check("a verdict remembers its commit", v.triage == "false_positive" and v.triage_commit == ids[1], (st, v.triage, v.triage_commit))


def again(spec):
    c = Commit()
    c.tree = tree(repo_a.object_store, spec)
    c.parents = [repo_a.refs[b"refs/heads/main"]]
    c.author = c.committer = b"Test <test@acme.example>"
    c.author_time = c.commit_time = 1_700_000_100
    c.author_timezone = c.commit_timezone = 0
    c.message = b"more"
    repo_a.object_store.add_object(c)
    repo_a.refs[b"refs/heads/main"] = c.id
    call(f"/api/repositories/{RID}/pull", "POST", {"via": "server"}, token=admin)
    drain()
    return c.id.decode()


moved = {**V2, "src": {**V2["src"], "app.py": b"# header\n" + V2["src"]["app.py"]}}
c3 = again(moved)
v = row(Vuln, id=F1["id"])
check("code that only moved leaves the verdict alone", v.recheck_commit is None, v.recheck_commit)
s = scan(RID, tools=["semgrep"], changed_only=True)
v = row(Vuln, id=F1["id"])
check("a changed-files scan reads only those", s["changed_only"] and s["files"] == 1, s)
check("...and it is the same finding at its new line", s["new_findings"] == 0 and v.line_number == 6
      and v.repo_commit == c3, (s, v.line_number))
c4 = again({**V2, "src": {**V2["src"], "app.py": b"def u():\n    return eval(y + x)\n"}})
v = row(Vuln, id=F1["id"])
check("changed code keeps the verdict and asks for another look",
      v.triage == "false_positive" and v.recheck_commit == c4, (v.triage, v.recheck_commit))
call(f"/api/vulns/{F1['id']}/triage", "PATCH", {"triage": "false_positive"}, token=admin)
v = row(Vuln, id=F1["id"])
check("saying the same again settles it", v.recheck_commit is None, v.recheck_commit)
s = scan(RID, tools=["semgrep"], changed_only=True)
check("the changed code is a finding of its own", s["new_findings"] == 1, s)

print("\n--- dependencies ---")


async def fake_osv(packs):
    ASKED.extend(packs)
    return ({("npm", "left-pad", "1.0.0"): ["GHSA-test-0001"]},
            {"GHSA-test-0001": {"id": "GHSA-test-0001", "severity": "high", "summary": "pads badly",
                                "aliases": ["CVE-2000-0001"], "fixed": ["1.0.1"]}})

ASKED: list = []
with mock.patch.object(scans, "_ask_osv", fake_osv):
    s = scan(RID, tools=["osv"])
check("osv: one finding for the package", s["status"] == "done" and s["new_findings"] == 1, s)
check("only names and versions were sent", ASKED == [("npm", "left-pad", "1.0.0")], ASKED)
st, d = call(f"/api/repositories/{RID}/dependencies", token=admin)
check("and the dependency shows it", d[0]["advisories"] == ["GHSA-test-0001"], d)

call(f"/api/repositories/{RID}/pull", "POST",
     {"via": "server", "full_history": True, "then_scan": ["trufflehog"]}, token=admin)
drain()
st, d = call(f"/api/repositories/{RID}", token=admin)
check("a full-history pull has the secrets scan read earlier commits",
      [x["history"] for x in d["scans"] if x["tool"] == "trufflehog"][:1] == [True],
      d["scans"][:2])

print("\n--- nothing kept the token ---")


async def grep():
    async with SessionLocal() as s:
        hits = []
        for (t,) in (await s.execute(text("SELECT tablename FROM pg_tables WHERE schemaname='public'"))).all():
            n = (await s.execute(text(f'SELECT count(*) FROM "{t}" x WHERE x::text LIKE :p'),
                                 {"p": f"%{TOKEN}%"})).scalar_one()
            if n:
                hits.append(t)
        return hits

check("not one row in the database has it in clear", asyncio.run(grep()) == [], asyncio.run(grep()))

print("\n--- deleting ---")
where = paths.repo_dir(row(Repository, id=RID))
st, d = call(f"/api/repositories/{RID}", "DELETE", token=admin)
check("delete says first what would go", st == 428 and "findings are kept" in json.dumps(d), (st, d))
check("...and did nothing", where.is_dir())
st, d = call(f"/api/repositories/{RID}?confirm=app", "DELETE", token=admin)
check("then deletes", st == 200 and d["findings_kept"] == 4, (st, d))
check("the files are gone", not where.exists())
check("the findings are not", row(Vuln, id=F1["id"]) is not None)
check("and it is audited", row(AuditEvent, action="repository.delete") is not None)
pid = row(Project, code="RP").id
check("other copies are still there", paths.project_dir(pid).is_dir())
st, _ = call("/api/projects/RP?confirm=RP", "DELETE", token=admin)
check("deleting the project removes its copies", st == 204 and not paths.project_dir(pid).exists(), st)

print("\n--- the code map on awkward input ---")
import time  # noqa: E402

at = time.monotonic()
codemap.leads("a.js", "app.get(" + " " * 200_000 + "'/x'")
codemap.leads("a.py", ("@" + "a." * 100_000 + "get('/x')\n") * 3)
codemap.leads("a.java", "@GetMapping(" + "(" * 100_000)
check("no pattern runs away", time.monotonic() - at < 2, time.monotonic() - at)
check("documentation hosts are not suggested", not [x for x in codemap.leads(
    "a.py", "u = 'https://www.w3.org/x https://github.com/a/b http://localhost:8/x'\n") if x.kind == "host"])
check("an API description is recognised", [x.detail for x in codemap.leads(
    "openapi.yaml", "openapi: 3.0.1\ninfo: {}\n") if x.kind == "spec"] == ["OpenAPI"])

_srv.shutdown()
assert Tag and service
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
