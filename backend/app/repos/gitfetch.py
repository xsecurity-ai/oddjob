"""Fetch a pack over https, from inside the worker process.

dulwich speaks the protocol; every request it makes goes through
`_http_request` below, which is where the address is checked and pinned,
redirects are followed one checked hop at a time, and the credential is
sent to the origin it was given for and to no other. A server can point a
client at further URLs (`packfile-uris`), and those arrive here too.

Fetch only. There is no push path in this module or anywhere else.
"""
from __future__ import annotations

import base64
import re
import ssl
from urllib.parse import urljoin, urlsplit

import urllib3
from dulwich.client import AbstractHttpGitClient
from dulwich.object_store import ObjectStoreGraphWalker

from . import guard

UA = "git/2.47.0 (Oddjob)"
MAX_REDIRECTS = 3
TIMEOUT = urllib3.Timeout(connect=20, read=120)


class FetchError(Exception):
    """Said to a person, so it never quotes a server or an address."""


class Client(AbstractHttpGitClient):
    def __init__(self, base_url: str, username: str | None,
                 secret: str | None) -> None:
        super().__init__(base_url, thin_packs=False, quiet=True)
        self._oj_origin = self._oj(base_url)
        self._oj_auth = None
        if secret:
            pair = f"{username or 'git'}:{secret}".encode()
            self._oj_auth = "Basic " + base64.b64encode(pair).decode()
        self._oj_tls = ssl.create_default_context()

    @staticmethod
    def _oj(url: str) -> tuple[str, str, int]:
        p = urlsplit(url)
        return p.scheme, (p.hostname or "").lower(), p.port or 443

    def _open(self, url: str, method: str, headers: dict, body):
        scheme, host, port = self._oj(url)
        if scheme != "https" or not host:
            raise FetchError("the server pointed at an address that is not "
                             "https, which is not followed")
        addr = guard.resolve(host, port)
        pool = urllib3.HTTPSConnectionPool(
            addr, port, server_hostname=host, assert_hostname=host,
            ssl_context=self._oj_tls, retries=False, timeout=TIMEOUT)
        h = {k: v for k, v in headers.items() if k.lower() != "authorization"}
        h["Host"] = (f"[{host}]" if ":" in host else host) + (
            f":{port}" if port != 443 else "")
        h["User-Agent"] = UA
        if self._oj_auth and self._oj(url) == self._oj_origin:
            h["Authorization"] = self._oj_auth
        p = urlsplit(url)
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        try:
            return pool.urlopen(method, path, body=body, headers=h,
                                redirect=False, preload_content=False,
                                assert_same_host=False)
        except urllib3.exceptions.SSLError as e:
            raise FetchError("the server's certificate could not be verified") from e
        except urllib3.exceptions.HTTPError as e:
            raise FetchError(f"the server could not be reached "
                             f"({type(e).__name__})") from e

    def _http_request(self, url, headers=None, data=None,
                      raise_for_status=True):
        first = url
        for _ in range(MAX_REDIRECTS + 1):
            resp = self._open(url, "GET" if data is None else "POST",
                              dict(headers or {}), data)
            if resp.status not in (301, 302, 303, 307, 308):
                break
            to = resp.headers.get("Location") or ""
            resp.close()
            if data is not None or not to:
                raise FetchError("the server redirected a request that cannot "
                                 "be redirected")
            url = urljoin(url, to)
        else:
            raise FetchError("the server redirected too many times")
        if raise_for_status and resp.status != 200:
            resp.close()
            raise FetchError({
                401: "the provider refused access: it is private, or the "
                     "credential is not accepted",
                403: "the provider refused access with this credential",
                404: "not found. A private repository looks like this without "
                     "a credential that can read it",
                429: "the provider is rate limiting this address",
            }.get(resp.status, f"the server answered {resp.status}"))
        resp.content_type = resp.headers.get("Content-Type")
        resp.redirect_location = url if url != first else ""
        return resp, resp.read


def _walker():
    return ObjectStoreGraphWalker([], lambda sha: [], shallow=set())


def choose(refs: dict[bytes, bytes], want: str | None) -> bytes:
    """The object to fetch."""
    if want is None:
        sha = refs.get(b"HEAD")
        if sha is None:
            raise FetchError("the repository is empty, or has no default "
                             "branch; name a branch")
        return sha
    w = want.encode()
    for name in (b"refs/heads/" + w, b"refs/tags/" + w, w):
        if name in refs:
            return refs[name]
    if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", want):
        return w
    raise FetchError("there is no branch or tag of that name")


def fetch(url: str, pack_path: str, *, ref: str | None, full_history: bool,
          username: str | None, secret: str | None, max_bytes: int) -> dict:
    """Write a pack. -> {object, refs, shallow, default_branch}."""
    client = Client(url, username, secret)
    picked: dict = {}
    size = 0

    def wants(refs, depth=None):
        picked["refs"] = refs
        sha = picked["sha"] = choose(refs, ref)
        if not full_history:
            return [sha]
        out = {sha}
        out.update(v for k, v in refs.items()
                   if k.startswith((b"refs/heads/", b"refs/tags/"))
                   and not k.endswith(b"^{}"))
        return sorted(out)

    with open(pack_path, "xb") as fh:
        def sink(data: bytes) -> int:
            nonlocal size
            size += len(data)
            if size > max_bytes:
                raise FetchError(f"the repository is over the "
                                 f"{max_bytes // (1 << 20)} MB limit")
            return fh.write(data)

        res = client.fetch_pack(urlsplit(url).path, wants, _walker(), sink,
                                depth=None if full_history else 1,
                                ref_prefix=[b"HEAD", b"refs/heads/", b"refs/tags/"])
    if client.dumb:
        raise FetchError("this server does not speak the git smart protocol")
    if size == 0:
        raise FetchError("the server sent nothing")
    head = (res.symrefs or {}).get(b"HEAD")
    return {
        "object": picked["sha"].decode(),
        "refs": {k.decode("utf-8", "replace"): v.decode()
                 for k, v in picked["refs"].items()
                 if v and k.startswith((b"refs/heads/", b"refs/tags/"))
                 and not k.endswith(b"^{}")} if full_history else {},
        "shallow": sorted(s.decode() for s in (res.new_shallow or ())),
        "default_branch": (head.decode("utf-8", "replace")
                           .removeprefix("refs/heads/") if head else None),
    }
