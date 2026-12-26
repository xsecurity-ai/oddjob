"""What a repository location may be.

https and ssh, and nothing else. `file://` reads this server's disk,
`ext::` runs a program, `git://` and `http://` send whatever they carry in
the clear. The one exception is an exposed `.git` directory on a target,
which is read from the site's own address, whatever scheme it answers on,
and never with a credential.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit
from uuid import uuid4

PROVIDERS = ("github", "gitlab", "bitbucket", "azure", "git", "upload")
ACCESS = ("public", "client_provided", "credential_found", "exposed_git")

#: Hosts anybody can have a repository on. One of these being on a scope
#: list says nothing about whose repository it is, so it never authorises.
_SHARED = ("github.com", "gitlab.com", "bitbucket.org", "dev.azure.com",
           "visualstudio.com", "codeberg.org", "sourceforge.net", "gitee.com",
           "sr.ht", "huggingface.co", "githubusercontent.com", "amazonaws.com",
           "source.developers.google.com", "notabug.org", "launchpad.net")

_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9_-]{0,62})"
                   r"(?:\.[a-z0-9](?:[a-z0-9_-]{0,62}))*$")
_SCP = re.compile(r"^(?:([A-Za-z0-9._-]+)@)?([A-Za-z0-9.-]+):(?!/)(.+)$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+@-]{0,254}$")


class BadLocation(ValueError):
    """Refused, with a sentence that never repeats what was sent."""

    def __init__(self, sentence: str):
        super().__init__(sentence)
        self.sentence = sentence


@dataclass(frozen=True)
class Location:
    provider: str
    url: str
    scheme: str
    host: str
    port: int | None
    user: str | None
    path: str
    owner: str | None
    name: str
    key: str

    @property
    def label(self) -> str:
        return f"{self.owner}/{self.name}" if self.owner else self.name

    @property
    def origin(self) -> str:
        """The server itself, which is what a credential is bound to."""
        port = self.port or {"https": 443, "http": 80, "ssh": 22}[self.scheme]
        return f"{self.scheme}://{self.host}:{port}"

    @property
    def shared_host(self) -> bool:
        return is_shared(self.host)


def is_shared(host: str) -> bool:
    return any(host == h or host.endswith("." + h) for h in _SHARED)


def _provider(host: str) -> str:
    if host == "github.com" or host.startswith("github."):
        return "github"
    if host == "gitlab.com" or host.startswith("gitlab."):
        return "gitlab"
    if host == "bitbucket.org":
        return "bitbucket"
    if host in ("dev.azure.com", "ssh.dev.azure.com") or \
            host.endswith(".visualstudio.com"):
        return "azure"
    return "git"


def _host(raw: str) -> str:
    h = (raw or "").lower().rstrip(".")
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    if not _HOST.match(h):
        raise BadLocation("the address has no usable host name")
    return h


def check_ref(ref: str | None) -> str | None:
    """A branch, tag or commit, or None for the default branch."""
    r = (ref or "").strip()
    if not r:
        return None
    if not _REF.match(r) or ".." in r or "@{" in r or r.endswith((".lock", "/")):
        raise BadLocation("that is not a branch, tag or commit name")
    return r


def _segments(path: str) -> list[str]:
    out = []
    for raw in path.split("/"):
        seg = unquote(raw)
        if not seg:
            continue
        if seg in (".", "..") or any(ord(c) < 32 or c in "\\\x7f" for c in seg):
            raise BadLocation("the path in that address is not valid")
        out.append(seg)
    return out


def _trim(provider: str, segs: list[str]) -> list[str]:
    """The repository's own path, without the page somebody copied."""
    if provider in ("github", "bitbucket"):
        return segs[:2]
    if provider == "gitlab" and "-" in segs:
        return segs[:segs.index("-")]
    return segs


def _azure(host: str, scheme: str, segs: list[str]) -> tuple[list[str], str, str]:
    """-> (org, project, name) however Azure spelled it, as key parts."""
    if scheme == "ssh" and segs[:1] == ["v3"] and len(segs) >= 4:
        org, project, name = segs[1:4]
    elif "_git" in segs and len(segs) > segs.index("_git") + 1:
        i = segs.index("_git")
        name = segs[i + 1]
        lead = segs[:i]
        if host.endswith(".visualstudio.com"):
            lead = [host.split(".", 1)[0], *lead]
        if not lead:
            raise BadLocation("that Azure DevOps address names no organisation")
        org, project = lead[0], (lead[-1] if len(lead) > 1 else name)
    else:
        raise BadLocation("an Azure DevOps address looks like "
                          "https://dev.azure.com/<org>/<project>/_git/<name>")
    return [org, project, name], f"{org}/{project}", name


def parse(raw: str, access: str = "public") -> Location:
    """-> Location, or BadLocation."""
    s = (raw or "").strip()
    if not s:
        raise BadLocation("a repository address is required")
    if len(s) > 900 or any(ord(c) < 33 or ord(c) == 127 for c in s):
        raise BadLocation("that address has characters an address cannot have")
    if s.startswith("-"):
        raise BadLocation("that is not a repository address")
    if re.match(r"^[A-Za-z0-9+.-]+::", s):
        raise BadLocation("git remote helpers (ext:: and the like) run "
                          "programs and are never used")
    exposed = access == "exposed_git"
    if "://" not in s:
        m = _SCP.match(s)
        if not m:
            raise BadLocation("use an https:// or ssh:// address, or "
                              "git@host:owner/name")
        s = f"ssh://{m.group(1) or 'git'}@{m.group(2)}/{m.group(3)}"
    try:
        p = urlsplit(s)
        port = p.port
    except ValueError as e:
        raise BadLocation("that address is not valid") from e
    scheme = p.scheme.lower()
    allowed = ("https", "http") if exposed else ("https", "ssh")
    if scheme not in allowed:
        raise BadLocation(f"only {' and '.join(allowed)} addresses are used"
                          + ("" if exposed else "; file, git, http and "
                             "helper addresses are refused"))
    if p.password is not None or (scheme != "ssh" and p.username is not None):
        raise BadLocation("the address contains a credential. Remove it and "
                          "put it in the access field, where it is sealed; "
                          "nothing was stored")
    if p.query or p.fragment:
        s = s.split("?", 1)[0].split("#", 1)[0]
        p = urlsplit(s)
    host = _host(p.hostname or "")
    provider = "git" if exposed else _provider(host)
    segs = _trim(provider, _segments(p.path))
    user = None
    if scheme == "ssh":
        user = p.username or "git"
        if not re.match(r"^[A-Za-z0-9._-]+$", user):
            raise BadLocation("the ssh user name in that address is not valid")
    if exposed:
        if ".git" in segs:
            segs = segs[:segs.index(".git")]
        owner, name = None, (segs[-1] if segs else host)
        keyparts = [*segs, ".git"]
        path = "/" + "/".join([*map(quote, segs), ".git"])
    else:
        if not segs:
            raise BadLocation("that address names a server, not a repository")
        last = segs[-1]
        if last.lower().endswith(".git") and len(last) > 4:
            segs = [*segs[:-1], last[:-4]]
        if provider == "azure":
            keyparts, owner, name = _azure(host, scheme, segs)
        else:
            if provider != "git" and len(segs) < 2:
                raise BadLocation("that address has no owner and name")
            owner, name = "/".join(segs[:-1]) or None, segs[-1]
            keyparts = segs
        # Kept as given, `.git` aside: a generic server may need the suffix.
        tail = ".git" if (provider == "git" and
                          last.lower().endswith(".git")) else ""
        path = "/" + "/".join(quote(x, safe="~@+") for x in segs) + tail
    default = {"https": 443, "http": 80, "ssh": 22}[scheme]
    port = None if port == default else port
    # ssh and https name the same repository, so neither the scheme nor its
    # port is part of the key.
    khost = "dev.azure.com" if provider == "azure" else host
    key = "/".join([khost, *keyparts])
    if provider != "git":
        key = key.lower()
    if len(name) > 255 or len(owner or "") > 255:
        raise BadLocation("that repository name is too long")
    netloc = (f"{user}@" if user else "") + (f"[{host}]" if ":" in host else host) \
        + (f":{port}" if port else "")
    return Location(provider=provider, url=f"{scheme}://{netloc}{path}",
                    scheme=scheme, host=host, port=port, user=user, path=path,
                    owner=owner, name=name,
                    key=hashlib.sha256(key.encode()).hexdigest())


def web_link(provider: str, url: str, commit: str | None, path: str,
             line: int | None = None) -> str | None:
    """The provider's page for one line of one file, where it has one."""
    if provider not in ("github", "gitlab", "bitbucket", "azure") or not commit \
            or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        return None
    try:
        loc = parse(url)
    except BadLocation:
        return None
    f = quote(path)
    host = loc.host + (f":{loc.port}" if loc.port and loc.scheme == "https" else "")
    base = f"https://{host}{loc.path}"
    if provider == "github":
        return f"{base}/blob/{commit}/{f}" + (f"#L{line}" if line else "")
    if provider == "gitlab":
        return f"{base}/-/blob/{commit}/{f}" + (f"#L{line}" if line else "")
    if provider == "bitbucket":
        return f"{base}/src/{commit}/{f}" + (f"#lines-{line}" if line else "")
    if loc.scheme != "https":
        return None
    return (f"{base}?path=/{f}&version=GC{commit}"
            + (f"&line={line}&lineEnd={line + 1}&lineStartColumn=1"
               f"&lineEndColumn=1" if line else ""))


#: Basic-auth user names a provider expects beside a token.
_TOKEN_USER = {"github": "x-access-token", "gitlab": "oauth2",
               "bitbucket": "x-token-auth", "azure": "oddjob"}


def token_username(provider: str, given: str | None) -> str:
    return (given or "").strip() or _TOKEN_USER.get(provider, "git")


_GIT_URL = re.compile(r"https?://[^\s\"'<>`|)\]]+?/\.git(?=[/\s\"'<>`|)\].,]|$)", re.I)


def exposed_git(*texts: str | None) -> str | None:
    """The `.git` address a finding reports, if it reports one.

    Read from the finding's own text. It is offered to a person as a
    button; nothing is fetched because this returned something.
    """
    for t in texts:
        m = _GIT_URL.search(t or "")
        if m:
            return m.group(0)
    return None


def upload_key() -> str:
    """A key for something that has no address."""
    return hashlib.sha256(f"upload:{uuid4()}".encode()).hexdigest()
