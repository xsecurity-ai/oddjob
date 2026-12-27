"""No password guessing for work a model asked for.

A guess locks real people out and is refused by many rules of engagement, so
it is a person's decision. A skill says so in words; this is the check for a
model that does not listen, because a page or a skill told it otherwise. It
applies to a task or request asked for by the assistant, by a mission or
session, or over MCP, whoever approved the call. Work a person starts in the
UI is not looked at.

  * `task_args`      a scanner told to guess: nuclei's login templates (always
                     left out, so a plain run has none either), nmap's `brute`
                     scripts, a login written into a task's own flags. The
                     login checks of nmap's curated set are left out, and
                     the result says so
  * `replay_refusal` hand-written requests, and the pages a browser script
                     opens: only so many different logins for one form, and
                     for one host, in a day
  * `in_script`      a proof script that names a guessing tool or word list
                     waits for a person

What it cannot see is in docs/reference-agent.md.
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import posixpath
import re
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote, unquote_plus

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from . import nmapscripts
from .models import AgentTask


class LoginGuess(ValueError):
    """The task would guess a login."""


def by_model() -> bool:
    """Whether a model asked for the work in progress."""
    from . import audit, holding
    from .agent import gate, missionctx
    return (gate.current() is not None or missionctx.current() is not None
            or audit.current_actor() == "agent"
            or holding.ORIGIN.get() == "agent")


# -------------------------------------------------------------------- nuclei
#: The tags nuclei-templates puts on what tries a login or a found key.
NUCLEI_TAGS = ("default-login", "default-logins", "default-credential",
               "default-credentials", "bruteforce", "brute-force",
               "creds-stuffing", "login-check", "token-spray")
#: One that guesses and has none of those tags.
NUCLEI_IDS = ("wp-xmlrpc-brute-force",)
#: nuclei adds repeated -etags together.
_NO_LOGINS = f"-etags {','.join(NUCLEI_TAGS)} -eid {','.join(NUCLEI_IDS)}"
_LOGIN_TEMPLATE = re.compile(
    r"(?i)default[-_]?(?:login|cred|pass)|brute[-_]?force|(?:creds?|credential)"
    r"[-_]?stuff|login[-_]check|token[-_]spray|weak[-_]?(?:login|cred|pass)")
#: These put an excluded template back, or bring settings of their own.
_NUCLEI_FORCE = frozenset({
    "itags", "include-tags", "it", "include-templates", "config", "tp",
    "profile"})
_EXCLUDES = frozenset({"etags", "exclude-tags", "eid", "exclude-id", "et",
                       "exclude-templates"})


def _flags(tokens: list[str]) -> list[tuple[str, str]]:
    """(name without dashes, value) for each flag; a bare word has no name."""
    out: list[tuple[str, str]] = []
    for i, tok in enumerate(tokens):
        if not tok.startswith("-") or tok.strip("-") == "":
            continue
        name, joined, value = tok.lstrip("-").partition("=")
        if not joined and i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
            value = tokens[i + 1]
        out.append((name, value))
    return out


def nuclei_extra(extra) -> str:
    """`extra` with the login templates left out. LoginGuess if it asks for
    them."""
    tokens = _agent_tokens(extra)
    for name, value in _flags(tokens):
        if name in _NUCLEI_FORCE:
            raise LoginGuess(f"-{name} can put login templates back")
        if name not in _EXCLUDES and _LOGIN_TEMPLATE.search(value):
            raise LoginGuess(f"-{name} {value} tries logins")
    text_ = " ".join(extra) if isinstance(extra, list) else str(extra or "").strip()
    return (text_ if text_.endswith(_NO_LOGINS)
            else f"{text_} {_NO_LOGINS}".strip())


# ---------------------------------------------------------------------- nmap
#: nmap's `brute` category, plus the one that tries default accounts.
BRUTE_SCRIPTS = tuple(f"{n}-brute" for n in (
    "afp ajp backorifice cassandra cics-user cvs deluge-rpc dicom domcon dpap "
    "drda ftp http http-form http-iis-short-name http-joomla http-proxy "
    "http-wordpress iax2 imap informix ipmi irc irc-sasl iscsi ldap membase "
    "metasploit-msgrpc metasploit-xmlrpc mikrotik-routeros mmouse mongodb "
    "ms-sql mysql nessus nessus-xmlrpc netbus nexpose nje-node nje-pass nping "
    "omp2 openvas-otp oracle oracle-sid pcanywhere pgsql pop3 redis rexec "
    "rlogin rpcap rsync rtsp-url sip smb smtp snmp socks svn vmauthd vnc xmpp"
).split()) + (
    "citrix-brute-xml", "cvs-brute-repository", "oracle-brute-stealth",
    "cics-enum", "cics-user-enum", "lu-enum", "mysql-enum", "tso-enum",
    "vtam-enum", "impress-remote-discover", "http-default-accounts")
#: Categories with those scripts in them.
_BRUTE_CATEGORIES = frozenset({"brute", "auth", "intrusive", "all"})
#: The rest of nmap's categories. A few of their scripts try a login too.
_CATEGORIES = frozenset({
    "broadcast", "default", "discovery", "dos", "exploit", "external",
    "fuzzer", "malware", "safe", "version", "vuln"})
#: Those: an empty password, the SNMP community `public`, and a bypass that
#: sends a few hundred wrong passwords.
LEFT_OUT = ("mysql-empty-password", "ms-sql-empty-password",
            "mysql-vuln-cve2012-2122", "snmp-*")
LEFT_OUT_NOTE = (
    "Left out of this scan: nmap's checks that try a login (empty MySQL and "
    "SQL Server passwords, SNMP community `public`). "
    "A person can run them from the Ghosts page.")
_CREDENTIAL_ARG = re.compile(
    r"(?i)creds?\b|pass|user(?:name|db)?\b|communit|brute")
#: Script names, separated by commas. No expressions: the agent splits its
#: arguments at every space.
_SCRIPT_NAME = re.compile(r"\+?[A-Za-z0-9_.*-]+")


def _without(category: str) -> str:
    """A category less the scripts in LEFT_OUT, as one argument of nmap's."""
    return f"({category})" + "".join(f"and(not({s}))" for s in LEFT_OUT)


_WRAPPED = {_without(c): c for c in _CATEGORIES}


def _script_selection(value: str) -> str:
    out = []
    for part in filter(None, value.split(",")):
        part = _WRAPPED.get(part, part)          # a scan being run again
        if not _SCRIPT_NAME.fullmatch(part) or part.lower() in ("and", "or", "not"):
            raise LoginGuess("name nmap scripts one by one, separated by "
                             "commas, without `not`, a space or a path")
        name = part.lstrip("+").lower().removesuffix(".nse")
        if (name in _BRUTE_CATEGORIES or "brute" in name or any(
                fnmatch.fnmatchcase(s, name) for s in BRUTE_SCRIPTS)):
            raise LoginGuess(f"nmap's {name} scripts guess passwords")
        if name != "snmp-info" and any(
                fnmatch.fnmatchcase(name, s) or fnmatch.fnmatchcase(s, name)
                for s in LEFT_OUT):
            raise LoginGuess(f"nmap's {name} tries a login")
        out.append(_without(name) if name in _CATEGORIES else part)
    if not out:
        raise LoginGuess("--script names no script")
    return ",".join(out)


_CURATED = [s for s in nmapscripts.CURATED if s not in LEFT_OUT]


def ours(extra: str) -> bool:
    """Whether a task's `extra` is only what this module puts there, so that
    it is no reason to withhold what the task says."""
    return extra in (_NO_LOGINS, f"--script={_script_selection(','.join(_CURATED))}")


def _nmap(args: dict) -> str:
    """`extra` as a model may send it, with the login checks left out."""
    # Split as the agent splits it: a quote does not hold two words together.
    tokens = _agent_tokens(args.get("extra"))
    out: list[str] = []
    chosen = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        name, joined, value = tok.lstrip("-").partition("=")
        # nmap takes `_` for `-` in the name of an option.
        name = name.replace("_", "-") if tok.startswith("-") else ""
        if name == "script":
            if not joined:
                value, i = (tokens[i] if i < len(tokens) else ""), i + 1
            tok, chosen = f"--script={_script_selection(value)}", True
        elif name.startswith("script-args-"):
            raise LoginGuess("--script-args-file can carry a password list")
        elif name == "script-args":
            if not joined:
                value = tokens[i] if i < len(tokens) else ""
            if _CREDENTIAL_ARG.search(
                    re.sub(r"(?i)http\.useragent=[^,]*", "", value)):
                raise LoginGuess("--script-args names a login")
        out.append(tok)
    if chosen or nmapscripts.mode_of(args) in nmapscripts.RESTRICTED:
        return " ".join(out)
    # When the agent adds its own set, and when nmap adds `default`.
    if (args.get("technique") not in ("syn", "connect")
            or nmapscripts.aggressive(args) or {"-sV", "-A"} & set(out)):
        names = _CURATED
    elif any(map(nmapscripts.enables_scripts, out)):
        names = ["default"]
    else:
        return " ".join(out)
    return " ".join([*out, f"--script={_script_selection(','.join(names))}"])


def without_login_checks(args: dict) -> dict:
    """An nmap task's arguments with the checks in LEFT_OUT left out, whoever
    asked for it. For the standing orders (`automation.NMAP_LOGIN_CHECKS`)."""
    extra = _nmap(args)
    return {**args, "extra": extra} if extra else dict(args)


def _agent_tokens(extra) -> list[str]:
    return (" ".join(map(str, extra)) if isinstance(extra, list)
            else str(extra or "")).split()


def left_out(kind: str, args: dict | None) -> str | None:
    """What to say about a scan that ran without the login checks."""
    return (LEFT_OUT_NOTE if kind == "nmap"
            and f"and(not({LEFT_OUT[0]}))" in str((args or {}).get("extra"))
            else None)


# ---------------------------------------------------------------- any scanner
#: A name that holds a password, a code or a community string.
#: Whole names, and endings, once norm has left only letters.
_SECRET_WORDS = frozenset(
    ("pass", "pw", "psw", "pin", "code", "community", "mfa", "secret"))
_SECRET_ENDS = (
    "password", "passwd", "pwd", "passphrase", "passcode", "pincode", "otp",
    "verificationcode", "securitycode", "mfacode", "authcode", "logincode",
    "smscode", "communitystring")
_USER_WORDS = frozenset(("user", "uid", "login", "log", "email", "mail",
                         "account", "name"))
_USER_ENDS = ("username", "userid", "loginid", "useremail")
_PAIR = re.compile(
    r"""["']?([A-Za-z_][\w.$:\[\]-]{0,80})["']?[ \t]*[:=][ \t]*"""
    r"""(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^"'&;,\s<>}\])]*))""")
_XML = re.compile(r"<(?:\w+:)?(\w{1,80})(?:\s[^<>]*)?>([^<>]*)</")
_PART = re.compile(r'(?i)\bname="([^"\r\n]{1,80})"')
_BASIC = re.compile(
    r"(?im)\b(?:proxy-)?authorization[\"']?[ \t]*[:=][ \t]*[\"']?basic[ \t]+"
    r"([A-Za-z0-9+/=_-]*)")
_USERINFO = re.compile(r"://[^/\s@:]{1,256}:[^/\s@]{0,256}@")
#: Command line tools whose purpose is guessing, and the usual lists.
_TOOLS = re.compile(
    r"(?i)\b(?:hydra|medusa|ncrack|patator|crowbar|crackmapexec|netexec|nxc|"
    r"kerbrute|onesixtyone|wpscan|brutespray|sshpass|rockyou|"
    r"seclists?/passwords|default-passwords)\b")


def norm(name: str) -> str:
    name = re.split(r"[.$:\[]", name.rstrip("]"))[-1]
    return re.sub(r"[^a-z]", "", name.lower())


def _secret_name(name: str) -> bool:
    return name in _SECRET_WORDS or name.endswith(_SECRET_ENDS)


def secret_name(name: str) -> bool:
    """Whether a field of this name holds a password, a code or the like."""
    return _secret_name(norm(name))


def _user_name(name: str) -> bool:
    return name in _USER_WORDS or name.endswith(_USER_ENDS)


def _json_leaves(value, name: str = ""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _json_leaves(v, str(k))
    elif isinstance(value, list):
        for v in value:
            yield from _json_leaves(v, name)
    elif value is not None:
        yield name, str(value)


def _pairs(body: str):
    """(name, value) for whatever shape the login was written in."""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        doc = None
    if isinstance(doc, (dict, list)):
        for name, value in _json_leaves(doc):
            yield name, value
            if name == "query":                 # GraphQL, values written in
                yield from ((m[1], m[2] or m[3] or m[4] or "")
                            for m in _PAIR.finditer(value))
        return
    # A multipart field: its name, then a blank line, then its value.
    blocks = body.split("\n\n")
    for head, value in zip(blocks, blocks[1:], strict=False):
        if named := _PART.findall(head):
            yield named[-1], value.split("\n", 1)[0]
    for m in _XML.finditer(body):
        yield m[1], m[2]
    for chunk in body.split("&"):
        name, eq, value = chunk.partition("=")
        if eq and "\n" not in name:
            yield unquote_plus(name), unquote_plus(value)


def task_args(kind: str, args: dict | None) -> dict:
    """A task's arguments as a model may send them. LoginGuess if not."""
    args = dict(args or {})
    if not by_model():
        return args
    kind = kind.strip().lower()
    extra = args.get("extra")
    if kind == "nmap" and (extra := _nmap(args)):
        args["extra"] = extra
    # With its name: a header can be written as {"Authorization": "Basic ..."}.
    words = "\n".join(f"{k}: {v}" for k, v in _json_leaves(args))
    if _USERINFO.search(words) or _BASIC.search(words):
        raise LoginGuess("a task's arguments hold a login. A credential for "
                         "a host belongs in Credentials; scans use it from "
                         "there")
    if kind != "nmap" and any(
            _secret_name(norm(m[1])) and (m[2] or m[3] or m[4])
            for m in _PAIR.finditer(unquote_plus(" ".join(_agent_tokens(extra))))):
        raise LoginGuess("a scanner's flags hold a password")
    if kind == "shell" and _TOOLS.search(words):
        raise LoginGuess("the command runs a password guessing tool")
    if kind.startswith("nuclei"):
        args["extra"] = nuclei_extra(extra)
    return args


# ------------------------------------------------------------------- replays
#: Different logins a model may send in a day. A person's count too: what
#: matters to the account is how many arrived.
PER_LOGIN = 3
PER_HOST = 6
WINDOW = timedelta(hours=24)
_REQUEST_LINE = re.compile(
    r"(?m)^([A-Z]{3,10}) (\S+) HTTP/\d", re.ASCII)


def _endpoint(target: str) -> str:
    """One name for one form, however its path is spelled."""
    path = unquote(re.sub(r"^\w+://[^/]*", "", target).split("?", 1)[0])
    path = "/".join(p.split(";", 1)[0] for p in path.split("/"))
    return posixpath.normpath("/" + path.strip("/").lower())


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def attempts(raw: str) -> set[tuple[str, str]]:
    """The logins in these request bytes: (endpoint, digest of the login).

    Every request in them, since a second can follow the first, and every
    value where one request lists several.
    """
    raw = (raw or "").replace("\r\n", "\n")
    starts = list(_REQUEST_LINE.finditer(raw))
    out: set[tuple[str, str]] = set()
    for i, m in enumerate(starts):
        chunk = raw[m.end():starts[i + 1].start() if i + 1 < len(starts) else None]
        head, _, body = chunk.partition("\n\n")
        where = _endpoint(m[2])
        for b in _BASIC.finditer(head):
            out.add((where, _digest("basic", b[1])))
        secrets: dict[str, list[str]] = {}
        users: dict[str, list[str]] = {}
        for name, value in [*_pairs(m[2].partition("?")[2]), *_pairs(body.strip())]:
            key = norm(name)
            if _secret_name(key):
                secrets.setdefault(key, []).append(value)
            elif _user_name(key):
                users.setdefault(key, []).append(value)
        both = {**users, **secrets}
        for n in range(max(map(len, both.values()), default=0) if secrets else 0):
            out.add((where, _digest(*sorted(
                (k, v[min(n, len(v) - 1)]) for k, v in both.items()))))
    return out


def opened(urls: list[str]) -> str:
    """The pages a browser script opens, as `attempts` reads requests."""
    return "".join(f"GET {url.strip().replace(' ', '%20')} HTTP/1.1\r\n\r\n" for url in urls)


def _sent(kind: str, doc: dict) -> str:
    if kind == "browse":
        from . import browse
        return opened(browse.pages(str(doc.get("dest_url") or ""), doc.get("steps")))
    return base64.b64decode(doc.get("raw_b64") or "").decode("utf-8", "replace")


async def replay_refusal(session: AsyncSession, project_id: int, host: str,
                         raw: str) -> str | None:
    """Why a model may not send this request, or None."""
    if not by_model():
        return None
    new = attempts(raw)
    if not new:
        return None
    # Two at once would each see the other's as not sent yet.
    await session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                          {"k": f"login:{project_id}:{host}"})
    sent: set[tuple[str, str]] = set()
    for kind, args in (await session.execute(
            select(AgentTask.kind, AgentTask.args).where(
                AgentTask.project_id == project_id,
                AgentTask.kind.in_(("replay", "browse")),
                AgentTask.created_at >= datetime.now(UTC) - WINDOW))).all():
        try:
            doc = json.loads(args or "{}")
            if str(doc.get("host", "")).lower() == host.lower():
                sent |= attempts(_sent(kind, doc))
        except (ValueError, binascii.Error):
            continue
    total = sent | new
    if new <= sent:
        return None
    if len(total) > PER_HOST or any(
            sum(e == where for e, _ in total) > PER_LOGIN for where, _ in new):
        return (f"this would be password guessing: a model may send at most "
                f"{PER_LOGIN} different logins to one form and {PER_HOST} to "
                f"one host in a day. A person can go on from the web page's "
                f"replay view")
    return None


_SCRIPT_LOGIN = re.compile(
    r"(?i)authorization[\"'\]]{0,2}[ ]{0,4}[:,=][ ]{0,4}[bf]?[\"']{0,3}[ ]{0,4}basic"
    r"|basicauth|\bauth[ ]{0,4}=[ ]{0,4}\("
    r"|\bcurl\b[^\n]{0,400}?\s(?:-[a-z]{0,8}u|--user|--digest|--ntlm)\b")


def in_script(script: str) -> bool:
    """Whether a proof script names a guessing tool or a password list, or
    signs in with a login of its own."""
    return (_TOOLS.search(script or "") is not None
            or _SCRIPT_LOGIN.search(script or "") is not None)
