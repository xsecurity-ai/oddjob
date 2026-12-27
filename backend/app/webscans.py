"""What the Ghost's own web checks are run against, and when.

Five kinds run from what other scans found rather than from a list of
hosts (`ghost/internal/tasks/webcheck.go` and beside it):

    params       a page that answered      -> parameters nothing links to
    xss          a page with parameters    -> does a value run as script
    jwt          a captured token          -> what the token says of itself
    jwt_active   a token sent in a request -> is its signature checked there
    graphql      a GraphQL-looking URL     -> what the endpoint gives away

`sweep` reads the web addresses that changed since it last looked and
records one `ScanCandidate` per thing worth checking. The row is the
dedupe: a page seen a thousand times is one candidate, and the same page
with a new parameter, or the same host with a different sort of token, is
a new one. The standing orders then queue candidates a few at a time.

A read of every address in the project each minute is what this avoids
(#516): the position is kept in `Project.scan_cursor`, and nothing is read
while every one of these orders is off.

**A token is never stored on a task or a candidate.** Both hold the id of
the exchange it is in. `for_handover` takes the token out of that exchange
when a Ghost collects the task, and only for the URL it was seen on.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from sqlalchemy import and_, case, exists, func, or_, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from . import roe, trafficcrypto
from .cooperate import Slicer
from .models import AgentTask, Project, ScanCandidate, Target, WebAddress, utcnow
from .noise import pacing_for
from .scopegate import as_host
from .software import WEB_CHANGED
from .targetshare import in_project

WEB_CHECKS = ("params", "xss", "jwt", "jwt_active", "graphql")
JWT_KINDS = ("jwt", "jwt_active")
#: Every kind here that sends requests of its own, so the project's noise
#: profile sets its rate at hand-over.
PACED_KINDS = frozenset({"params", "xss", "jwt_active", "graphql", "smb_shares", "browse"})

#: How many tasks of one kind the standing orders keep waiting, and how
#: many they start in a day. The settings page says both numbers.
MAX_WAITING = 50
MAX_PER_DAY = 500

#: Addresses read per cycle, in rounds of `ROUND`.
SWEEP_ROWS = 5000
ROUND = 500
#: Not read until this old: a row's time is set before its transaction
#: commits, and a position moved past it would skip it for good.
SETTLED = timedelta(minutes=2)
#: How much of a request and a response is searched for a token.
_REQ_READ, _RESP_READ = 64_000, 256_000

_STATIC = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|"
    r"pdf|zip|gz|tgz|rar|7z|exe|dmg|docx?|xlsx?|pptx?|csv|txt|xml|rss)$", re.IGNORECASE)
_GRAPHQL = re.compile(r"/(?:graphql|graphiql|gql)(?:/|$)", re.IGNORECASE)
_VARIES = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,})$", re.IGNORECASE)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,4000}\.eyJ[A-Za-z0-9_-]{2,8000}\.[A-Za-z0-9_-]{0,2000}")


# --------------------------------------------------------------- tokens
@dataclass(frozen=True)
class Token:
    value: str
    #: "header", "cookie" or "query" for one the client sent, "response"
    #: for one the server sent.
    where: str
    name: str = ""
    prefix: str = ""

    @property
    def fingerprint(self) -> str:
        """As the Ghost writes it, so the two can be matched."""
        return hashlib.sha256(self.value.encode()).hexdigest()[:12]

    @property
    def shape(self) -> str:
        """The same for every token one issuer makes the same way: a login
        gives a new token each time, and that is not a new thing to check."""
        parts = []
        for part in self.value.split(".")[:2]:
            try:
                doc = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            except (ValueError, binascii.Error):
                return ""
            parts.append(doc if isinstance(doc, dict) else {})
        head, claims = parts
        return json.dumps([head.get("alg"), head.get("kid"), claims.get("iss"),
                           sorted(claims)], default=str, sort_keys=True)


def tokens(url: str, request: str | None, response: str | None) -> list[Token]:
    """The JSON Web Tokens in one exchange, those sent by the client first."""
    out: dict[str, Token] = {}

    def add(t: Token) -> None:
        if t.value not in out and len(out) < 10 and t.shape:
            out[t.value] = t

    head = (request or "")[:_REQ_READ].replace("\r\n", "\n").split("\n\n", 1)[0]
    for line in head.split("\n")[1:]:
        name, _, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if name.lower() == "cookie":
            for pair in value.split(";"):
                key, _, v = pair.strip().partition("=")
                if _JWT.fullmatch(v):
                    add(Token(v, "cookie", key))
        elif m := _JWT.search(value):
            # Only a header that is a token and at most a word before it.
            word = value[:m.start()]
            if m.end() == len(value) and re.fullmatch(r"(?:[A-Za-z-]+ )?", word):
                add(Token(m.group(), "header", name, word))
    for key, v in parse_qsl(urlsplit(url).query):
        if _JWT.fullmatch(v):
            add(Token(v, "query", key))
    for m in _JWT.finditer((response or "")[:_RESP_READ]):
        add(Token(m.group(), "response"))
    return list(out.values())


def without_tokens(url: str) -> str:
    """The URL with every token taken out, for a task's stored arguments."""
    if "eyJ" not in unquote(url):
        return url
    u = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True)
             if not _JWT.search(v)]
    return _JWT.sub("REMOVED", urlunsplit((u.scheme, u.netloc, u.path, urlencode(query), "")))


# ----------------------------------------------------------- candidates
@dataclass(frozen=True)
class Found:
    kind: str
    key: str
    url: str
    #: Which token of the exchange, for the two token kinds.
    token: str | None = None


def _page(url: str) -> tuple[str, str] | None:
    """(where, path) with the parts that vary per record folded together, so
    ten thousand product pages are one page."""
    try:
        u = urlsplit(url)
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.netloc:
        return None
    path = "/".join("{n}" if _VARIES.match(p) else p for p in (u.path or "/").split("/"))
    return f"{u.scheme}://{u.netloc}".lower(), path


def classify(url: str, method: str | None, status: int | None,
             content_type: str | None, crawled: bool,
             request: str | None = None, response: str | None = None) -> list[Found]:
    """What one web address is worth checking for. Pure."""
    page = _page(url)
    if page is None:
        return []
    where, path = page
    out: list[Found] = []
    get = (method or "GET").upper() == "GET"
    answered = crawled and (status is None or 200 <= status < 300)
    ctype = (content_type or "").split(";")[0].strip().lower()
    clean = without_tokens(url)
    if _GRAPHQL.search(path) and status != 404:
        out.append(Found("graphql", where + path, urlunsplit((*urlsplit(url)[:3], "", ""))))
    elif get and answered and not _STATIC.search(path):
        names = sorted({k for k, _ in parse_qsl(urlsplit(clean).query, keep_blank_values=True)})
        html = ctype in ("", "text/html", "application/xhtml+xml")
        if html or ctype.endswith("json"):
            out.append(Found("params", where + path, clean))
        if html and names:
            out.append(Found("xss", " ".join([where + path, *names]), clean))
    for t in tokens(url, request, response):
        host = where.split("://", 1)[1]
        out.append(Found("jwt", f"{host} {t.shape}", clean, t.fingerprint))
        # Where it was sent, answered, and by a request that only reads.
        if t.where != "response" and get and answered:
            out.append(Found("jwt_active", f"{host} {t.shape}", clean, t.fingerprint))
    return out


def wanted(pr: Project) -> set[str]:
    """The kinds this project's standing orders ask for."""
    out = {k for k in ("params", "xss", "graphql") if getattr(pr, f"auto_{k}", False)}
    jwt = getattr(pr, "auto_jwt", None) or "off"
    if jwt != "off":
        out.add("jwt")
    if jwt == "active":
        out.add("jwt_active")
    return out


def _cursor(raw: str | None) -> tuple[set[str], datetime | None, int]:
    try:
        kinds, at, wid = (raw or "").split("|")
        return set(kinds.split(",")), datetime.fromisoformat(at), int(wid)
    except ValueError:
        return set(), None, 0


async def sweep(session: AsyncSession, pr: Project, limit: int = SWEEP_ROWS) -> int:
    """Record what the addresses changed since last time are worth checking
    for. -> how many were read. Starts over when a kind is switched on, so
    an order covers what was found before it."""
    want = wanted(pr)
    if not want:
        return 0
    had, at, after = _cursor(pr.scan_cursor)
    if not want <= had:
        at, after = None, 0
    else:
        want = had
    bodies = bool(want & set(JWT_KINDS))
    cols = [WebAddress.id, WEB_CHANGED, WebAddress.url, WebAddress.method,
            WebAddress.status_code, WebAddress.content_type, WebAddress.crawled]
    if bodies:
        # Sealed bodies have to be opened to be searched; the database
        # rules the plain ones out without sending them.
        cols += [case((WebAddress.request.contains("eyJ"),
                       func.left(WebAddress.request, _REQ_READ))),
                 case((WebAddress.response.contains("eyJ"),
                       func.left(WebAddress.response, _RESP_READ))),
                 WebAddress.request_enc, WebAddress.response_enc,
                 WebAddress.enc_alg, WebAddress.enc_key_id]
    before = utcnow() - SETTLED
    read, slicer = 0, Slicer()
    while read < limit:
        q = (select(*cols).join(Target, Target.id == WebAddress.target_id)
             .where(in_project(pr.id), before >= WEB_CHANGED)
             .order_by(WEB_CHANGED, WebAddress.id).limit(ROUND))
        if at is not None:
            q = q.where(at <= WEB_CHANGED, tuple_(WEB_CHANGED, WebAddress.id) > tuple_(at, after))
        rows = (await session.execute(q)).all()
        new: dict[tuple[str, str], dict] = {}
        for r in rows:
            await slicer.tick()
            req = resp = None
            if bodies:
                try:
                    req = trafficcrypto.reveal_columns(r[7], r[9], r[11], r[12])
                    resp = trafficcrypto.reveal_columns(r[8], r[10], r[11], r[12])
                except trafficcrypto.WebBodyDecryptError:
                    req = resp = None    # sealed under a key this server lost
            for f in classify(*r[2:7], req, resp):
                if f.kind in want:
                    key = hashlib.sha256(f.key.encode("utf-8", "surrogatepass")).hexdigest()
                    new.setdefault((f.kind, key), {
                        "project_id": pr.id, "kind": f.kind, "subject_key": key,
                        "url": f.url, "web_id": r[0], "token": f.token,
                        "created_at": utcnow(), "updated_at": utcnow()})
        if new:
            await session.execute(pg_insert(ScanCandidate).values(list(new.values()))
                                  .on_conflict_do_nothing())
        if rows:
            at, after = rows[-1][1], rows[-1][0]
        elif at is None:
            at = before
        pr.scan_cursor = f"{','.join(sorted(want))}|{at.isoformat()}|{after}"
        await session.commit()
        read += len(rows)
        if len(rows) < ROUND:
            break
    return read


async def room(session: AsyncSession, project_id: int, kinds: set[str]) -> dict[str, int]:
    """How many more of each kind may be queued now, under both limits. Tasks
    queued by hand count: they use the same Ghosts."""
    if not kinds:
        return {}
    have = {k: (int(w), int(d)) for k, w, d in (await session.execute(
        select(AgentTask.kind,
               func.count().filter(AgentTask.status == "queued"),
               func.count().filter(AgentTask.created_at > utcnow() - timedelta(days=1)))
        .where(AgentTask.project_id == project_id, AgentTask.kind.in_(tuple(kinds)))
        .group_by(AgentTask.kind))).all()}
    return {k: max(0, min(MAX_WAITING - have.get(k, (0, 0))[0],
                          MAX_PER_DAY - have.get(k, (0, 0))[1])) for k in kinds}


async def pending(session: AsyncSession, pr: Project) -> list[ScanCandidate]:
    """The candidates not checked yet, for the kinds that are on and that the
    rules of engagement allow. More than fit, because the scope gate has not
    been asked."""
    out: list[ScanCandidate] = []
    kinds = {k for k in wanted(pr) if roe.refusal(pr, k) is None}
    # Queued and then cancelled before a Ghost took it: nothing was sent.
    unsent = exists().where(AgentTask.id == ScanCandidate.task_id,
                            AgentTask.status == "cancelled",
                            AgentTask.claimed_at.is_(None))
    for kind in sorted(kinds):
        out += (await session.execute(
            select(ScanCandidate).where(
                ScanCandidate.project_id == pr.id, ScanCandidate.kind == kind,
                or_(ScanCandidate.queued_at.is_(None),
                    and_(ScanCandidate.task_id.is_not(None), unsent)))
            .order_by(ScanCandidate.looked_at.nulls_first(), ScanCandidate.id)
            .limit(MAX_WAITING * 4))).scalars().all()
    return out


async def passed_over(session: AsyncSession, ids: list[int]) -> None:
    """Move refused candidates to the back, so they do not hold up the rest."""
    if ids:
        await session.execute(update(ScanCandidate).where(ScanCandidate.id.in_(ids))
                              .values(looked_at=utcnow()))


async def already_done(session: AsyncSession, ids: list[int]) -> None:
    """Settle candidates somebody has checked by hand."""
    if ids:
        await session.execute(update(ScanCandidate).where(ScanCandidate.id.in_(ids))
                              .values(queued_at=utcnow(), task_id=None))


# ------------------------------------------------------------ the tasks
class WebScanArgError(ValueError):
    """The task cannot be queued as asked."""


def prepare(kind: str, args: dict | None) -> dict:
    """Check a task's arguments before it is stored."""
    args = dict(args or {})
    if kind in JWT_KINDS:
        if args.get("token"):
            raise WebScanArgError(
                "do not put a token in the task, where it would be stored: give `web_id`, "
                "the captured request it is in, and the server fills it in when a Ghost "
                "collects the task")
        if not isinstance(args.get("web_id"), int) or isinstance(args.get("web_id"), bool):
            raise WebScanArgError(
                f"a {kind} task needs `web_id`: the captured request that holds the token")
        targets = args.get("targets")
        if isinstance(targets, str):
            targets = targets.split()
        if not isinstance(targets, list) or len(targets) != 1 or "://" not in str(targets[0]):
            raise WebScanArgError(
                f"a {kind} task needs one URL in `targets`: the one the token was seen on")
        args["targets"] = [without_tokens(str(targets[0]))]
    return args


async def for_handover(session: AsyncSession, pr: Project | None, kind: str, args: dict) -> dict:
    """What the Ghost is sent on top of the stored arguments: the rate the
    project allows, and the token, read from its exchange now."""
    if kind in PACED_KINDS and pr is not None and not args.get("rps"):
        args = {**args, "rps": pacing_for(pr.noise_profile).rate}
    if kind not in JWT_KINDS or pr is None:
        return args
    args = {k: v for k, v in args.items() if not k.startswith("token")} | {
        "token_id": args.get("token_id")}
    row = (await session.execute(
        select(WebAddress).join(Target, Target.id == WebAddress.target_id)
        .where(WebAddress.id == args.get("web_id"), in_project(pr.id)))).scalars().first()
    if row is None:
        return args                 # the Ghost says there was no token
    try:
        found = tokens(row.url, trafficcrypto.reveal(row, "request"),
                       trafficcrypto.reveal(row, "response"))
    except trafficcrypto.WebBodyDecryptError:
        return args
    if kind == "jwt_active":
        found = [t for t in found if t.where != "response"]
    if args["token_id"]:
        found = [t for t in found if t.fingerprint == args["token_id"]]
    target = str((args.get("targets") or [""])[0])
    # The scope gate cleared the stored target. The token goes to the page it
    # was seen on, and only when that is the same place.
    if not found or urlsplit(target)[:2] != urlsplit(row.url)[:2] or not as_host(target):
        return args
    t = found[0]
    args = {**args, "targets": [without_tokens(row.url)], "token": t.value}
    if t.where != "response":
        args |= {"token_in": t.where, "token_name": t.name, "token_prefix": t.prefix}
    return args
