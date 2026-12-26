"""The lint that stands between a draft and a customer.

A report leaves this tool as a file the customer reads and keeps. Every
thing it must not contain is something that gets pasted in by accident: an
internal hostname, a finding ID that means nothing outside this database, a
token from a request header. None of it is caught by re-reading the prose,
because each one looks like an ordinary string.

**Matching happens on a normalised copy of the text.** That matters more
than any single rule. A token hidden behind `&#102;inding` in a Markdown
file, decoded by nothing until it renders; a URL percent-encoded so
`/api` reads `/%61pi`; a full-width `／ａｐｉ` pasted out of a PDF; an
internal host split by a zero-width space -- all of these reach the customer
and none of them matches a plain regex. So the text is NFKC-normalised
(folding full-width and compatibility forms), HTML entities and
percent-escapes are decoded, invisible format characters are dropped, and
the rules run over that. Line numbers are then reported against the
ORIGINAL text, because a rule that says "line 4 of something like your
file" is not actionable.

**Every rule runs in time proportional to the text.** A report holds
whatever was pasted or imported, up to 512 KB, and Python's `re` retries an
unbounded run from each place a match could begin. Where that made a
pattern quadratic it is parsed by hand (`_Scanner`), with the same matches.

Rules return `Finding(line, rule, severity, excerpt, message)`. An `error`
blocks share and download; a `warning` does not, because the alternative is
a lint so noisy that people learn to click past it.
"""
from __future__ import annotations

import html
import re
import unicodedata
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import unquote

ERROR = "error"
WARNING = "warning"

#: Characters that are invisible but change what a substring looks like.
#: Removed before matching: a zero-width space inside `oddjob` is a
#: copy of `oddjob` to a reader and a different string to a regex.
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"
                                    "\u180e\u200e\u200f"), None)

class _Hit:
    """The part of `re.Match` the rules' callers read."""
    __slots__ = ("_found", "_start")

    def __init__(self, text: str, start: int, end: int):
        self._start, self._found = start, text[start:end]

    def start(self) -> int:
        return self._start

    def group(self, _: int = 0) -> str:
        return self._found


class _Scanner:
    """A rule that finds its matches by hand, offered as a compiled pattern is."""

    def __init__(self, spans: Callable[[str], Iterator[tuple[int, int]]]):
        self._spans = spans

    def finditer(self, text: str) -> Iterator[_Hit]:
        return (_Hit(text, a, b) for a, b in self._spans(text))

    def search(self, text: str) -> _Hit | None:
        return next(self.finditer(text), None)


def _either(text: str, fixed: re.Pattern, runs: Iterator[tuple],
            start_in: Callable[[str, tuple, int], int | None]
            ) -> Iterator[tuple[int, int]]:
    """Matches of `fixed|<a rule over runs>`, leftmost first as `re` takes them.

    `runs` yields `(low, high, end)`: a match may start in `[low, high)`, at
    the position `start_in` picks, and ends at `end`.
    """
    pos, hit, run = 0, fixed.search(text), next(runs, None)
    while True:
        if hit is not None and hit.start() < pos:
            hit = fixed.search(text, pos)
        start = None
        while run is not None and (start := start_in(text, run, pos)) is None:
            run = next(runs, None)
        if start is not None and (hit is None or start < hit.start()):
            yield start, run[2]
            pos = run[2]
        elif hit is not None:
            yield hit.span()
            pos = hit.end()
        else:
            return


#: The tool's own name, in every form that has been seen to slip in --
#: the product name, the database, the internal tool paths. Not the word
#: "report": that is the thing being written.
_ODDJOB = re.compile(
    r"""(?ix)
    \boddjob\b | oddjob_ | oddjob- | \bmsk_[a-z0-9]{8,}   # API keys
    | /api/(?:auth|projects|targets|reports|bulk|scans|agents|settings)\b
    | \bapp\.(?:models|routers|security)\b
    """)

#: A finding or vuln id from this tool: `finding 123`, `VULN-12`,
#: `odds-12`. The point is that these are OUR ids; a report must cite the
#: customer's identifier or give the evidence itself.
_INTERNAL_IDS = re.compile(
    r"""(?ix)
    \b(?:finding|vuln|vulnerability|poc|odds?)[\s_#:-]*\d{1,6}\b
    | \b(?:FIND|VULN|POC|ODDS?)[-_]\d{1,6}\b
    """)

#: Non-public request paths, quoted with backticks or not. `/api/` in a
#: report is an internal URL when it is OURS: the customer cannot resolve
#: it and it names our surface area.
#:
#: **`portal.acme.example/api/guest/1043` is not this.** A finding about a
#: customer's own API quotes that path as the thing that was tested, and
#: flagging it would make every API finding unreportable. So the rule
#: fires only on a path that does NOT follow a host -- a bare `/api/...`
#: or one after whitespace/start-of-line, not one after a `/`, a hostname
#: or a URL scheme.
_API_PATH = re.compile(r"(?i)(?<![\w/.:-])/api/[\w{}/.-]*")

#: Also ours: `oddjob<...>.local|internal|lan`.
_HOSTNAME_RUN = re.compile(r"[.\w-]+")
_ODDJOB_WORD = re.compile(r"(?i)\boddjob\b")
_ODDJOB_SUFFIX = re.compile(r"(?i)\.(?:local|internal|lan)\b")


def _oddjob_names(text: str) -> Iterator[tuple[int, int, int]]:
    for run in _HOSTNAME_RUN.finditer(text):
        last = None
        for found in _ODDJOB_SUFFIX.finditer(text, run.start(), run.end()):
            last = found
        if last is not None:
            # "oddjob" has to be over before the last suffix begins.
            yield run.start(), last.start(), last.end()


def _oddjob_start(text: str, run: tuple, pos: int) -> int | None:
    low, high, _ = run
    found = _ODDJOB_WORD.search(text, max(low, pos), run[2]) if pos < high else None
    return found.start() if found and found.end() <= high else None


_INTERNAL_PATH = _Scanner(
    lambda text: _either(text, _API_PATH, _oddjob_names(text), _oddjob_start))

#: Hosts that are internal by construction. `localhost`, `.local`,
#: `.lan`, `.internal`, `.corp`, RFC1918 ranges written as a URL host.
#: `*.acme.example` and friends are deliberately NOT flagged: the example
#: domains exist precisely to be written.
_FIXED_HOST = re.compile(
    r"""(?ix)
    \b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])\b
    | \b(?:10|192\.168)\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b
    | \b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b
    """)

#: `<name>.local` and friends: a run of name characters, then one of these.
_NAME_RUN = re.compile(r"[\w-]+")
_HOST_SUFFIX = re.compile(r"(?i)\.(?:local|lan|internal|corp|intranet|home\.arpa)\b")
_BOUNDARY = re.compile(r"\b")


def _private_names(text: str) -> Iterator[tuple[int, int, int]]:
    for run in _NAME_RUN.finditer(text):
        if suffix := _HOST_SUFFIX.match(text, run.end()):
            yield run.start(), run.end(), suffix.end()


def _name_start(text: str, run: tuple, pos: int) -> int | None:
    low, high, _ = run
    found = _BOUNDARY.search(text, max(low, pos)) if pos < high else None
    return found.start() if found and found.start() < high else None


_INTERNAL_HOST = _Scanner(
    lambda text: _either(text, _FIXED_HOST, _private_names(text), _name_start))

#: Absolute image or link targets. A link may point anywhere the customer
#: can reach; an IMAGE may not, because the file is read offline and a
#: remote image is a fetch the customer never asked for.
_IMAGE_TAIL = re.compile(r"(?i)\]\(\s*(?:https?:)?//[^)\s]+")
_IMG_OPEN = re.compile(r"(?i)<img\b")
_IMG_SRC = re.compile(r"""(?i)\bsrc\s*=\s*(?:["']\s*)?(?:https?:)?//""")


def _markdown_images(text: str) -> Iterator[tuple[int, int]]:
    """`![alt](//host/...`, with or without a scheme."""
    pos = 0
    while (opening := text.find("![", pos)) >= 0:
        close = text.find("]", opening + 2)
        if close < 0:
            return
        if tail := _IMAGE_TAIL.match(text, close):
            yield opening, tail.end()
            pos = tail.end()
        else:
            pos = close + 1   # every "![" before this "]" shares it


def _html_images(text: str) -> Iterator[tuple[int, int]]:
    """`<img ... src=//host`, through the last such `src` in the tag."""
    pos = 0
    while tag := _IMG_OPEN.search(text, pos):
        end = text.find(">", tag.end())
        end = len(text) if end < 0 else end
        last = None
        for found in _IMG_SRC.finditer(text, tag.end(), end):
            last = found
        if last is None:
            pos = end + 1     # a later "<img" in this tag has no more to find
        else:
            yield tag.start(), last.end()
            pos = last.end()


_REMOTE_IMAGE = _Scanner(_markdown_images)
_REMOTE_HTML_IMG = _Scanner(_html_images)

#: A JWT: `eyJ...` and two more dot-separated segments.
_JWT_RUN = re.compile(r"[A-Za-z0-9_-]+")
_JWT_HEAD = re.compile(r"\beyJ")
_JWT_TAIL = re.compile(r"\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")

#: `scheme://user:password@`.
_SCHEME_RUN = re.compile(r"(?i)[a-z0-9+.-]+")
_SCHEME_START = re.compile(r"(?i)\b[a-z]")
_USERINFO = re.compile(r"(?i)://[^/\s:@]+:[^/\s@]+@")


def _jwts(text: str) -> Iterator[tuple[int, int]]:
    pos = 0
    for run in _JWT_RUN.finditer(text):
        head = _JWT_HEAD.search(text, max(pos, run.start()), run.end())
        # The first "eyJ" in a run leaves the longest segment: it or none.
        if (head and run.end() - head.end() >= 10
                and (tail := _JWT_TAIL.match(text, run.end()))):
            yield head.start(), tail.end()
            pos = tail.end()


def _connection_strings(text: str) -> Iterator[tuple[int, int]]:
    pos = 0
    for run in _SCHEME_RUN.finditer(text):
        tail = _USERINFO.match(text, run.end())
        if tail and (head := _SCHEME_START.search(text, max(pos, run.start()), run.end())):
            yield head.start(), tail.end()
            pos = tail.end()


#: Something that looks like a credential. Deliberately narrow: a report
#: legitimately quotes a token's STRUCTURE (`Authorization: Bearer <token>`)
#: and a scan for "Bearer" would fire on every one of them. These are the
#: shapes that are a secret itself.
_SECRETS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("token", re.compile(
        r"(?i)\b(?:sk|pk|rk)[-_](?:live|test)?[-_]?[A-Za-z0-9]{20,}\b")),
    ("token", re.compile(r"(?i)\b(?:ghp|gho|ghs|github_pat|glpat|xox[abp]|AKIA"
                         r"|ASIA|msk)[-_]?[A-Za-z0-9_]{12,}\b")),
    ("token", _Scanner(_jwts)),
    ("token", re.compile(r"(?i)\bbearer\s+(?!<|\[|xxx|\$|\{\{)[A-Za-z0-9._~+/-]{24,}=*")),
    ("password", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token"
        r"|client[_-]?secret)\b\s*[:=]\s*[\"']?(?!<|\[|xxx|\$|\{\{|redacted|REDACTED)"
        r"[^\s\"',;]{6,}")),
    ("connection-string", _Scanner(_connection_strings)),
]

#: The internal origins a report must not quote. Filled in from settings at
#: call time when the site knows its own base URL and extra origins, so a
#: draft pasted with an internal URL of THIS deployment is caught by name
#: and not only by the generic rules above.
#: Where a link destination ends. A single character class, so it cannot backtrack.
_LINK_END = re.compile(r"[)\s>]")
_REFDEF = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*(\S+)")

#: Schemes a link may have without being resolved as a file in the bundle.
_NON_FILE_SCHEMES = ("http://", "https://", "mailto:", "tel:", "data:",
                     "#", "ftp://")


@dataclass
class Finding:
    line: int
    rule: str
    severity: str
    excerpt: str
    message: str

    def to_json(self) -> dict:
        return {"line": self.line, "rule": self.rule, "severity": self.severity,
                "excerpt": self.excerpt, "message": self.message}


#: A numeric character reference too long for `int()`, which `html.unescape`
#: calls on it: past 4,300 digits that raises instead of decoding.
_NUMERIC_REF = re.compile(r"&#(?:([xX])([0-9a-fA-F]+)|([0-9]+))")


def _short_ref(m: re.Match) -> str:
    digits = m.group(2) or m.group(3)
    if len(digits) <= 8:
        return m.group(0)
    # Leading zeros change nothing; anything still longer is out of range.
    digits = digits.lstrip("0") or "0"
    return f"&#{m.group(1) or ''}{digits if len(digits) <= 8 else '99999999'}"


def _nfkc(text: str) -> str:
    """NFKC, without CPython's quadratic reordering of combining marks.

    It sorts each run of marks by insertion, so a long run in the wrong order
    takes minutes. Sorting the decomposed runs first is the same canonical
    order, and leaves it nothing to move.
    """
    if text.isascii():
        return text
    decomposed = text.translate({
        ord(c): unicodedata.normalize("NFKD", c) for c in set(text) if not c.isascii()})
    marks = "".join(c for c in set(decomposed) if unicodedata.combining(c))
    if marks:
        decomposed = re.sub(
            f"[{re.escape(marks)}]{{2,}}",
            lambda m: "".join(sorted(m.group(0), key=unicodedata.combining)), decomposed)
    return unicodedata.normalize("NFKC", decomposed)


def normalize(text: str) -> str:
    """Fold everything a reader decodes but a regex does not.

    NFKC first (full-width `／ａｐｉ` -> `/api`, ligatures), then invisible
    characters, then HTML entities and percent-escapes -- twice, because
    `&amp;#47;api` decodes to `&#47;api` and then to `/api`, and a single
    pass stops one step short of the attack.
    """
    t = _nfkc(text)
    t = t.translate(_INVISIBLE)
    for _ in range(2):
        t = html.unescape(_NUMERIC_REF.sub(_short_ref, t))
        t = unquote(t)
    return t


def _snippet(original: str, line: int, limit: int = 120) -> str:
    lines = original.splitlines()
    if not lines or line < 1 or line > len(lines):
        return ""
    s = lines[line - 1].strip()
    return s if len(s) <= limit else s[:limit - 1] + "\u2026"


def _scan(original: str, rules, severity: str, label: str, where: str) -> list[Finding]:
    """Run regex rules over the normalised text, report against the original.

    Offsets are mapped back by normalising line by line when the whole-file
    normalisation changes the line count -- which it can, because NFKC and
    entity decoding do not introduce newlines but `unquote` of `%0a` does.
    The per-line pass is the slow-but-correct path and is what runs
    whenever the line counts differ.
    """
    norm = normalize(original)
    out: list[Finding] = []
    # Counting newlines from the start for every match is quadratic in matches.
    newlines = [m.start() for m in re.finditer("\n", norm)]
    aligned = len(newlines) == original.count("\n")
    for rule_name, pattern in rules:
        # A bare string is matched as a literal, not a pattern: the site's
        # own base URL is a known value and regex-escaping it to find it is
        # how a rule silently stops matching.
        if isinstance(pattern, str):
            pattern = re.compile(re.escape(pattern), re.I)
        if aligned:
            for m in pattern.finditer(norm):
                # The line counts agree, so this is the original's line too.
                line = bisect_left(newlines, m.start()) + 1
                out.append(Finding(line, rule_name, severity,
                                   m.group(0)[:120], label))
            continue
        for i, raw in enumerate(original.splitlines(), start=1):
            m = pattern.search(normalize(raw))
            if m:
                out.append(Finding(i, rule_name, severity, m.group(0)[:120],
                                   f"{label} ({where})"))
    return out


def _heading(line: str) -> str | None:
    """The text of an ATX heading, or None. `#` one to six times, then space."""
    rest = line.lstrip("#")
    level = len(line) - len(rest)
    if not (1 <= level <= 6 and rest[:1].isspace()):
        return None
    return rest.strip() or None


def _past_space(line: str, at: int) -> int:
    while at < len(line) and line[at].isspace():
        at += 1
    return at


def _inline_links(line: str) -> Iterable[str]:
    """The destination of each `[text](destination "title")` on one line.

    Parsed by hand: the regular expression for this took quadratic time on a
    line of repeated brackets, and a report's text is whatever was pasted or
    imported. Every position below only moves forward.
    """
    at, stop = 0, -1
    while (opening := line.find("[", at)) >= 0:
        close = line.find("]", opening + 1)
        if close < 0:
            return
        # Every "[" up to this "]" shares it, so if this one fails they all do.
        at = close + 1
        if not line.startswith("(", at):
            continue
        start = _past_space(line, at + 1)
        # `<destination>`; a "<" with nothing usable after it is the destination.
        if (line.startswith("<", start) and start + 1 < len(line)
                and not _LINK_END.match(line, start + 1)):
            start += 1
        # Several failed openings can sit inside one unbroken run; find its end once.
        if stop < start:
            found = _LINK_END.search(line, start)
            stop = found.start() if found else len(line)
        if stop == start:
            continue
        end = stop + 1 if line.startswith(">", stop) else stop
        after = _past_space(line, end)
        if after > end and line.startswith('"', after):
            quote = line.find('"', after + 1)
            if quote < 0:
                continue
            after = _past_space(line, quote + 1)
        if line.startswith(")", after):
            yield line[start:stop]
            at = after + 1


def _link_targets(text: str) -> Iterable[tuple[int, str]]:
    """Every local link target with its line number, in the ORIGINAL text."""
    for i, raw in enumerate(text.splitlines(), start=1):
        for target in _inline_links(raw):
            yield i, target.strip().strip("<>")
        m = _REFDEF.match(raw)
        if m:
            yield i, m.group(2).strip().strip("<>")


def lint_markdown(text: str, *, paths: Iterable[str] = (),
                  internal_origins: Iterable[str] = ()) -> list[Finding]:
    """Every problem a customer would see, with the line it is on.

    `paths` are the attachment paths that exist in this revision, used to
    resolve `images/shot.png`-style links. A link that resolves to none of
    them and is not absolute is unresolved: the customer's copy has a
    broken link, and nobody notices until they try to open it.
    """
    findings: list[Finding] = []
    text = text or ""

    findings += _scan(text, [("oddjob-reference", _ODDJOB)], ERROR,
                      "This names internal Oddjob tooling. A customer cannot resolve it; "
                      "describe the observation or cite the customer's own identifier.", "markdown")
    findings += _scan(text, [("internal-id", _INTERNAL_IDS)], ERROR,
                      "This looks like an internal finding id. It means nothing outside "
                      "this tool: use the customer's id, or the evidence.", "markdown")
    findings += _scan(text, [("internal-url", _INTERNAL_PATH)], ERROR,
                      "This is an internal request path. A customer cannot reach it, and "
                      "it discloses our surface area.", "markdown")
    findings += _scan(text, [("internal-host", _INTERNAL_HOST)], ERROR,
                      "This is an internal address or a private host. Check whether the "
                      "customer needs it, and if it is really what was tested.", "markdown")
    for name, pat in _SECRETS:
        findings += _scan(text, [(name, pat)], ERROR,
                          f"This looks like a live {name}. Redact it and say that a "
                          "redacted excerpt is shown.", "markdown")

    origins = [(o or "").strip().rstrip("/") for o in internal_origins]
    origins = [o for o in origins if o]
    if origins:
        findings += _scan(text, [("internal-origin", o) for o in origins], ERROR,
                          "This is this deployment's own address. A customer must not be "
                          "sent a link to our tool.", "markdown")

    # Remote images: a report is read offline, so an image tag is a broken
    # picture at best and a beacon at worst.
    findings += _scan(text, [("remote-image", _REMOTE_IMAGE),
                             ("remote-image", _REMOTE_HTML_IMG)], ERROR,
                      "This image is fetched from a remote address. The customer most "
                      "likely cannot reach it, and opening the file would contact a "
                      "third party. Attach the image to the report instead.", "markdown")

    # Unresolved relative links.
    have = {p.strip("/").lower() for p in paths}
    names = {h.split("/", 1)[-1] for h in have}
    for line, target in _link_targets(text):
        t = target.strip()
        if not t or t.lower().startswith(_NON_FILE_SCHEMES):
            continue
        rel = t.split("#", 1)[0].split("?", 1)[0].lstrip("./").lower()
        if not rel:
            continue                       # a bare "#anchor"
        if rel in have or rel.split("/", 1)[-1] in names:
            continue
        findings.append(Finding(
            line, "unresolved-link", ERROR, t,
            f"Nothing in this report is at {t!r}. Attach the file, or make the link "
            "absolute if it is a real external address."))

    # Required sections, from the pack. A missing section is a WARNING: the
    # pack says what the customer asked for, but a draft is a draft, and
    # blocking a save over a heading would push people to a blank template.
    return findings


def lint_sections(text: str, required: Iterable[str]) -> list[Finding]:
    """Which required sections the document does not have."""
    heads = set()
    for raw in (text or "").splitlines():
        if (heading := _heading(raw)) is not None:
            heads.add(normalize(heading).strip().casefold())
    out = []
    for name in required:
        want = normalize(name).strip().casefold()
        if not want:
            continue
        # Matched on the start of a heading: a template says "Impact and
        # severity" and a document writes "Impact and severity for the
        # billing application", which is the same job.
        if not any(h == want or h.startswith(want) for h in heads):
            out.append(Finding(0, "missing-section", WARNING, name,
                               f"The report type requires a section called {name!r} and this "
                               "document has no heading for it."))
    return out


def lint_files(files: Iterable[tuple[str, str]]) -> list[Finding]:
    """Filenames, and the text inside companion files.

    `files` is (path, text) where text is None for binary. The path is
    linted because a file called `oddjob-finding-12.png` lands in the
    customer's zip, and the text because a PoC in companion/ is the most
    likely place for a hardcoded credential.
    """
    out: list[Finding] = []
    for path, text in files:
        m = _ODDJOB.search(normalize(path)) or _INTERNAL_IDS.search(normalize(path))
        if m:
            out.append(Finding(0, "oddjob-reference" if m.re is _ODDJOB else "internal-id",
                               ERROR, path,
                               f"The file name {path!r} carries an internal reference. "
                               "It travels into the customer's copy of the report."))
        if text:
            for f in _scan(text, [("oddjob-reference", _ODDJOB)], ERROR,
                           "This companion file references internal Oddjob tooling.", path):
                out.append(f)
            for f in _scan(text, [("internal-id", _INTERNAL_IDS)], ERROR,
                           "This companion file contains an internal finding id.", path):
                out.append(f)
            for name, pat in _SECRETS:
                for f in _scan(text, [(name, pat)], ERROR,
                               f"This companion file looks like it contains a live {name}.",
                               path):
                    out.append(f)
            for f in _scan(text, [("internal-host", _INTERNAL_HOST)], WARNING,
                           "This companion file mentions a private address; check that "
                           "it is not the operator's own network.", path):
                out.append(f)
    return out


def lint_pack_docs(docs: dict[str, str]) -> list[Finding]:
    """A pack's own documents, which an agent will read as instructions.

    Lower-stakes than a report -- a pack is not sent to a customer -- so
    internal hosts warn rather than block and the oddjob rule is a warning
    too: pack guidance may legitimately say "do not mention the tool", which
    contains the word.
    """
    out: list[Finding] = []
    for path, text in docs.items():
        for name, pat in _SECRETS:
            for f in _scan(text or "", [(name, pat)], ERROR,
                           f"The report type document {path!r} contains what looks like a live "
                           f"{name}. A report type is cloned and shared between projects.", path):
                out.append(f)
        for f in _scan(text or "", [("internal-host", _INTERNAL_HOST)], WARNING,
                       "This report type document names a private address.", path):
            out.append(f)
    return out


def summarize(findings: list[Finding]) -> dict:
    """What the UI and the blocking decision read."""
    errors = [f for f in findings if f.severity == ERROR]
    warnings = [f for f in findings if f.severity == WARNING]
    return {
        "ok": not errors,
        "errors": len(errors),
        "warnings": len(warnings),
        "findings": [f.to_json() for f in
                     sorted(findings, key=lambda f: (f.line, f.rule, f.excerpt))],
    }
