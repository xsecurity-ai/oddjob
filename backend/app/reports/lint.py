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

Rules return `Finding(line, rule, severity, excerpt, message)`. An `error`
blocks share and download; a `warning` does not, because the alternative is
a lint so noisy that people learn to click past it.
"""
from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

ERROR = "error"
WARNING = "warning"

#: Characters that are invisible but change what a substring looks like.
#: Removed before matching: a zero-width space inside `oddjob` is a
#: copy of `oddjob` to a reader and a different string to a regex.
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"
                                    "\u180e\u200e\u200f"), None)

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
_INTERNAL_PATH = re.compile(
    r"""(?ix)
    (?<![\w/.:-])/api/[\w{}/.-]*          # a bare /api/... path
    |  \boddjob\b[.\w-]*\.(?:local|internal|lan)\b
    """)

#: Hosts that are internal by construction. `localhost`, `.local`,
#: `.lan`, `.internal`, `.corp`, RFC1918 ranges written as a URL host.
#: `*.acme.example` and friends are deliberately NOT flagged: the example
#: domains exist precisely to be written.
_INTERNAL_HOST = re.compile(
    r"""(?ix)
    \b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])\b
    | \b(?:10|192\.168)\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b
    | \b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b
    | \b[\w-]+\.(?:local|lan|internal|corp|intranet|home\.arpa)\b
    """)

#: Absolute image or link targets. A link may point anywhere the customer
#: can reach; an IMAGE may not, because the file is read offline and a
#: remote image is a fetch the customer never asked for.
_REMOTE_IMAGE = re.compile(
    r"""(?i)!\[[^\]]*\]\(\s*(?:https?:)?//[^)\s]+""")
_REMOTE_HTML_IMG = re.compile(
    r"""(?i)<img\b[^>]*\bsrc\s*=\s*["']?\s*(?:https?:)?//""")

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
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")),
    ("token", re.compile(r"(?i)\bbearer\s+(?!<|\[|xxx|\$|\{\{)[A-Za-z0-9._~+/-]{24,}=*")),
    ("password", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token"
        r"|client[_-]?secret)\b\s*[:=]\s*[\"']?(?!<|\[|xxx|\$|\{\{|redacted|REDACTED)"
        r"[^\s\"',;]{6,}")),
    ("connection-string", re.compile(
        r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
]

#: The internal origins a report must not quote. Filled in from settings at
#: call time when the site knows its own base URL and extra origins, so a
#: draft pasted with an internal URL of THIS deployment is caught by name
#: and not only by the generic rules above.
_FENCE = re.compile(r"^\s*(```|~~~)")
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


def normalize(text: str) -> str:
    """Fold everything a reader decodes but a regex does not.

    NFKC first (full-width `／ａｐｉ` -> `/api`, ligatures), then invisible
    characters, then HTML entities and percent-escapes -- twice, because
    `&amp;#47;api` decodes to `&#47;api` and then to `/api`, and a single
    pass stops one step short of the attack.
    """
    t = unicodedata.normalize("NFKC", text)
    t = t.translate(_INVISIBLE)
    for _ in range(2):
        t = html.unescape(t)
        t = unquote(t)
    return t


def _line_of(original: str, index: int) -> int:
    """The 1-based line in the ORIGINAL text for an offset in it."""
    return original.count("\n", 0, max(0, min(index, len(original)))) + 1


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
    aligned = norm.count("\n") == original.count("\n")
    for rule_name, pattern in rules:
        # A bare string is matched as a literal, not a pattern: the site's
        # own base URL is a known value and regex-escaping it to find it is
        # how a rule silently stops matching.
        if isinstance(pattern, str):
            pattern = re.compile(re.escape(pattern), re.I)
        if aligned:
            for m in pattern.finditer(norm):
                line = _line_of(norm, m.start())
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
    for line, target in _link_targets(text):
        t = target.strip()
        if not t or t.lower().startswith(_NON_FILE_SCHEMES):
            continue
        rel = t.split("#", 1)[0].split("?", 1)[0].lstrip("./").lower()
        if not rel:
            continue                       # a bare "#anchor"
        if rel in have or rel.split("/", 1)[-1] in {h.split("/", 1)[-1] for h in have}:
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
