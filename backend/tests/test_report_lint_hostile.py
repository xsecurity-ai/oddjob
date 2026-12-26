"""The linter reads whatever was pasted or imported, so its parsing is linear.

No database: run with `uv run pytest tests/test_report_lint_hostile.py`.
"""
import time
import unicodedata

import pytest

from app.reports import drafting, lint

N = 200_000


@pytest.mark.parametrize("line", [
    "[" + "[\\" * N,
    "[](" + "[](!" * N,
    "[](" + " " * N,
    '[](a "' * (N // 4),
    "[" * N,
    "#" + " " * N,
    "# a" + " " * N + "b" + " " * N,
], ids=["brackets", "destinations", "spaces-in-link", "titles", "openings",
        "bare-hash", "spaced-heading"])
def test_long_hostile_line_is_read_quickly(line):
    started = time.perf_counter()
    list(lint._link_targets(line))
    lint.lint_sections(line, ["Summary"])
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("line,targets", [
    ("[a](x.png)", ["x.png"]),
    ('![a](<x.png> "title") and [b]( y.md )', ["x.png", "y.md"]),
    ("[a [b](c)", ["c"]),
    ("[a](<)", ["<"]),
    ('[a](x "t" y) [b](z)', ["z"]),
    ('[a](x "t)', []),
    ("[a](x y)", []),
    ("[a] (x)", []),
    ("[a]()", []),
])
def test_links(line, targets):
    assert [t for _, t in lint._link_targets(line)] == [t.strip("<>") for t in targets]


@pytest.mark.parametrize("line,found", [
    ("## Summary  ", True), ("###### Summary", True), ("####### Summary", False),
    ("#Summary", False), ("  # Summary", False), ("#   ", False),
])
def test_headings(line, found):
    assert (not lint.lint_sections(line, ["Summary"])) is found


#: What `reports.MAX_MARKDOWN` lets one document hold.
FULL = 512 * 1024


def _fill(unit: str, head: str = "", tail: str = "") -> str:
    return head + unit * ((FULL - len(head) - len(tail)) // len(unit)) + tail


#: Text built to make each rule, or the folding before it, start over as often
#: as possible. A quadratic one takes minutes at this size.
HOSTILE = {
    "oddjob-keys": ("msk_", "", ""), "oddjob-api": ("/api/report", "", ""),
    "ids": ("vuln-", "", ""), "id-gap": (" ", "finding", "x"),
    "api-path": ("/api/", " ", ""), "oddjob-host": ("oddjob-", "", ""),
    "oddjob-dots": ("oddjob.", "", ".local"), "oddjob-suffixes": (".local", "x", ""),
    "host-dashes": ("a-", "", ""), "host-dots": ("a.local-", "", ""),
    "host-ips": ("10.1.", "", ""), "images": ("![", "", ""),
    "image-closes": ("![]", "", ""), "image-spaces": (" ", "![](", ""),
    "img-tags": ("<img ", "", ""), "img-spaces": (" ", "<img src=", ""),
    "img-srcs": ("src=//", "<img ", ""), "key-header": ("-----BEGIN ", "", ""),
    "key-words": ("PRIVATE KEY ", "-----BEGIN ", ""), "sk": ("sk-", "", ""),
    "sk-run": ("a", "sk_", "_"), "ghp": ("ghp-", "", ""),
    "jwt-heads": ("eyJ-", "", ""), "jwt-dots": ("eyJaaaaaaaa.", "", ""),
    "jwt-run": ("eyJ-", "", ".aaaaaaaaaa"), "bearer": ("bearer ", "", ""),
    "bearer-spaces": (" ", "bearer", "x"), "password": ("secret=xxx-", "", ""),
    "password-gap": (" ", "password", "x"), "scheme": ("a.", "", ""),
    "userinfo": ("a://a:", "", ""), "userinfo-colons": (":", "a://", ""),
    "newlines": ("localhost\n", "", ""), "findings": ("finding 1 ", "", ""),
    "entities": ("&", "", ""), "numeric-entity": ("1", "&#", ";"),
    "percent": ("%", "", ""), "marks": ("\u0301\u0316", "a", ""),
    "composing-marks": ("\u0316\u0301", "a", ""), "links": ("[a](b)", "", ""),
    "encoded-newline": ("localhost %0a\n", "", ""),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_a_full_size_hostile_document_is_linted_quickly(name):
    text = _fill(*HOSTILE[name])
    started = time.perf_counter()
    lint.lint_markdown(text, paths=[f"images/{i}.png" for i in range(20)])
    lint.lint_sections(text, ["Summary"])
    lint.lint_files([("companion/x.txt", text)])
    lint.lint_pack_docs({"guide.md": text})
    # Loose on purpose: linear is a few seconds at worst, quadratic is minutes.
    assert time.perf_counter() - started < 30


def test_folding_marks_and_long_references():
    marks = "a" + "\u0301\u0316" * 50
    assert lint.normalize(marks) == unicodedata.normalize("NFKC", marks)
    assert lint.normalize("&#" + "0" * 9000 + "47;api") == "/api"
    assert lint.normalize("&#" + "9" * 9000 + ";") == "\ufffd"


@pytest.mark.parametrize("text,found", [
    ("see oddjob.corp.local now", ["oddjob.corp.local"]),
    ("![a](//h.acme.example/i.png)", ["![a](//h.acme.example/i.png"]),
    ('<img alt=x src="https://h.acme.example/i">', ['<img alt=x src="https://']),
    ("postgres://u:p@db.acme.example/x", ["postgres://u:p@"]),
    ("eyJhbGciOiJIUzI.eyJzdWIiOiIxMjM0.c2lnbmF0dXJl",
     ["eyJhbGciOiJIUzI.eyJzdWIiOiIxMjM0.c2lnbmF0dXJl"]),
])
def test_hand_parsed_rules_still_match(text, found):
    rules = [lint._INTERNAL_PATH, lint._REMOTE_IMAGE, lint._REMOTE_HTML_IMG,
             *(p for _, p in lint._SECRETS)]
    assert [m.group(0) for p in rules for m in p.finditer(text)] == found


@pytest.mark.parametrize("line,title", [
    ("## Summary ##  ", "Summary"), ("# C# notes #", "C# notes"), ("# #", "#"),
    ("#  ", " "), ("# ", None), ("#Summary", None), ("####### x", None),
])
def test_drafting_headings(line, title):
    assert drafting._heading(line) == title


def test_a_spaced_out_heading_in_a_saved_report_is_read_quickly():
    draft = _fill(" ", "# a", "b")
    started = time.perf_counter()
    drafting.hold_sections(draft, ["Summary"])
    drafting.type_structure({}, {"template.md": draft})
    assert time.perf_counter() - started < 10
