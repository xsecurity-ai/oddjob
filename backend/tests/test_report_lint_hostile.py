"""The linter reads whatever was pasted or imported, so its parsing is linear.

No database: run with `uv run pytest tests/test_report_lint_hostile.py`.
"""
import time

import pytest

from app.reports import lint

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
