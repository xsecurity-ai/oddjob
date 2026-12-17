#!/usr/bin/env python3
"""Strip ``#`` comments from the Python sources that ship inside the image.

The backend is the ONLY source that reaches the published image as source. The
Go agent is compiled to a binary — no source comment survives a `go build` — and
the frontend ships as a vite-minified bundle, where the minifier has already
dropped every comment. So `backend/` is the one place a code comment can carry
text into `cr0n1cx/oddjob`, and this is a PUBLIC image: anyone can `docker pull`
it and read `/app/backend`. This codebase also comments densely and those
comments explain internal reasoning that need not ship. Strip them on the way in.

The transform removes ONLY comment tokens. Docstrings, string literals, type
annotations, blank lines and — deliberately — line numbers are all preserved:

  * `tokenize` emits a comment as its own ``COMMENT`` token. Dropping those and
    `untokenize`-ing the rest in full (position-preserving) mode leaves every
    other token exactly where it was, so a traceback from the shipped code still
    points at the right line of the original file.
  * a shebang (``#!`` on line 1) and a PEP 263 encoding cookie (``coding:`` on
    line 1 or 2) are KEPT — Python's own parser treats those two as significant,
    not as decoration, and removing a non-UTF-8 cookie would change how the
    bytes are read.

Every file is verified AFTER stripping: ``ast.dump(parse(before))`` must equal
``ast.dump(parse(after))``. Comments are not part of the AST, and docstrings are
preserved, so an identical AST is proof the program's meaning is unchanged. A
file that fails that check — or that fails to re-parse — aborts the whole run
with a non-zero exit, so a bug in this script fails the image build loudly
rather than shipping subtly broken code.

Only `backend/` is touched on purpose. The Go source is never stripped (a `//`
there can be a build constraint or a `//go:embed`, and removing it breaks the
build), and the frontend source is never stripped (it does not ship; the built
bundle does, already comment-free).

Usage: ``python strip_comments.py [DIR_OR_FILE ...]`` (defaults to ``backend``).
It rewrites files in place and is idempotent.
"""

from __future__ import annotations

import ast
import io
import sys
import tokenize
from pathlib import Path

# Directories that are not our source and must never be rewritten — a virtualenv
# or a cache that happens to sit under the tree we are pointed at. The image's
# .dockerignore already keeps these out of the build context; this is the same
# guarantee for anyone who runs the script by hand against a working tree.
_SKIP_DIRS = frozenset(
    {
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".git",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
    }
)


def _keep(tok: tokenize.TokenInfo) -> bool:
    """True for every token that must survive — i.e. everything but a comment,
    and the two comment-shaped lines Python's parser actually reads: a shebang on
    line 1, and a PEP 263 encoding cookie on line 1 or 2 (removing a non-UTF-8
    cookie would change how the bytes are read)."""
    if tok.type != tokenize.COMMENT:
        return True
    line, text = tok.start[0], tok.string
    is_shebang = line == 1 and text.startswith("#!")
    is_coding = line <= 2 and ("coding:" in text or "coding=" in text)
    return is_shebang or is_coding


def strip(src: str) -> str:
    tokens = [t for t in tokenize.generate_tokens(io.StringIO(src).readline) if _keep(t)]
    return tokenize.untokenize(tokens)


def process_file(path: Path) -> bool:
    """Rewrite one file with its comments removed. Returns True if it changed.
    Raises SystemExit if stripping would alter the program (it never should)."""
    src = path.read_text(encoding="utf-8")
    try:
        out = strip(src)
    except tokenize.TokenError as exc:  # unterminated string/bracket — a real syntax error
        raise SystemExit(f"strip_comments: {path}: tokenize failed: {exc}") from exc

    # The safety gate. Comments are absent from the AST and docstrings are kept,
    # so the parsed program must be byte-for-byte identical in structure. If it
    # is not, the strip changed meaning and must never reach the image.
    try:
        before = ast.dump(ast.parse(src))
        after = ast.dump(ast.parse(out))
    except SyntaxError as exc:
        raise SystemExit(f"strip_comments: {path}: parse failed after stripping: {exc}") from exc
    if before != after:
        raise SystemExit(f"strip_comments: {path}: AST changed after stripping — refusing")

    if out != src:
        path.write_text(out, encoding="utf-8")
        return True
    return False


def _py_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in root.rglob("*.py"):
        if _SKIP_DIRS.isdisjoint(path.parts):  # not inside a venv/cache/etc.
            yield path


def main(argv: list[str]) -> int:
    roots = [Path(a) for a in argv[1:]] or [Path("backend")]
    files = sorted({f for r in roots for f in _py_files(r)})
    if not files:
        raise SystemExit(f"strip_comments: no .py files under {', '.join(map(str, roots))}")
    changed = sum(process_file(f) for f in files)
    print(f"strip_comments: {len(files)} .py files scanned, {changed} rewritten")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
