#!/usr/bin/env python3
"""Write the shared table of contents into every documentation page.

    scripts/docs_toc.py           rewrite the tables that are out of date
    scripts/docs_toc.py --check   change nothing; fail on a stale table, or on
                                  a relative link or anchor that goes nowhere

To add a page: create it with the two marker lines under its title, add it to
PAGES, and run this. Standard library only.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START, END = "<!-- toc: written by scripts/docs_toc.py -->", "<!-- /toc -->"

#: group -> (path from the root, title). The order here is the order on the page.
PAGES: dict[str, list[tuple[str, str]]] = {
    "Start": [
        ("README.md", "Overview"),
        ("docs/setup.md", "Full setup"),
        ("docs/configuration.md", "Configuration"),
        ("docs/environment.md", "Environment variables"),
        ("docs/postgresql.md", "PostgreSQL setup"),
        ("docs/upgrading.md", "Upgrading and releases"),
        ("deploy/README.md", "Deployment files"),
        ("SECURITY.md", "Security"),
    ],
    "Ghosts": [
        ("ghost/README.md", "What a Ghost is"),
        ("docs/ghosts.md", "Advanced Ghost configuration"),
        ("docs/ghost-tools.md", "Scanners and tools"),
        ("docs/ghost-proxy.md", "Browse through a Ghost"),
        ("docs/ghost-traffic.md", "Ghost traffic"),
        ("docs/cloud-permissions.md", "Cloud permissions (AWS, GCP, Azure, DigitalOcean)"),
        ("docs/cloud-ghosts.md", "Cloud Ghosts"),
    ],
    "AI": [
        ("docs/agentic.md", "Agentic usage"),
        ("docs/ai-queue.md", "AI work queue"),
        ("docs/mcp.md", "MCP setup and usage"),
    ],
    "Develop": [
        ("docs/development.md", "Local development"),
        ("docs/testing.md", "Unit tests"),
        ("backend/evals/README.md", "Agent evals"),
        ("docs/CONTRIBUTING.md", "Bugs and feature requests"),
    ],
    "Reference": [
        ("docs/reference.md", "Reference"),
        ("docs/reference-importing.md", "Importing"),
        ("docs/reference-software.md", "Software and CVEs"),
        ("docs/repositories.md", "Repositories"),
        ("docs/binaries.md", "Binaries"),
        ("docs/reference-agent.md", "Agent and Slack"),
        ("docs/reference-ui.md", "Web UI"),
        ("docs/trash.md", "Trash"),
        ("docs/credentials-recorder.md", "Test accounts"),
        ("docs/credentials-desktop-contract.md", "Recorder contract"),
        ("docs/observability.md", "Observability"),
        ("docs/performance.md", "Performance"),
    ],
}

#: Checked for broken links, but not part of the manual: no table.
LINKS_ONLY = ["CLAUDE.md", "CONTEXT.md"]

_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)")
_FENCE = re.compile(r"^(```|~~~).*?^\1\s*$", re.M | re.S)


def pages() -> list[str]:
    return [path for group in PAGES.values() for path, _ in group]


def toc(page: str) -> str:
    here = (ROOT / page).parent
    rows = []
    for group, entries in PAGES.items():
        cells = [f"**{title}**" if path == page
                 else f"[{title}]({os.path.relpath(ROOT / path, here)})"
                 for path, title in entries]
        rows.append(f"| **{group}** | {' · '.join(cells)} |")
    return "\n".join([START, "", "| | Documentation |", "|---|---|", *rows, "", END])


def with_toc(page: str, text: str) -> str | None:
    """`text` with the current table, or None when it has no single pair of markers."""
    if text.count(START) != 1 or text.count(END) != 1:
        return None
    head, rest = text.split(START)
    if END not in rest:
        return None
    return head + toc(page) + rest.split(END)[1]


def anchors(text: str) -> set[str]:
    """The heading anchors GitHub makes for a page."""
    seen: dict[str, int] = {}
    out = set()
    for line in _FENCE.sub("", text).splitlines():
        m = re.match(r"#{1,6}\s+(.*?)\s*#*$", line)
        if not m:
            continue
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m[1])
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(f"{slug}-{n}" if n else slug)
    return out


def broken_links(page: str) -> list[str]:
    text = (ROOT / page).read_text(encoding="utf-8")
    out = []
    for target in _LINK.findall(re.sub(r"`[^`\n]*`", "", _FENCE.sub("", text))):
        if re.match(r"[a-z][a-z0-9+.-]*:", target):
            continue        # https:, mailto:
        path, _, anchor = target.partition("#")
        dest = ((ROOT / page).parent / path).resolve() if path else ROOT / page
        if not dest.exists():
            out.append(f"{page}: {target} does not exist")
        elif anchor and dest.suffix == ".md" \
                and anchor not in anchors(dest.read_text(encoding="utf-8")):
            out.append(f"{page}: {target} has no such heading")
    return out


def problems() -> list[str]:
    out = []
    for page in pages():
        if not (ROOT / page).exists():
            out.append(f"{page}: listed in PAGES but missing")
            continue
        text = (ROOT / page).read_text(encoding="utf-8")
        new = with_toc(page, text)
        if new is None:
            out.append(f"{page}: needs exactly one pair of toc markers")
        elif new != text:
            out.append(f"{page}: table of contents is out of date; run scripts/docs_toc.py")
    listed = set(pages())
    out += [f"docs/{p.name}: not listed in PAGES" for p in sorted((ROOT / "docs").glob("*.md"))
            if f"docs/{p.name}" not in listed]
    specs = [str(p.relative_to(ROOT)) for p in sorted((ROOT / "docs/spec").glob("*.md"))]
    for page in [*pages(), *LINKS_ONLY, *specs]:
        if (ROOT / page).exists():
            out += broken_links(page)
    return out


def main() -> int:
    if "--check" not in sys.argv[1:]:
        for page in pages():
            path = ROOT / page
            text = path.read_text(encoding="utf-8")
            new = with_toc(page, text)
            if new is not None and new != text:
                path.write_text(new, encoding="utf-8")
                print(f"wrote {page}")
    bad = problems()
    print("\n".join(bad) if bad else "docs: tables and links are good")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
