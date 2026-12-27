#!/usr/bin/env python3
"""Copy the source code checks from a clone of agentgg-agents.

    scripts/import-source-checks.py CLONE

The clone is data: nothing in it is run. Checks go to
backend/app/repos/checks/catalog, one file each, with a record of what was
left out or changed in SOURCE.json. Read the diff before committing it: every
check becomes part of what a model is told. To move to a newer version, pull
the clone, change PIN, run this and review again.

Upstream: https://github.com/agentgg-dev/agentgg-agents (MIT, see
LICENSE-THIRD-PARTY).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import re2
import yaml

PIN = "fe259ff1ba2470ace2cec87feeca52a511d57f17"
OUT = Path(__file__).resolve().parents[1] / "backend/app/repos/checks/catalog"

#: Not imported, and why.
SKIP = {
    "vulnerable-dependency": "the OSV scan reads lock files and asks a live database",
    "hardcoded-secrets": "trufflehog finds these and verifies them",
    "inconsistent-security-control":
        "compares the whole project at once, which small batches cannot do",
    "missing-security-headers":
        "names no files, so it would read everything; the web scans see the real headers",
}
SKIP_CATEGORY = {"secrets": "trufflehog finds these and verifies them"}
#: Not part of a check here: they steer the upstream program's own live tests.
DROP = ("validationPrompt", "liveReproducible", "author")

#: Lookarounds have no linear-time form. Each is replaced by one that
#: matches at least as much; the model reads the line and decides.
LINEAR = {
    r'''Cipher\.getInstance\s*\(\s*[\"'](?!AES)[^\"']*(DES|RC4|ECB)''':
        r'''Cipher\.getInstance\s*\(\s*[\"'][^\"']*(DES|RC4|ECB)''',
    r"(?:(?!000|666|9\d{2})\d{3})-(?!00)\d{2}-(?!0000)\d{4}": r"\b\d{3}-\d{2}-\d{4}\b",
    r"authorization:\s*(?!enabled)": r"authorization:",
    r"^(?!.*add_header\s+X-XSS-Protection).*http\s*\{|events\s*\{": r"http\s*\{|events\s*\{",
    r"@RequestBody\s+(?!.*(Dto|DTO|Request|Command|Form|Payload))\w+\s+\w+":
        r"@RequestBody\s+\w+\s+\w+",
    r"in_array\s*\((?![^()]*(?:\([^()]*\)[^()]*)*,\s*(?:true|TRUE)\s*\))(?:[^()]|\([^()]*\))*\)":
        r"in_array\s*\(",
    r"""\beval\s*\(\s*(?!['"][^'"]*['"]\s*\))""": r"\beval\s*\(",
}

#: Patterns opengrep cannot parse, as found by running the rules in it.
RULE_FIX = {
    "logic/event-handler": ("switch ($EVENT.$TYPE) {\n                ...\n",
                            "switch ($EVENT.$TYPE) {\n                case $CASE:\n"
                            "                  ...\n"),
}


def linear(node, changed: list[str]):
    """Replace regexes a linear-time engine refuses. Fails on a new one."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "regex" and isinstance(v, str):
                if v in LINEAR:
                    changed.append(v)
                    v = node[k] = LINEAR[v]
                re2.compile(v)
            else:
                linear(v, changed)
    elif isinstance(node, list):
        for v in node:
            linear(v, changed)


def main() -> None:
    src = Path(sys.argv[1]).resolve()
    at = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"],
                        capture_output=True, text=True, check=True).stdout.strip()
    if at != PIN:
        sys.exit(f"the clone is at {at}, not the reviewed {PIN}")
    if not (src / "LICENSE").read_text().startswith("MIT License"):
        sys.exit("the licence changed: read it before importing")
    shutil.rmtree(OUT, ignore_errors=True)
    skipped, rewritten, files, rules = {}, {}, {}, set()
    for f in sorted((src / "agents").rglob("*.md")):
        _, head, body = f.read_text(encoding="utf-8").split("---\n", 2)
        d = yaml.safe_load(head)
        slug, cat = d["slug"], f.parent.name
        if why := SKIP_CATEGORY.get(cat) or SKIP.get(slug):
            skipped[why] = [*skipped.get(why, []), slug]
            continue
        for k in DROP:
            d.pop(k, None)
        changed: list[str] = []
        linear(d, changed)
        if changed:
            rewritten[slug] = sorted(set(changed))
        for h in (d.get("where") or {}).get("preFilter") or []:
            if h.get("semgrepRule"):
                rules.add(h["semgrepRule"])
        body = body.strip().removesuffix("</content>").strip()
        head = yaml.safe_dump(d, sort_keys=False, allow_unicode=True, width=100)
        text = f"---\n{head}---\n\n{body}\n"
        text = "\n".join(x.rstrip() for x in text.split("\n"))
        dest = OUT / cat / f"{slug}.md"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        files[f"{cat}/{slug}"] = hashlib.sha256(f.read_bytes()).hexdigest()
    for r in sorted(rules):
        dest = OUT / "semgrep" / f"{r}.yml"
        dest.parent.mkdir(parents=True, exist_ok=True)
        text = (src / "semgrep-rules" / f"{r}.yml").read_text(encoding="utf-8")
        if r in RULE_FIX:
            old, new = RULE_FIX[r]
            if old not in text:
                sys.exit(f"{r} changed upstream: look at RULE_FIX")
            text = text.replace(old, new)
        yaml.safe_load(text)
        dest.write_text("\n".join(x.rstrip() for x in text.rstrip().split("\n")) + "\n",
                        encoding="utf-8")
    (OUT / "SOURCE.json").write_text(json.dumps({
        "upstream": "https://github.com/agentgg-dev/agentgg-agents", "commit": PIN,
        "license": "MIT", "checks": len(files), "not_imported": skipped,
        "regexes_made_linear": rewritten, "sha256": files}, indent=1) + "\n")
    print(f"{len(files)} checks, {len(rules)} semgrep rules, "
          f"{sum(map(len, skipped.values()))} not imported, {len(rewritten)} rewritten")


if __name__ == "__main__":
    main()
