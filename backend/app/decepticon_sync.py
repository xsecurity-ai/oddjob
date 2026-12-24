#!/usr/bin/env python3
"""Keep one Decepticon engagement folder synced into one Oddjob project.

    export ODDJOB_DECEPTICON_TOKEN=odc_...
    python3 decepticon_sync.py --server https://oddjob.example \\
        --folder ~/.decepticon/workspace/<engagement>

One folder per project, named on purpose: two engagements in one project puts
one client's data in another's. Credential files are never read, and tokens
found inside other files are blanked before sending. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

MAX_BYTES = 16 * 1024 * 1024
SKIP_DIRS = {"creds", "credentials", ".ssh", "__pycache__", "node_modules", ".git"}
SKIP_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".env")
SECRET = re.compile(
    rb"(?:odc|msk|ghost|ghp|gho|ghs|ghu|github_pat|glpat|xox[abprs])[-_][A-Za-z0-9_-]{12,}"
    rb"|\b(?:sk|rk)[-_][A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}"
    rb"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"
    rb"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)


def safe_server(url: str) -> bool:
    """https, or plain http to this machine and nothing that merely looks like it."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (
        parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1"))


def files(folder: Path):
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder)
        name = path.name.lower()
        if (path.is_symlink() or not path.is_file() or SKIP_DIRS & set(rel.parts[:-1])
                or name.startswith(".env") or name.endswith(SKIP_SUFFIXES)):
            continue
        yield rel.as_posix(), path


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the token wherever it pointed."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def call(server: str, token: str, query: dict, data: bytes | None = None) -> dict:
    request = urllib.request.Request(
        f"{server.rstrip('/')}/api/decepticon/ingest?{urllib.parse.urlencode(query)}",
        data=data, method="GET" if data is None else "POST",
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/octet-stream"})
    with _OPENER.open(request, timeout=120) as response:  # noqa: S310
        return json.load(response)


def sync(server: str, token: str, folder: Path, send=call) -> tuple[int, list[str]]:
    """One pass. -> (files sent, files too large to send)."""
    held = send(server, token, {"engagement": folder.name})["files"]
    sent, large = 0, []
    for rel, path in files(folder):
        if path.stat().st_size > MAX_BYTES:
            large.append(rel)
            continue
        data = SECRET.sub(b"[redacted]", path.read_bytes())
        if held.get(rel) == hashlib.sha256(data).hexdigest():
            continue
        send(server, token, {"engagement": folder.name, "path": rel}, data)
        sent += 1
    return sent, large


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--server", required=True)
    parser.add_argument("--folder", required=True, type=Path)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    token = os.environ.get("ODDJOB_DECEPTICON_TOKEN", "")
    folder = args.folder.expanduser().resolve()
    if not token or not folder.is_dir():
        print("need ODDJOB_DECEPTICON_TOKEN and an existing --folder", file=sys.stderr)
        return 2
    if not safe_server(args.server):
        print("--server must be https", file=sys.stderr)
        return 2
    while True:
        try:
            sent, large = sync(args.server, token, folder)
            if sent or args.once:
                print(f"sent {sent} file(s); {len(large)} over 16 MB skipped", flush=True)
        except OSError as error:            # includes HTTP errors; try again
            print(f"sync failed: {error}", file=sys.stderr, flush=True)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(max(args.interval, 10))


if __name__ == "__main__":
    sys.exit(main())
