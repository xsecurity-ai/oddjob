#!/usr/bin/env python3
"""Seed the explicitly requested local review instance. Never runs at app startup.

Creates a local account only on a fresh instance. Its random password is kept
in the ignored .env.local-review file, not in the fixture or source tree.
Re-running leaves existing dossiers and any reviewer edits untouched.
"""
import json
import secrets
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8000"
credentials = ROOT / ".env.local-review"


def call(path, method="GET", body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        BASE + path, data=json.dumps(body).encode() if body is not None else None,
        method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


fresh = call("/api/auth/setup-required")["setup_required"]
if credentials.exists():
    account = json.loads(credentials.read_text())
elif fresh:
    account = {"username": "reviewer", "password": secrets.token_urlsafe(15)}
    with credentials.open("x") as output:
        credentials.chmod(0o600)
        json.dump(account, output)
else:
    raise SystemExit("Existing local instance: use its own account; no changes made.")

token = call("/api/auth/setup" if fresh else "/api/auth/login", "POST", account)["access_token"]
projects = call("/api/projects", token=token)["items"]
if not any(p["code"] == "ACME-REVIEW" for p in projects):
    call("/api/projects", "POST", {
        "code": "ACME-REVIEW", "name": "Known Software · local design review",
        "description": "Illustrative sample data for reviewing the Known Software tab.",
        "status": "paused",
    }, token)
existing = call("/api/software?project=ACME-REVIEW", token=token)["items"]
names = {x["name"] for x in existing}
for dossier in json.loads((ROOT / "scripts/fixtures/known-software.json").read_text()):
    if dossier["name"] not in names:
        call("/api/software?project=ACME-REVIEW", "POST", dossier, token)
print("Review: http://127.0.0.1:5173/projects/ACME-REVIEW/software")
print("Username:", account["username"])
print("Password:", account["password"])
print("Credentials saved locally in .env.local-review (ignored by git).")
