---
name: "Path Traversal Playbook"
description: "Hunt directory traversal and archive traversal (ZipSlip/TarSlip) from user input to filesystem operations."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Path Traversal Playbook

## Find sinks
- `open(user_path)`, `send_file(user_path)`, file download endpoints, archive extraction APIs.

## Probe payload classes
- Relative traversal: `../../../../etc/passwd`
- Encoded traversal: `%2e%2e%2f`
- Mixed separators: `..\\..\\windows\\win.ini`
- Archive traversal: entries like `../../app/config.py`

## Verify controls
- Canonicalization done before allowlist check.
- Path confinement to intended root.

## Validation
Confirm unauthorized file read/write outside allowed directory with positive and negative controls.
