---
name: Weak TLS protocols and ciphers
description: Confirms with a real handshake that a server offers SSLv3, TLS 1.0, TLS 1.1 or a weak cipher. Use when a scan flags deprecated TLS.
category: Web
keywords: [TLSv1.0, TLSv1.1, POODLE, SSL]
triggers:
  - port:443
  - port:21
  - port:465
  - port:993
  - service:ftps
  - service:https
  - fingerprint:tls
roe_tier: recon
ghost_tasks:
  - testssl
version: "1.0.0"
---

# Weak TLS protocols and ciphers

## Identify
A TLS endpoint — 443, an FTPS 21/990, a mail 465/993 — that a sweep flags
for SSLv3, TLSv1.0, TLSv1.1, RC4, or a POODLE/BEAST-class cipher.

## Why it matters
Deprecated protocols and ciphers are downgradeable and, for SSLv3 + CBC,
POODLE-decryptable. The finding is real only if the protocol is *offered*,
not merely listed by a heuristic that did not complete a handshake.

## Verify — confirm the handshake, don't trust the heuristic
Queue a Ghost `testssl` task against the exact host:port. `testssl`
completes real handshakes and reports which protocols and ciphers the
server actually accepts.

- SSLv3 offered → POODLE (CVE-2014-3566) confirmed.
- TLSv1.0/1.1 offered → weak-TLS confirmed.
- A local `openssl` often cannot test SSLv3 (compiled out), so a hand
  check can only confirm TLSv1.0/1.1; use the Ghost for SSLv3.
- Explicit FTPS on 21 needs STARTTLS (`-starttls ftp`); `testssl` handles it.

If the host is unreachable from the testing egress, the finding is
**could-not-determine**, not a clean negative — the scanner reached it from
a different vantage. Record the reachability gap; do not mark it resolved.

## Report
Finding per host:port, severity medium (TLSv1.0/1.1) or high (SSLv3/POODLE).
Evidence = the `testssl` output. Remediation: disable SSLv3/TLSv1.0/1.1,
require TLSv1.2+, drop RC4/CBC-only suites.
