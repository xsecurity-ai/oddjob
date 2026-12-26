---
name: Exposed admin panels
description: Confirms what a reachable management login is and whether it enforces sign-in, without guessing passwords. Use when a scan finds an admin interface.
category: Web
keywords: [management panel, login]
triggers:
  - fingerprint:admin-panel
  - fingerprint:login
  - service:https
  - port:443
  - port:8080
  - port:8443
version: "1.0.0"
roe_tier: active
ghost_tasks:
  - httpx
  - screenshot
---

# Exposed admin panels

## Identify
A management UI reachable from the testing egress — `/admin`, `/manager`,
a vendor console, a device login (`acme.example/login`). Confirm it is the
panel it looks like: fingerprint the product/version (Server header, login
markup, favicon hash, a `/version` route), and screenshot it. A branded
error page or a WAF interstitial is not a panel; read the actual response,
not a guessed path's 404.

## Verify — safe auth-surface checks only
- **Reachability + identity**: is it internet-facing, and what product/
  version? Map the version to local CVE/exploit leads.
- **Auth required?** An unauthenticated GET that returns the dashboard
  (not a redirect to login) is the finding. A `401`/`302-to-login` means
  auth is enforced — record that, do not call it bypassed.
- **Do not try default or guessed passwords, and never spray them.** A person
  may test one documented default pair, and only where the engagement's rules
  explicitly allow it. The agent never runs it and never queues it: a few
  attempts can lock accounts or DoS an SSO/IdP.

## Do not
- Do not brute-force or enumerate users at volume.
- Do not submit forms that create/modify/delete state to "prove" access.
- Do not follow redirects when measuring response headers (you will record
  the login page's headers as the panel's).

## Report
Finding scales with exposure: an unauthenticated internet-facing admin
panel is high/critical; an auth-enforced but internet-facing one is a
lower-severity exposure note. Evidence = screenshot + the fingerprint +
the unauthenticated response. Remediation: put it behind VPN/allowlist,
enforce auth + MFA, change defaults.
