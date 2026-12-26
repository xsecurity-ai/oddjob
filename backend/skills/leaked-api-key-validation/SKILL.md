---
name: Leaked API key validation
description: "Confirms a found key's format, whether it is live and what it can reach before rating it. Use when a secret scanner flags a key; live checks need approval."
category: Exploitation
keywords: [secret]
triggers:
  - fingerprint:secret
  - service:https
  - port:443
roe_tier: active
ghost_tasks:
  - replay
version: "1.0.0"
---

# Leaked API key validation

A scanner match is a *candidate*, not a finding. A regex fires on random
tokens (Cloudflare challenge params `__cf_chl_tk`/`__cf_chl_rt_tk`, Okta
`exk…` app ids, base64 session tokens) all the time, and a real key may be
public-by-design or already dead. Rate it only after three checks.

## 1. Confirm the format
Read the value against the vendor's documented key format, not the detector
name. Examples:
- Supabase PAT is `sbp_` + 40 **lowercase hex**. `sbp_` with uppercase or a
  non-hex char is a false match, not a management token.
- A Sentry DSN (`…@…ingest.sentry.io/…`) is a client-side, write-only
  credential — public-by-design; exposure is event-spoofing at worst.
- A JWT (`eyJ…`) anon key is lower-impact than a management/service key.
Compute features rather than dumping the value: prefix, charset, length,
and whether the asset URL carries a challenge-token parameter.

## 2. Confirm it is live (operator-approved, read-only)
Firing a discovered key at a third-party vendor is a credential-use step —
get operator approval first. Then make the **lightest read-only** call and
compare to a bogus-key baseline:
- live vs rejected shows in the error (e.g. ipstack 101 invalid vs a
  downstream 106; Supabase "Invalid access token" for a valid-shape key vs
  "JWT could not be decoded" for a malformed one).
- Prefer a list/identity endpoint over anything that reads or mutates data.
- Never pull real data, run SQL, or change account state to "prove" a key.

## 3. Size the blast radius, honestly
Account/identity endpoints (e.g. an `/me`) may expose owner PII — a real
finding on top of the key itself. Record what the key can reach; do not go
deeper than needed to establish scope.

## Report
True-positive only after the format holds and a live check (or a sound
offline argument) confirms it. Public-by-design keys are false_positive
with a reason, not "the scanner was wrong." Remediation: rotate at the
account level (one rotation kills every host the key answered on) and move
any browser-embedded geo/edge lookups to the CDN.
