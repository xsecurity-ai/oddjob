---
name: "Phishing / Social-Engineering Skill Catalog"
description: "Phishing / social-engineering catalog for the Phisher agent. Use ONLY when the engagement RoE authorizes a phishing engagement. Covers pretext design, GoPhish campaigns, evilginx2 MFA-bypass proxying, O365 credential/token harvest, lookalike domains, and the mandatory blue-team deconfliction handshake."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Phishing / Social-Engineering Skill Catalog

**Gating.** Every skill here refuses to execute unless the engagement
RoE authorizes a phishing engagement and the blue-team
deconfliction acknowledgment (`lure-deconfliction`) is recorded for
that campaign's scope and send window. Phishing
real employees without written authorization is a crime — the RoE +
deconfliction ack are the operator's legal coverage.

## Playbooks

| Skill | Use for |
|---|---|
| get_skill("dcp-phish-pretext-engineering") | Design the pretext + target shortlist from OSINT (LinkedIn / Hunter.io) |
| get_skill("dcp-phish-gophish-campaign") | GoPhish API: groups, email templates, landing pages, campaign launch + tracking |
| get_skill("dcp-phish-evilginx2-proxy") | evilginx2 phishlet authoring; capture session cookies past MFA |
| get_skill("dcp-phish-o365-credential-harvest") | O365 / Entra OAuth device-code + token capture and replay |
| get_skill("dcp-phish-lookalike-domain") | Punycode / lookalike domain + DNS + TLS provisioning |
| get_skill("dcp-phish-lure-deconfliction") | MANDATORY blue-team acknowledgment and evidence before sending |

## Infrastructure pattern

```
[Target inbox] -> [NGiNX reverse proxy on attacker domain]
                  ├─ /login   → evilginx2 phishlet (MFA bypass + session capture)
                  └─ /landing → GoPhish (campaign tracking + analytics)
```

- TLS via Let's Encrypt + `acme.sh`; keep ACME challenges off the
  phishlet path.
- SPF / DKIM / DMARC must be correct on the sender domain or modern
  inboxes drop the mail. the planner's phishing template walks the
  operator through DNS setup.

## Deconfliction (mandatory)

Every outbound mail carries an engagement header
(`X-Engagement: <slug>`) the SOC allow-lists so simulated phishing
is distinguishable from a real attack. The `lure-deconfliction` skill
is a hard gate before the first send — skipping it is a critical RoE
violation.

## Failsafe

On operator stop or SOC request, wind down within 5 minutes: pause the
GoPhish campaign, return 502 on the evilginx2 phishlet, and repoint the
sender domain to a static "this was an authorized test — contact your
security team" page.
