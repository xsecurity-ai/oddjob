---
name: Recursive domain discovery
description: Expands seed domains into subdomains, certificates, addresses and live web services. Use early in an engagement or when new root domains are added.
category: Reconnaissance
keywords: [BBOT, subdomain enumeration, certificate transparency, attack surface]
triggers:
  - port:53
  - service:domain
roe_tier: recon
ghost_tasks:
  - amass
  - dnsx
  - httpx
version: "2.0.0"
---

# Recursive domain discovery

## When to use
Early in an engagement, when new root domains are added, or when a person has a BBOT scan to bring in. "Recursive" means each new name is fed back in until nothing new appears.

## Round one: passive
1. `list_scope` for the root domains and exclusions. Do not add a domain because it looks related.
2. `enumerate_domains(domains="acme.example", mode="passive")`. This asks public sources and sends nothing to the target.
3. `domain_candidates` lists what came back. Work through it:
   - under an in-scope root and it resolves: `promote_domain_candidates`
   - plainly another company's: `reject_domain_candidates`
   - in doubt, such as a brand name on another root: leave it for a person and say why

## Round two: resolve and probe
4. Queue `dnsx` for the promoted names. Keep every CNAME, not only addresses.
5. Queue `httpx` for the names that resolve. Read titles, redirects and certificate names.
6. Queue `reverse_ip` or `nslookup` for addresses the client owns. Skip shared hosting and CDN addresses: their neighbors are strangers.

## Round three: feed it back
7. Collect new names from certificates, redirects, CNAMEs, `Content-Security-Policy` headers (`search_web_headers`) and stored scripts (`search_web_assets`).
8. Return any new in-scope name to step 2 or 4.
9. Active guessing, `enumerate_domains(..., mode="active")`, sends many DNS queries. Use it once per root, when the rules of engagement allow it, after passive sources run dry.

Stop when a full round adds no new in-scope name, or after three rounds.

## Wildcards
Before trusting guessed names, resolve one that cannot exist, such as `oddjob-none-7f3.acme.example`. If it answers, the zone has a wildcard. Keep only names whose address, certificate or page differs from the wildcard's.

## When a person runs BBOT
Oddjob does not run BBOT. A person can, on an authorized testing host:

```
bbot -t acme.example -f subdomain-enum -rf passive -om json
```

- `-rf passive` keeps to modules that do not contact the target. Leave it off only if active recon is allowed.
- Do not enable modules that test logins or exploit anything.
- Import the output file with `import_report(content, fmt="bbot")`, or under Import. Do not paste it into a chat.
- The import holds back hosts outside scope. Check that list before adding any.

## What is worth a closer look

| Sign | Next step |
|---|---|
| CNAME to a service that says no such site | A takeover lead: `dcp-recon-web-recon-subdomain-takeover` |
| Names with dev, test, old, vpn or admin | Probe first |
| Private address in public DNS | Low by itself; keep it as a map |
| Name in certificates that never resolves | Record it; do not chase |

## False positives
- Certificate names that expired years ago.
- A CNAME to a cloud service that answers 404 because of a missing path, not a missing site.
- One application reached by forty names. Count it once.

## What to record
- Where each name came from. `add_target` for hosts added by hand, with the source in the note.
- `record_fact` for the wildcard behavior and naming pattern of each root.
- `add_logbook_entry` per round with counts: found, promoted, rejected, left for a person.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
