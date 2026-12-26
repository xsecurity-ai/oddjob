---
name: Abandoned infrastructure dependencies
description: Finds expired domains, deleted buckets and old update hosts that software still trusts. Use when reviewing code, firmware or images that name outside hosts.
category: Supply chain
keywords: [domain expiry, dangling MX, bucket, telemetry, update server, ownership drift, decommissioned, RDAP, sinkhole]
roe_tier: recon
version: "1.0.0"
---

# Abandoned infrastructure dependencies

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
You have source, firmware, a container image, scripts or DNS data that name outside hosts. For a DNS record that points at an unclaimed service, use `dcp-recon-web-recon-subdomain-takeover`. This skill covers everything else that trusts a name: updates, scripts, mail, telemetry and callbacks.

## Boundary
Everything here is reading and lookup. Do not register a domain, create a bucket or publish a package to prove the point. Taking over a name can bring in strangers' traffic and personal data. It needs written approval and a data handling plan from the customer.

## Find the names
Look in source and its history, lock files, build and deployment files, image layers, firmware file systems, script bundles and documentation:

```bash
rg -n -i 'https?://|wss?://|s3[.-]|blob\.core\.|[a-z0-9._%+-]+@[a-z0-9.-]+' extracted/
```

Record the file, version and purpose of each name. Discard examples and test data.

## Check ownership
- Resolve the full DNS chain, including mail and name server records.
- Read registration data with RDAP or WHOIS: status, dates and registrar.
- For a bucket or hosted service, read the provider's own error. The same error can mean private, reserved or free.
- Use certificate logs and older releases to see who owned it before.

State how far the evidence goes:

| Level | Evidence |
|---|---|
| Sign | No DNS answer, expired registration or missing bucket |
| Available | The registrar or provider confirms that the exact name can be taken |
| Trusted | A deployed, in-scope system still contacts it |
| Accepted | That system would accept an answer from a new owner |

## Judge the impact
1. Is the reference in software that is still deployed, and when does it run?
2. What protects the answer: a signature, a pinned hash, or only TLS? TLS proves who holds the name now, not who should.
3. What would a new owner receive or control: updates, script in a trusted page, mail such as password resets, or device data?
4. With what rights is the answer processed?

## Verify
Trace the request in source, or watch a copy you control in a lab. Report the highest level you proved and say what is unproven.

## False positives
- A name that is free but only appears in comments, tests or old documentation.
- A name that is reserved and cannot be registered.
- Updates with an independent signature: forged code is blocked, though blocked updates and leaked metadata can still matter.

## Fix to recommend
Remove the reference from every supported version, keep ownership of names that shipped software trusts, sign updates, and add outside names to the decommissioning checklist.
