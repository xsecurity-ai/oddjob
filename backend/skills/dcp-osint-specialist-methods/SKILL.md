---
name: OSINT evidence notes
description: Explains source freshness, ownership and how to correlate public data without overclaiming. Use when judging an OSINT result.
category: Reconnaissance
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# OSINT evidence notes

Use the relevant existing technique skills for implementation details. These notes
explain technical prerequisites and evidentiary limits; they do not define an
engagement stage order, dispatch policy, or report lifecycle. Tool availability and
argument names come from the live schema. Authorization comes from the RoE.

## Public-source provenance

DNS/CT records, search results, repositories, breach references and internet-exposure
indexes have different freshness and ownership guarantees. Record source URL,
retrieval time, record time and what was directly observed. A certificate SAN or
search snippet is a candidate asset reference; it is not proof of current ownership,
reachability or inclusion in scope. NXDOMAIN for a guessed label is a failed lookup,
not an observed service.

## Correlation and sensitive material

Correlate organization/domain/identity claims using independent public evidence;
shared hosting or a matching brand string alone is insufficient. Redact secret
values in general notes and retain protected provenance separately. Never submit a
candidate credential to a third-party checker. Existing OSINT domain, identity,
code-leak and infrastructure skills cover collector-specific methods. Passive
collection does not establish current credential validity or target impact.
