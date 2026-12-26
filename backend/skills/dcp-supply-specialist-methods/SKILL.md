---
name: Supply chain evidence notes
description: Explains what SBOMs, lockfiles and registry data prove, and how to build harmless test packages. Use when judging a supply chain finding.
category: Supply chain
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Supply chain evidence notes

Use the relevant existing technique skills for implementation details. These notes
explain technical prerequisites and evidentiary limits; they do not define an
engagement stage order, dispatch policy, or report lifecycle. Tool availability and
argument names come from the live schema. Authorization comes from the RoE.

## Resolution and build boundaries

SBOMs, lockfiles, registry metadata and CI configuration describe different parts
of the dependency path. Compare name/version, registry precedence, integrity pins,
trusted publisher and actual resolver behavior. An unclaimed public name alone
does not prove internal dependency confusion. Similarly, an unpinned action is a
risk signal rather than proof that an attacker controls the executed revision.

## Harmless validation artifacts

Use an authorized isolated resolver/build environment and a clearly labeled benign
marker to attribute package resolution or build-step execution. Preserve resolver
configuration, exact dependency graph, build identity and logs. A local result
requires explicit deployment assumptions before claiming production exposure.
Existing supply-chain technique skills cover confusion, typosquatting and pipeline
injection mechanics. Do not publish functional malware or mutate an upstream
package to demonstrate a candidate boundary.
