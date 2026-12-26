---
name: "BloodHound analysis"
description: "Analyze authorized AD collection data in BloodHound CE with the active runtime's supported tools and mirrored GUI."
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# BloodHound analysis

BloodHound analyzes collected AD data; discovering a domain or opening its viewer does not populate the graph. Work only with the authorized domain and an existing collection path. Report missing collection access rather than claiming an empty graph proves safety.

## Standalone OSS runtime

If the hosted MCP tools are absent and the standalone `BloodHound CE ingest (operator-run)` tools are registered, use `BloodHound CE ingest (operator-run)` to check the local instance, `BloodHound CE ingest (operator-run)` for a compatible ZIP, and `BloodHound CE ingest (operator-run)` for bounded read-only queries. Never treat data from another instance as the current engagement's collection.
