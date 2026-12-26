---
name: "Binary Triage (fast path)"
description: "Fast-path binary triage — identify format/arch/mitigations, grab high-signal strings and imports in under a minute."
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Binary Triage (fast path)

## 1. Identify
```
file "./target" && readelf -h "./target"
```
Record: format, arch, bitness, NX, PIE, entry point. Add `file` node with these props.

## 2. Mitigation check
```bash
# checksec for extra signals (stack canary, RELRO, fortify)
apt-get install -y checksec 2>/dev/null || true
checksec --file=./target --format=json
```
Add any missing mitigation as a `vulnerability` node with severity=medium.

## 3. String harvest (categorized)
```
strings -n 8 "./target"   # look for: secret
strings -n 8 "./target"   # look for: url
strings -n 8 "./target"   # look for: crypto
strings -n 8 "./target"   # look for: version
```
Each hit in secret/crypto → add a `secret` node. Each url/ip → consider
adding an `entrypoint` or C2 candidate.

## 4. Imports risk
```bash
nm -D ./target 2>/dev/null | awk '$2=="U"{print $3}' > /tmp/imports.txt
# or
objdump -T ./target | awk '/\*UND\*/{print $NF}' > /tmp/imports.txt
```
Feed the list to `nm -D`. Anything with risk_score > 10 =
worth deeper look.

## 5. Version → CVE
For every version string found in step 3, call `get_cve` with the
candidate CVE IDs from `search_exploits` if it's a known library.

## 6. Handoff
If NX/PIE are both off AND there are dangerous C imports → this is a
prime exploit-dev target; load get_skill("dcp-re-rop-chain").
