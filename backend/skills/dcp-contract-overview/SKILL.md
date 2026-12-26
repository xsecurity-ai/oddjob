---
name: "Smart Contract Audit Catalog"
description: "Smart contract audit lane — Solidity/EVM pattern scanner, Slither ingestion, Foundry PoC generation, DeFi attack playbooks."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Smart Contract Audit Catalog

## Playbooks
| Skill | Use for |
|---|---|
| get_skill("dcp-contract-reentrancy")         | Classic + read-only reentrancy |
| get_skill("dcp-contract-oracle-manipulation")| Single-block TWAP / spot price abuse |
| get_skill("dcp-contract-flash-loan")         | Flash-loan callback + unauth gadgets |
| get_skill("dcp-contract-access-control")     | Missing modifiers, wrong msg.sender |
| get_skill("dcp-contract-upgradeable-proxy")  | Uninitialized impl, storage clash |
| get_skill("dcp-contract-signature-replay")   | Cross-chain, ecrecover zero address |

## Workflow
1. Map the target: `find ./src -name '*.sol' | head -50`
2. `slither` on each file
3. Run slither: `cd . && slither . --json slither.json`
4. `slither_ingest("./slither.json")`
5. `read_facts` to see the highs
6. For each high, generate a Foundry PoC via `foundry_reentrancy_test` etc.
7. `forge test -vvv --match-contract Test_` to run
8. Promote passing PoCs as validated findings

## Default severity floor
| Impact                         | CVSS / Reward tier |
|--------------------------------|--------------------|
| Loss of user funds             | Critical (9.8+)    |
| Locked funds / permanent DoS   | High (7.5-9.0)     |
| Temporary DoS / griefing       | Medium (5-7)       |
| View-only data leak            | Low (3-5)          |
