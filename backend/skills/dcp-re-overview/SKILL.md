---
name: "Reverser Skill Catalog"
description: "Root pointer for the binary reversing lane. Covers triage, Radare2 fallback, string extraction, packer unpacking, virtualized protectors, symbol risk, ROP, Ghidra deep analysis, and firmware extraction."
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Reverser Skill Catalog

## Playbooks
| Skill | Use for |
|---|---|
| get_skill("dcp-re-triage")            | First-pass ELF/PE/Mach-O triage |
| get_skill("dcp-re-firmware")          | Router / IoT firmware extraction |
| get_skill("dcp-re-packer-unpacking")  | UPX / ASPack / Themida / VMProtect |
| get_skill("dcp-re-virtualized-protectors") | VMProtect / VMP2 / Themida workflow |
| get_skill("dcp-re-rop-chain")         | Gadget hunting for exploit dev |
| get_skill("dcp-re-anti-debug-bypass") | IsDebuggerPresent, ptrace, NtGlobalFlag |
| (a skill not ported to Oddjob)            | Deep Ghidra analysis — decompile, xrefs, imports, P-code |
| get_skill("dcp-re-windows-internals") | Defensive driver exposure assessment in disposable Windows VMs |
| get_skill("dcp-re-game-security")     | Self-hosted game client, protocol, replay, and server-authority research |

## Workflow
1. Check which reversing tools the active runtime exposes.
2. `file` — format, arch, NX/PIE
3. `binwalk -E` — entropy + signature
4. If packed → follow the packer-unpacking skill, re-identify after unpack
5. `strings` — category=url/ip/crypto/secret/version to seed the graph
6. `nm -D` — review imported symbols
7. Version strings → `get_cve` + `search_exploits`
8. Record observations with record_fact and add_finding
