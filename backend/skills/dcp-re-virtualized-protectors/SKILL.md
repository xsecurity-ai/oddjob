---
name: VMProtect and Themida analysis
description: Recovers virtual machine entry points, handlers and control flow facts by hand. Use when code is virtualized and normal unpacking fails.
category: Reverse engineering
keywords: [VMP2, CodeVirtualizer, radare2, Ghidra]
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# VMProtect and Themida analysis

Use this for VMProtect 2, VMP2 tooling questions, Themida, CodeVirtualizer,
and other VM-based protectors. Do not promise automatic devirtualization.
Most wins come from disciplined recovery of VM control-flow facts.

## Source Guidance

Back Engineering Labs' public VMP2/Themida work points to one durable rule:
Avoid brittle VM-handler pattern matching. Handler layouts, opcode tables,
and dispatch glue change too easily. Prefer incremental lifting and control-flow recovery with as little VM-specific logic as possible.

## Loop

1. `file` and `binwalk -E` first; record format, arch, entropy, and
   protector strings.
2. Use radare2 or Ghidra to locate VMEnter stubs, handler-table
   references, VM context/virtual stack sections, and suspicious indirect
   dispatch loops.
3. Recover VIP movement. For VMProtect 2, track bytecode/module loads feeding
   the indirect jump. For Themida, expect branch state in VM context and trace
   the branch-taken flag through the VPC update.
4. Classify VMEXIT behavior: return to native epilog, call-shaped exit, or
   unsupported-instruction exit. Record stack displacement evidence.
5. Prefer trace/lift plans that run simple optimizations to convergence:
   constant promotion over VM-private ranges, constant folding, instruction
   combination, branch folding, dead-store/dead-dependency cleanup, and stack
   pointer rewrite.
6. If using VMP2-style tooling, treat `vmemu`/`vmprofiler`/`vmprofiler-cli`
   outputs as evidence, not ground truth. Re-check recovered paths in r2/Ghidra.
7. Write findings with exact addresses, section names, vmenter candidates,
   VMEXIT classification, VIP source, and unresolved symbolic branches.

## Report Shape

- Protector: VMProtect / VMProtect 2 / Themida / CodeVirtualizer / unknown
- Entrypoints: candidate VMEnter addresses and why
- Dispatch: handler-table location, decrypt/transform clues, indirect jump path
- VIP: source load or Themida branch flag/VPC update evidence
- VMEXIT: stack displacement and native continuation/call target
- Recovery plan: trace, lift, or manual simplification; no fake devirt claims
