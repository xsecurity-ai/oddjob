---
name: Industrial evidence notes
description: Explains what passive captures and read-only checks prove about industrial devices and process state. Use when judging an OT finding.
category: Industrial control systems
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Industrial evidence notes

Use the relevant existing technique skills for implementation details. These notes
explain technical prerequisites and evidentiary limits; they do not define an
engagement stage order, dispatch policy, or report lifecycle. Tool availability and
argument names come from the live schema. Authorization comes from the RoE.

## Industrial protocol evidence

Passive captures and read-only identification can reveal vendor, firmware, unit IDs,
function codes, exposed management paths and protocol authentication. Tools such as
modbus-cli, python-snap7 and OPC UA clients differ in default behavior; consult the
existing ICS technique skills and confirm a command is read-only before use.
A writable register or PLC interface does not establish process-level impact.

## State and safety context

Interpret register values against device model, scaling, process state and the
operator's safety envelope. Capture baseline state and restoration evidence for
any separately authorized write test. An emulator result does not prove that the
same operation is safe on a live controller. Preserve network segment, device
identity and observation timestamps; loss of telemetry during a test is a blocker,
not evidence of successful control.
