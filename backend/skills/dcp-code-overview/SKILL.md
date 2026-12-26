---
name: Source review skill index
description: Lists the source-code vulnerability, research and attack-chain skills and when each one fits. Use first when you have code to review.
category: Source code review
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Source review skill index

The analyst has specialised playbooks under this tree. Load the one
matching your current hunting lane — don't load them all at once.

## Taint / source-review playbooks
Use when you have source code and are hunting a specific weakness class.

| Skill                                       | Use for                                                        |
|---------------------------------------------|----------------------------------------------------------------|
| get_skill("dcp-code-sql-injection")    | String-concat + format-string → SQL sink                       |
| get_skill("dcp-code-ssrf")             | User-controlled URL reaches http client                        |
| get_skill("dcp-code-deserialization")  | pickle / Java ObjectInputStream / .NET BinaryFormatter / YAML  |
| get_skill("dcp-code-ssti")             | User input rendered by Jinja/Twig/Freemarker/Velocity          |
| get_skill("dcp-code-xxe")              | XML parser with external entity expansion enabled              |
| get_skill("dcp-code-path-traversal")   | User input reaches filesystem path                             |
| get_skill("dcp-code-prototype-pollution") | JS merge / assign / clone of untrusted object                 |
| get_skill("dcp-code-command-injection")| User input → shell, exec, system                              |
| get_skill("dcp-code-idor")             | Missing authorization check on object reference                |
| get_skill("dcp-code-auth-bypass")      | Broken auth state machine, missing session checks              |
| get_skill("dcp-code-prompt-injection") | LLM prompts built from untrusted input                         |

## Research expansion playbooks

| Skill | Use for |
|---|---|
| get_skill("dcp-code-patch-diff") | Pinned vulnerable-to-fixed differential testing and variant analysis |
| get_skill("dcp-code-pattern-exhaustion") | Independent validation of related root-cause candidates |

## Chain playbooks
Use when you have a bag of individual findings and want to combine them
into a critical impact chain.

| Skill                                       | Use for                                                        |
|---------------------------------------------|----------------------------------------------------------------|
| get_skill("dcp-code-chain-ssrf-to-rce")  | SSRF → metadata → IAM → RCE                                |
| get_skill("dcp-code-chain-xss-to-takeover") | Self-XSS → CSRF → admin creds                            |
| get_skill("dcp-code-chain-cred-reuse")   | Low-priv cred → service pivot → domain admin               |
| get_skill("dcp-code-chain-idor-to-priv-esc") | IDOR on settings → role elevation                      |

## Technique selection

Identify the target's language / framework and select the matching
vuln-class skill. Chain playbooks require individual findings whose
prerequisites and effects can be combined into a complete impact path.
