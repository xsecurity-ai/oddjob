---
name: Active Directory skill index
description: Points to the right Active Directory technique and explains what BloodHound data needs before you rely on it. Use first on a Windows domain.
category: Active Directory
keywords: [Kerberoasting, ADCS, DCSync, LAPS]
triggers:
  - "port:88"
  - "port:389"
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Active Directory skill index

## Playbooks
| Skill | Use for |
|---|---|
| get_skill("dcp-ad-kerberoasting")    | Roast SPN users, crack with hashcat |
| get_skill("dcp-ad-asrep-roasting")   | dontreqpreauth users |
| get_skill("dcp-ad-adcs-esc1")        | ESC1 template abuse → domain admin |
| get_skill("dcp-ad-dcsync")           | Replication rights → krbtgt dump |
| get_skill("dcp-ad-laps")             | LAPS local admin password extraction |
| get_skill("dcp-ad-netexec")          | NetExec (formerly CrackMapExec) cheatsheet — SMB/WinRM/LDAP/MSSQL modules |

## Collection prerequisites and analysis

2. Upload a compatible collection ZIP and verify successful completion. A discovered hostname alone does not populate BloodHound. Inspect collection coverage before interpreting absent results.
3. Use object profiles, exposure search, and bounded shortest paths to identify candidates. Treat replication rights, SPNs, and pre-authentication settings as leads until independently validated.
4. Record evidence. BloodHound graph results alone do not authorize target-facing work or prove compromise.
