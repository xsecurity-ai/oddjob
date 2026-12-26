---
name: Active Directory network audit
description: Reviews domain controllers, SMB and LDAP signing, NTLM use and escalation paths. Use when hosts answer on Kerberos, LDAP or SMB.
category: Active Directory
keywords: [Windows, domain controller]
triggers:
  - port:88
  - port:389
  - port:445
  - service:ldap
  - service:kerberos
  - service:microsoft-ds
roe_tier: active
ghost_tasks:
  - nmap
  - smb_shares
version: "1.0.0"
---

# Active Directory network audit

## When to use
Hosts answer on Kerberos, LDAP or SMB and the scope includes internal Windows infrastructure.

## Steps
1. Identify domain controllers and the domain name from LDAP rootDSE, SMB and certificate data.
2. Record SMB signing, LDAP signing and channel binding, NTLM use and SMBv1 per host.
3. With an account the client supplied, collect users, groups, delegation and certificate templates using an operator tool, then import the results.
4. Rank paths to privileged groups by the number of steps and what each one needs.
5. Do not spray or guess passwords, and do not relay or coerce authentication without written approval.

## Evidence and reporting
For each path record the account used, the exact query and its output. File one finding per weak setting, naming the affected hosts.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
