---
name: Kerberos delegation abuse
description: Finds accounts trusted to act for other users and shows safely what that trust allows. Use when you hold any domain account in an internal test.
category: Active Directory
keywords: [unconstrained delegation, constrained delegation, RBCD, S4U2self, S4U2proxy, msDS-AllowedToActOnBehalfOfOtherIdentity]
roe_tier: operator-go
version: "1.0.0"
---

# Kerberos delegation abuse

## When to use
An internal test, with a domain account that the client gave you or that was approved for use. Delegation lets a service act as the user who called it. Set too widely, it lets the service act as anyone.

Every command here is for a person on an authorized testing host. Ghosts have no task for this. Finding the settings only reads the directory. Using them does not: get approval for each account and target.

## The three kinds

| Kind | Setting | Who gains |
|---|---|---|
| Unconstrained | `TRUSTED_FOR_DELEGATION` | Whoever controls that computer keeps the tickets of all who connect |
| Constrained | `msDS-AllowedToDelegateTo` | Whoever controls that account can act as others to the listed services |
| Resource-based | `msDS-AllowedToActOnBehalfOfOtherIdentity` on the target | Whoever may **write** that value on a computer can take it over |

## Find them (reads only)
```
impacket-findDelegation acme.example/tester -dc-ip 198.51.100.10
```

It asks for the password; keep it off the command line. Or by LDAP filter:

```
(userAccountControl:1.2.840.113556.1.4.803:=524288)    unconstrained
(msDS-AllowedToDelegateTo=*)                           constrained
(msDS-AllowedToActOnBehalfOfOtherIdentity=*)           resource-based
(userAccountControl:1.2.840.113556.1.4.803:=16777216)  constrained, any sign-in type
```

BloodHound shows the same as `AllowedToDelegate`, `AllowedToAct` and, for write access, `GenericWrite` or `AddAllowedToAct` on a computer.

Leave out domain controllers from the unconstrained list: they always have it.

## Decide which matter
1. Do you control the delegating account, or have an approved path to it? If not, it is a configuration finding, not a proven path.
2. What is the target service? The service part of the name is not protected, so permission for `time/host` also gives `cifs/host` or `http/host`. Judge by **host**, not by service.
3. Can the users that matter be used? Members of Protected Users and accounts marked "sensitive and cannot be delegated" are refused.
4. For resource-based: who can write to the computer object, and do you hold any account with a service name? By default each user may add ten computers: read `ms-DS-MachineAccountQuota`. A value of 0 blocks the easy route.

## Show it, with approval
**Constrained.** Ask for a ticket as a **test user the client named**, not as an administrator:

```
impacket-getST -spn cifs/files.acme.example -impersonate test.user2 \
  -dc-ip 198.51.100.10 acme.example/svc-web
```

Then list one share as that user. The ticket plus the listing is the proof.

**Resource-based.** This changes the directory. Before it: save the current value, agree who will restore it, and note the time. After it: restore the value, remove any computer account you added, and read both back to check. If you cannot restore it, do not start.

**Unconstrained.** Proof by configuration is normally enough: the flag, plus evidence that you control the host. Waiting for or forcing an administrator's connection collects real people's tickets. Do it only if the client asked for exactly that.

## What counts as proof
- Configuration: the attribute as read, with date and account used.
- Path: a ticket for the agreed test user and one harmless read.

## False positives
- Domain controllers with unconstrained delegation.
- A disabled account or a computer that no longer exists.
- `KDC_ERR_BADOPTION` usually means that the user is protected or the ticket cannot be forwarded. The path does not work for that user.

## When to stop
One user and one read prove the path. Do not go on to a domain controller because you can: describe that step and ask.

## What to record
`add_logbook_entry` for each command with time and accounts, since defenders will want to match events 4769, 5136 and 4741. In the finding: the account, kind, target host, what it gives, and the fix. Record credentials and tickets only where the engagement keeps them, never in a note.

**Fix:** remove unconstrained delegation, protect administrators with Protected Users, set the machine quota to 0, and limit who can write to computer objects.

Method drawn in part from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
