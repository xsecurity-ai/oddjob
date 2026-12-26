---
name: macOS post-exploitation
description: Covers discovery, privilege escalation, persistence, credential access and detection notes on a Mac. Use when you have a shell on an in-scope Mac.
category: Post-exploitation
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# macOS post-exploitation

> Authorized engagements only. Stay within RoE scope; emulate destructive
> actions as benign proofs unless explicitly authorized.

## Discovery (T1087.001 / T1518 / T1647)
- `system_profiler SPSoftwareDataType SPHardwareDataType` — OS build, model, SIP.
- `csrutil status` — System Integrity Protection on/off.
- `dscl . -list /Users | grep -v '^_'` — local accounts; `id`, `groups`.
- `sw_vers`, `profiles status -type enrollment` — MDM/Jamf managed? (T1647 plist prefs).
- Installed security tooling: `ls /Library/Objective-See`, `pgrep -l 'CrowdStrike|SentinelOne|falcon|Jamf|santad'`.

## Privilege escalation
- **TCC bypass / abuse (T1548 family).** TCC gates access to Documents, Desktop,
  Downloads, camera/mic, Full Disk Access. Check `sqlite3
  ~/Library/Application\ Support/com.apple.TCC/TCC.db 'select * from access'`
  (user) and `/Library/Application Support/com.apple.TCC/TCC.db` (system, needs root).
  Abuse an already-FDA-granted app (e.g. a terminal/Electron app) to read
  protected data instead of triggering a prompt.
- **Sudo / admin group.** `sudo -n true` (cached creds), membership in `admin`.
- **Setuid hunting:** `find / -perm -4000 -type f 2>/dev/null`.

## Persistence
- **LaunchAgents / LaunchDaemons (T1543.001 / T1543.004).** Drop a plist in
  `~/Library/LaunchAgents` (user, no root) or `/Library/LaunchDaemons` (root,
  runs as root at boot); `launchctl bootstrap gui/$(id -u) <plist>`. The classic,
  noisy-but-reliable mechanism.
- **Login items (T1547.015)** via `osascript -e 'tell application "System Events"
  to make login item ...'` or a Service Management (`SMAppService`) helper.
- **Dylib hijacking / proxying (T1574.004).** Find apps with a writable/missing
  `@rpath` or weak-linked dylib (`otool -l <app>`); plant a malicious dylib that
  re-exports the original. Survives as the host app's identity.
- **Re-opened apps / cron / emond / at** — lower-signal fallbacks.

## Credential access (T1555.001)
- **Keychain.** `security find-generic-password -ga <svc>` /
  `security find-internet-password`; `security dump-keychain -d
  ~/Library/Keychains/login.keychain-db` (prompts unless unlocked). Offline:
  exfil the `*.keychain-db` + the login password and crack with `chainbreaker`.
- **Browser & app secrets** under `~/Library/Application Support/...` (often
  TCC-protected — see TCC abuse above).
- **Sudo/SSH keys** in `~/.ssh`, `~/.aws`, `~/.kube`.

## Collection, C2 & exfil
- Stage under `/tmp` or `~/Library/Caches`; archive with `tar`/`ditto`.

## Detection & defense (blue-cell notes)
- Monitor new plists in `*/LaunchAgents` and `*/LaunchDaemons` and `launchctl`
  bootstraps; alert on `xattr -d com.apple.quarantine`, ad-hoc `codesign`,
  `security dump-keychain`, and TCC.db reads by non-Apple binaries.
- Endpoint Security framework (ES) + tools like santad/Objective-See catch most
  of the above; LOTL via `osascript`/`launchctl` is the gap to watch.

## See also
