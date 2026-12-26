---
name: "Firmware Extraction Playbook"
description: "Router / IoT firmware extraction pipeline — unpack nested filesystems, locate web server, identify backdoor credentials."
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Firmware Extraction Playbook

## 1. Extract
```bash
apt-get install -y binwalk squashfs-tools cramfsprogs
mkdir -p ./fw && cp ./firmware.bin ./fw/ && cd ./fw
binwalk -eM ./firmware.bin
find _firmware.bin.extracted -name "squashfs-root" -o -name "rootfs"
```

## 2. Map the root
```bash
ROOT=$(find _firmware.bin.extracted -type d -name "squashfs-root" | head -1)
ls -la "$ROOT/etc/"
cat "$ROOT/etc/passwd"          # look for hardcoded users
cat "$ROOT/etc/shadow"          # password hashes — feed to hashcat
cat "$ROOT/etc/init.d/S*" 2>/dev/null
cat "$ROOT/etc/rc.d/rc.local" 2>/dev/null
```

## 3. Web server binary
```bash
find "$ROOT" -name "httpd" -o -name "lighttpd" -o -name "nginx" -o -name "boa"
# For each: file + strings + nm -D
```
CGI binaries under `www/cgi-bin/` are the highest-yield targets — often
one file per endpoint with direct `system()` calls from query params.

## 4. Hardcoded credentials
```
strings -n 8 web_server_binary   # look for: secret
strings -n 8 web_server_binary   # look for: crypto
```
Also check for base64 / hex key patterns near `strcmp` calls (manual
audit via the active Ghidra runtime. Hosted runs import the extracted binary
under `.` with `Ghidra import`; use `the Ghidra tool list` for
native capabilities not initially listed. Standalone runs may expose local
script generation tools instead.)

## 5. Authentication bypass audit
Look for:
- Magic string comparisons (`strcmp(user, "admin")`)
- Debug backdoor paths (`/debug`, `/cgi-bin/shell`, `.sys`)
- UART/JTAG enabled in bootargs (check `bootargs.txt` in extraction)

## 6. Cross-reference CVEs
For the extracted busybox / kernel / dropbear / openssl versions:
```
search_exploits  # busybox 1.27.2
get_cve("CVE-2021-28831")
get_cve("CVE-2023-0464")
```

## 7. Record
Add:
- `repo` node for the firmware image
- `file` nodes for each interesting binary
- `credential` nodes for any hardcoded creds
- `vulnerability` nodes for each audit finding
- `entrypoint` for each cgi-bin path
