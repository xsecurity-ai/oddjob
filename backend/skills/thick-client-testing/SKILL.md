---
name: Desktop client testing
description: Tests an installed program for stored secrets, client-side checks, weak updates and the server behind it. Use when the client ships a desktop application.
category: Reverse engineering
keywords: [thick client, fat client, Windows application, connection string, DLL hijacking, .NET]
roe_tier: active
version: "1.0.0"
---

# Desktop client testing

## When to use
The scope includes an installed program and the server it talks to. For Electron, also use `electron-fuses`. For native code questions, use `binary-reverse`.

A person runs the program on a disposable test machine. You plan, read what they bring back, and test the server side.

## First: what does it talk to?

| Design | What it means |
|---|---|
| Program straight to a database | The database login is on every user's computer. Look for it first |
| Program to an API | Test the API as `api-security` does; the program is only one caller |
| Program to a custom port | See `network-protocol-reversing` |

Ask the person for the list of connections while they use it (`netstat -b`, TCPView or `lsof -i`). Check each host with `list_scope` before sending anything.

## What is on the computer
Ask for:
1. The install directory and its permissions: `icacls "C:\Program Files\Acme"`. Can an ordinary user write there?
2. Settings: `*.config`, `*.ini`, `*.json`, the registry and the user's application data. Look for connection strings, keys and tokens.
3. A file and registry trace from Process Monitor while signing in.
4. Local databases and logs after use.
5. Services and scheduled tasks it installs, and the account they run as.

A secret encrypted with a key inside the program is readable by anyone who has the program.

.NET and Java programs decompile well: ILSpy or jadx. If the code can be exported, add it as a private repository and review it with `code-audit`.

## Checks that only the program makes
This is the most common serious flaw. List each: hidden menus, disabled buttons, limits, approval steps, "read-only" mode. For each:
1. Capture the request the allowed user's program sends.
2. Send the same request with the lower account, using `replay_request` for HTTP.
3. If the server does it, the check existed only on screen.

To see the traffic, the person sets a test proxy and trusts its certificate on the test machine. If the program ignores the proxy or refuses the certificate, they redirect at the network level or record inside the program with Frida. Import a proxy export with `import_report`.

## Updates and loading
- Is the update fetched over HTTPS, and is its signature checked **before** it runs? Read the code or let the person serve an altered file on the isolated network.
- Can an ordinary user change a file that a service runs?
- Does a program running with high rights load a library from a directory that users can write to? In Process Monitor, filter for `NAME NOT FOUND` ending in `.dll`.
- Does it register a link type (`acme://`) and pass the address to a command?
- Does it listen on a local port that a web page could call?

## If you find a database login
Tell a person at once. With approval, show it works by reading the server version and the current user's rights. Read no business data.

## What counts as proof
- Server side: the pair of requests from two accounts.
- Local rights: the permission entry, and a harmless file that ran as the higher account on the test machine.
- Secret: where it is stored, masked, and what it opens.

## False positives
- A writable directory that nothing privileged reads.
- A missing library searched only in protected directories.
- A token for the signed-in user in that user's own profile. Normal, if it expires.
- Being able to change one's own program. That matters only if the server trusts it.

## When to stop
Stop when each connection, stored secret, client-only check and update path has an answer. Do not test updates against the real update server.

## What to record
Program version and hash, system version, files and permissions, requests, and which steps a person did.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
