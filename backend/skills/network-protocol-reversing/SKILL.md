---
name: Unknown network protocol analysis
description: Works out the message format of an undocumented service from captures and client code. Use when a port speaks something no scanner recognizes.
category: Reverse engineering
keywords: [packet capture, pcap, Wireshark, dissector, framing, replay, custom protocol]
roe_tier: active
version: "1.0.0"
---

# Unknown network protocol analysis

## When to use
A service answers but no tool names it, and it matters: it carries logins, controls something, or is open to the internet. Do not start here for a port nobody has tried to identify yet.

## Rule out the known
1. `list_services` for the port, with its banner and any bytes Nmap saved.
2. Queue `nmap` with version detection on that port only, and `testssl` if it might be TLS. Many "unknown" ports are a common protocol inside TLS.
3. Compare the first bytes:

| Bytes | Likely |
|---|---|
| `16 03` | TLS |
| `PRI * HTTP/2` | HTTP/2, perhaps gRPC: `dcp-api-grpc` |
| `30 8x` | ASN.1: LDAP or SNMP |
| `ac ed 00 05` | Java serialized objects: `dcp-web-deserialization` |
| `00 01 00 00 00 ff ff ff ff` | .NET binary objects |
| `08`, `0a`, `12` early and repeated | Protobuf |

4. `web_research` for the port number, product and banner. Leave out the client's name.

## Collect material
Ghosts cannot capture other people's traffic. A person records the real client talking to the server, on a test machine with a test account:
- the same action three times
- the same action with one value changed, such as a longer name
- sign-in, one read, sign-out

They give you hexadecimal text of each message with direction and time. Captures can hold passwords: use test accounts and mask them.

If it is encrypted, do not attack the cipher. The person records inside the client, before encryption, with Frida. The client's code is often faster still: see `binary-reverse`.

## Work out the format
Line up messages of one type and compare columns.

| What you see | Probably |
|---|---|
| Same bytes in every message | Marker or version |
| A number that grows with the message | Length. Check if it counts itself |
| Small number that differs by action | Message type |
| Rises by one | Sequence |
| Looks random, same place, same size | Session, nonce or signature |
| Last 2 or 4 bytes change with any change | Checksum |
| Near the current time in seconds | Timestamp |

Decide byte order from a length you know: 260 is `01 04` or `04 01`. Write the format as a table: offset, size, meaning, sure or guess. Then predict the next message before you look at it. A wrong prediction is the most useful thing you can get.

A person can turn the table into a Wireshark Lua dissector or a Kaitai description and run it over all captures. Any message that fails to parse shows where the table is wrong.

## Then ask the security questions
1. Does the server ask who you are, or trust a user name in the message?
2. Can a recorded message be sent again later, or from another connection?
3. Is anything signed? With what, and is the key in the client?
4. Do passwords or personal data cross in the clear?
5. Can one session name another user's object?

Answer these from captures and code where possible. Sending your own messages to the service needs a person's approval, because an unknown message can do anything. Start with a recorded read-only one. Never send changed lengths or random bytes to a live system: parsers crash. Industrial and medical devices are for a person only.

## What counts as proof
A message built from your table is accepted and does what you predicted, on a test account.

## False positives
- "No encryption" for a protocol inside a VPN or TLS tunnel you did not notice.
- A replay that is accepted but has no effect.
- A checksum taken for a signature.

## When to stop
Stop when the security questions are answered. The full format is not the goal. Stop at once if the service slows or drops connections.

## What to record
The format table, a sample of each message type with secrets masked, and answers to the five questions. Use `record_fact` for the format and `edit_service` or `add_service` for the product name.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
