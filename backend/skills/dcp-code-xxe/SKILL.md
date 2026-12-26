---
name: XXE (source code)
description: Reviews XML parsers in Java, Python and .NET for external entity loading and proves file read or SSRF. Use when you have source that parses XML.
category: Source code review
keywords: [XML external entity]
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# XXE (source code)

## Find parser sinks
- Java: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`
- Python: `lxml.etree`, `xml.dom.minidom`, `xml.sax`
- .NET: `XmlDocument`, `XDocument`, `XmlReader`

## Dangerous defaults
- DTD enabled
- External entities enabled
- Network/file entity resolution enabled

## Payloads
- File read: entity to `file:///etc/passwd`
- SSRF: entity to internal URL (metadata service, localhost admin)

## Validation
- Positive: parser output contains file content or internal response markers.
- Negative: same XML without entity expansion must not leak content.
