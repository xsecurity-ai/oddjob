---
name: Browser extension review
description: Checks what an extension may do and whether a web page can make it do that. Use when the client publishes, requires or bundles a browser extension.
category: Reverse engineering
keywords: [Chrome extension, CRX, XPI, manifest, content script, native messaging]
roe_tier: recon
version: "1.0.0"
---

# Browser extension review

## When to use
The client publishes a browser extension, requires one for staff, or its source is in a repository. The question is always the same: can a web page reach something only the extension should be able to do?

## Get the files
- With source: `add_repository`, `pull_repository`, then `list_repository_files` for the directory with `manifest.json`.
- Without: a person downloads the published package. A `.crx` or `.xpi` is a ZIP archive. They unpack it without installing it, and add the files as a private repository for review.

Record the version and the store identifier.

## Read the manifest first

| Key | What to note |
|---|---|
| `manifest_version` | 2 has a background page; 3 has a service worker and forbids remote code |
| `host_permissions`, `permissions` | `<all_urls>`, `cookies`, `webRequest`, `debugger`, `nativeMessaging`, `scripting` |
| `content_scripts.matches` | Which sites it runs on, and `all_frames` |
| `externally_connectable` | Which sites may message it directly. A wildcard is a lead |
| `web_accessible_resources` | Its pages that any site can load in a frame |
| `content_security_policy` | `unsafe-eval` or remote hosts |
| `update_url` | Updates from somewhere other than the store |

Write one line: "If fully abused, this extension can ...". It sets the ceiling for severity.

## Follow messages inward
There are three zones: the web page (hostile), the content script (shares the page's document) and the background (holds the permissions). Trace each crossing with `search_repository`:

1. **Page to content script:** `addEventListener("message"`. Does it check `event.source` and `event.origin`? A page can send anything.
2. **Content script to background:** `runtime.onMessage`. Does the handler check `sender.url` or `sender.tab`, and limit what may be asked? A handler that takes a URL and fetches it lets a page read other sites with the user's cookies.
3. **Other sites and extensions to background:** `onMessageExternal`, `onConnectExternal`.
4. **Background to a program on the computer:** `connectNative`, `sendNativeMessage`. What does that program do with the message?

Then the reverse direction:
5. Does data from a page reach `innerHTML`, `eval`, `executeScript` or `tabs.create` in an extension page? Script there runs with the extension's permissions.
6. What is in `chrome.storage`? Tokens in `sync` leave the computer.
7. Does it fetch code or rules at run time, and from where?

## Confirm it
A person loads the unpacked extension in a fresh browser profile with test accounts only, opens a local page that sends the message, and watches the background console. Use a harmless request, such as the title of a page that the test account owns.

## What counts as proof
A page on an ordinary origin causes a privileged action, or receives data from another site, with the message and result shown. Broad permissions alone are an observation.

## False positives
- A listener that only accepts messages from the extension's own pages.
- A content script match on a site the attacker does not control and that has no script injection.
- A wide permission the store listing explains and the code limits.

## When to stop
Stop when every message handler was read and each privileged call was traced back. Do not test with a person's real browser profile.

## What to record
Version, identifier, the manifest lines, the path from page to privileged call with file and line, and the test page. Report secrets in the package separately, masked.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
