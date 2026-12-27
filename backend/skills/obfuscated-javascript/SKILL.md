---
name: Reading obfuscated JavaScript
description: Recovers routes, keys and request signing from minified, bundled or obfuscated scripts. Use when a front end hides the API calls you need.
category: Reverse engineering
keywords: [deobfuscate, webpack, source map, minified, request signature, obfuscator.io]
roe_tier: recon
version: "1.0.0"
---

# Reading obfuscated JavaScript

## When to use
A script bundle holds something you need, such as a route, a request signature or a hidden feature, and it is hard to read. If you only need route names, `api-recon` is quicker.

## Which layer is it?
Remove only what stands between you and the answer.

| What you see | Layer | What to do |
|---|---|---|
| Short names on one line | Minified | Read it with line breaks added |
| `webpackChunk`, `__webpack_require__`, `System.register` | Bundled | Split into modules |
| An array of strings and calls such as `_0x3f2a(0x1b)` | String table | Decode the table |
| `while(true){switch(...)}` | Flattened control flow | Follow the order string |
| `debugger` in a loop, checks on its own text | Self-defense | Remove that function in a copy |
| `WebAssembly.instantiate` | Compiled | See `binary-reverse` |

## Step 1: look for the original
1. `list_web_assets` for the host, then `get_web_asset` with an offset near the end of the script. Look for `//# sourceMappingURL=`.
2. Request the map with `replay_request`, even if the comment is missing: try the script's address with `.map` added.
3. A map with `sourcesContent` holds the original files. Read those and skip the rest of this skill.
4. Look for an older or development build on another host, and for the library's public source.

A public map is a low finding by itself. Report what it reveals.

## Step 2: search the stored copy
Use `search_web_assets` in `text` mode, then read around each hit. Useful words survive minifying, because they are needed at run time:
- `Authorization`, `X-Signature`, `hmac`, `sha256`, `encrypt`, `nonce`, `timestamp`
- `/api/`, `graphql`, `wss://`, `postMessage`
- `isAdmin`, `role`, `featureFlag`, `debug`, `staging`

`search_web_assets` in `secrets` mode covers key formats. Many keys in a bundle are public identifiers by design.

## Step 3: unpack it
You cannot run tools on the script. A person does, on an isolated machine with a saved copy:

```
npx webcrack bundle.js -o out/     # splits modules, undoes common string tables
npx prettier --write out/**/*.js
```

Tools that decode strings may **run part of the script** to do it. For a script that could be hostile, use a disposable machine with no network. Never paste a client's script into an online tool.

A small string table can be read by hand: find the array, the function that indexes it, and the number it subtracts. Decode only the calls near your target.

## Step 4: watch it instead
When reading is slow, a person can use the browser's developer tools:
1. Set a request breakpoint on part of the address.
2. Do the action in the page with a test account.
3. Walk up the call stack from the pause to the function that built the value.
4. Note its inputs and output for three requests.

## Request signing
Write down what is signed (method, path, body, time), in which order, with which key and algorithm. A key that ships in the script is known to everyone, so the signature does not prove who sent the request. Then test what matters: with a correct signature, does the server still check authorization? See `api-security`.

## What counts as proof
Your description produces the same value as a captured request, or the route you found answers. A plausible reading is not proof.

## False positives
- Keys meant to be public: maps, analytics, Firebase `apiKey`.
- A hidden menu item whose route correctly answers 403.
- Test addresses inside a library.

## When to stop
Stop when the question is answered. Restoring a whole bundle is rarely worth it.

## What to record
Script address, its hash or date, the offset or module name, a short excerpt, and what is inferred. Put routes in `record_fact`. Mask any secret and tell a person before testing it.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
