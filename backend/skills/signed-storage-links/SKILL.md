---
name: Signed storage link testing
description: Tests temporary upload and download links to cloud storage for excess scope and lifetime. Use when an application hands out links with a signature.
category: Cloud and containers
keywords: [presigned URL, S3, SAS token, Azure Blob, Google Cloud Storage, file upload]
triggers:
  - fingerprint:x-amz-signature
  - fingerprint:x-goog-signature
roe_tier: active
version: "1.0.0"
---

# Signed storage link testing

## When to use
An application uploads or downloads files through links that carry a signature. Whoever has the link has the access, so what matters is how the application hands them out and how much each allows. For open buckets, use `dcp-cloud-s3-takeover` and `dcp-recon-cloud-recon`.

## Recognize one

| In the address | Service |
|---|---|
| `X-Amz-Signature`, `X-Amz-Expires`, `X-Amz-SignedHeaders` | Amazon S3 and compatible |
| `sig`, `se`, `sp`, `sr`, `sv` | Azure shared access signature |
| `X-Goog-Signature`, `X-Goog-Expires` | Google Cloud Storage |
| `Signature`, `Key-Pair-Id`, `Policy` | CloudFront |

Find them with `list_web_urls`, `search_web_assets` in `text` mode, and in captured API answers with `get_web_packet`. A signature is a credential: mask it in every note.

## Read the link before testing it

| Question | Where |
|---|---|
| How long does it last? | `X-Amz-Expires` in seconds, `se` as a date |
| What may it do? | Azure `sp`: `r` read, `w` write, `d` delete, `l` list |
| How wide is it? | Azure `sr`: `b` one file, `c` whole container. `ss` and `srt` mean the **whole account** |
| Who signed it? | The key identifier in `X-Amz-Credential` |

An Azure link with `sr=c` and `l`, or an account-level link in a page, is worth reporting without further testing if the container holds private files.

## Test how links are handed out
This is where most flaws are. Use two test accounts and your own files.

1. **Whose file?** As user A, ask the application for a link to B's file, by identifier and by path. See `api-security`.
2. **Path from the client.** If the request to create a link includes a file name or key, try `../`, a leading `/`, an encoded slash, and another prefix. Compare the key in the returned link: you can see the flaw without fetching anything.
3. **Bucket from the client.** Change a `bucket` or `container` value to a made-up name. If the link is signed for it, the application signs whatever it is asked.
4. **Read or write from the client.** Ask for a PUT link where the page asks for GET.
5. **Signed out.** Ask for a link with no session.

## Test what an upload link allows
On your own upload only:
- **Overwrite.** Use the same link twice with different contents. Can the file change after it was checked for viruses or approved?
- **Type.** If `content-type` is not among the signed headers, upload a small harmless HTML file. Where is it served? On the application's own domain it is stored script; on the storage domain it matters much less.
- **Size.** Read whether a limit is signed. Do not upload a large file to find out.
- **Name.** Can the key replace a file that others load, such as a script? Judge from the key format. Never overwrite a file you did not create.

## Test lifetime
- Use your link after it should expire, and after signing out.
- Remove the file or your access, then use the old link.
- Check whether links reach places they stay: `Referer` headers to other sites, public pages, shared caches. `search_web_headers` shows `cache-control` and `referrer-policy`.

## What counts as proof
A link the application made for A that opens B's test file, or a returned link whose signed key lies outside A's area. For lifetime: the link, its stated end, and a later successful request.

## False positives
- A link to a public file.
- Changing the path in a signed link and getting 403. That is the signature working.
- The access key identifier in the link. It is not the secret.
- Long lifetimes on files that are not sensitive.

## When to stop
One of your own files per flaw. Do not list a container that turns out to be open beyond the first page, and do not open other people's files.

## What to record
The request that produced the link, its scope and lifetime, the masked link, and the test files you left. Remove them at the end.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
