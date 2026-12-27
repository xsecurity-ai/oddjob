---
name: Firebase application testing
description: Tests Firestore, Realtime Database and Storage rules, Cloud Functions and ID token checks in Firebase apps. Use when a bundle or app holds a Firebase config.
category: Platforms and frameworks
keywords: [security rules, firebaseio, appspot, onCall, onRequest, App Check, GCS ACL, allUsers, custom claims]
triggers:
  - fingerprint:firebase
roe_tier: operator-go
version: "1.1.0"
---

# Firebase application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
A script bundle or mobile app contains a Firebase configuration (`projectId`, `storageBucket`, `appId`). Confirm that the project belongs to the customer and is in scope. The `apiKey` value identifies the project; it is not a secret.

## Identify
- Record `projectId`, the database URL and the bucket. Buckets often follow `<project>.appspot.com` or `<project>.firebasestorage.app`.
- With source, read `firebase.json` and the rules files it names. If no rules file is in the tree, the live rules are unmanaged: say so and rely on live tests.
- Get tokens for anonymous sign-in (if enabled), test user A and test user B.

### From an Android app
A person unpacks the package; Ghosts have no task for it. The settings are in resources, not only in code:

```
apktool d -s app.apk -o app/
grep -nE 'google_api_key|google_app_id|firebase_database_url|google_storage_bucket|gcm_defaultSenderId|project_id' app/res/values/strings.xml
unzip -l app.apk | grep -iE 'google-services|firebase|assets/'
```

- Hybrid apps keep it in `assets/`: look in the script bundle for `initializeApp(`. Flutter apps hold it as strings in `libapp.so`.
- An app may hold more than one project, such as test and production. Confirm each is the client's before sending anything.
- Function names appear next to `getHttpsCallable(` or `httpsCallable(`. The address is `https://<region>-<project>.cloudfunctions.net/<name>`.
- An API key limited to the app's package name can still answer when the caller sends the same `X-Android-Package` and `X-Android-Cert` headers. That limit is not a sign-in.

### Who can get an account?
Rules that only ask for a signed-in user are as strong as sign-up. Using an address you own, check whether anonymous sign-in and open sign-up work, when the app itself offers neither. One account is enough. If it works, repeat the tests below with that token, and remove the account afterwards.

## What to test
Write only to documents and files that your test accounts created, under a unique name. Remove them afterwards.

### Firestore
- Common weak rules: `if request.auth != null` as the only check, no check on which fields may change, and trust in a client-supplied `ownerId`.
- Run the same query as A and B and compare document IDs. Rules are not filters: a broad query must fail, not return a filtered list.
- As A, read B's test document, then try to add a field such as `role` to A's own document.
- Try `collectionGroup` queries, which can miss rules written for one path.
- Use the REST API as well as the SDK; the SDK can hide a missing rule.

### Realtime Database
Request `/.json?shallow=true` without a token. It returns only top-level keys, which is enough to prove open reads without downloading the database.

### Storage has two doors
| Address | What decides access |
|---|---|
| `firebasestorage.googleapis.com/v0/b/<bucket>/o` | Firebase Storage rules |
| `storage.googleapis.com/<bucket>/<object>` | Cloud IAM and object ACLs |

A 403 from one says nothing about the other. Test list, read and write on both. An object made public with `makePublic()` stays public after the rules are tightened. In rules, any matching `allow` wins, so a broad later match reopens a path that an earlier one closed.

### Cloud Functions
- The Admin SDK skips all rules, so the function must check ownership itself. Send B's identifiers with A's token.
- `onRequest` functions must verify the ID token themselves. Try no token, and a token from another project.
- Check functions triggered by a document write that grant a role from the document's content.

### App Check
App Check shows that a request came from the app. It is not authorization. Compare results with and without its header.

## Verify
Show the same request under two identities, and the response that proves access. For open storage, one object name and its type is enough. Mask personal data.

## False positives
- The `apiKey` in a bundle.
- Public marketing assets in a bucket.
- Cached copies of an object that is no longer public; add a unique query string and test again.
