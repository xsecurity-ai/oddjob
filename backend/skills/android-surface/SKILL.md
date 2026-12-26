---
name: Android app static review
description: Reads an APK for exported components, deep links, embedded secrets, endpoints and unsafe settings. Use when a mobile target or APK is in scope.
category: Mobile
triggers:
  - fingerprint:apk
  - fingerprint:android
roe_tier: recon
version: "1.0.0"
---

# Android app static review

## When to use
A mobile target or an APK file is in scope.

## Steps
1. Record the package name, version and signing certificate.
2. Decode the manifest; list exported activities, services, receivers and providers, and their permissions.
3. List deep link schemes and hosts, and check whether app links are verified.
4. Search resources and code for keys, tokens and backend URLs; add in-scope URLs to the project.
5. Check cleartext traffic, backup, debuggable, custom trust managers and WebView bridges.

## Evidence and reporting
Quote the manifest or code line and the file it came from. Do not use a found key beyond one read-only validity check.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
