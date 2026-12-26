---
name: Android app testing on a device
description: Runs an Android app on a test device to check storage, exported components, logs and traffic. Use after static reading leaves questions open.
category: Mobile
triggers:
  - fingerprint:apk
  - fingerprint:android
roe_tier: operator-go
version: "1.0.0"
---

# Android app testing on a device

## When to use
Static reading raised questions that need a running app, and a test device or emulator is available.

## Steps
1. Use only a device and test accounts set aside for this work.
2. Install the exact build in scope and note its version.
3. Invoke each exported component and deep link with benign values and watch the logs.
4. Inspect app storage and logs for credentials and personal data after signing in.
5. Proxy the traffic and test the backend as its own target.
6. Remove the app and test data afterwards.

## Evidence and reporting
Record the device, build, command and output. These steps are drafted for an operator to run.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
