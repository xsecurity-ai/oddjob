---
name: Finding evidence standards
description: "Sets what a finding must include and how to decide if it is true or false. Use before filing, confirming or rejecting any finding."
category: Reporting
keywords: [false positive, true positive, triage, validation, verified benign]
roe_tier: recon
version: "2.0.0"
---

# Finding evidence standards

## When to use
Before filing, confirming or rejecting any finding, including one from a scanner or another agent.

## Say what is claimed
Complete this sentence first:

> An attacker with **X** can do **Y**, which gives them **Z**.

- X is what they need: nothing, an account, a place on the network, a victim's click.
- Y is the action, on a named host and route.
- Z is something they could not do before.

If you cannot fill all three, it is a lead. If X already gives Z ("an administrator can change settings"), there is no flaw.

## Both halves
A true positive needs a **weakness** and **a way for an attacker to reach it**. Check each separately and quote the evidence for each. In code, trace the value back to where it enters. On a live host, show the request that anyone in position X could send.

## Try to prove yourself wrong
1. Send a control: the same request with the important part removed or harmless. If the answer is the same, you have not shown anything.
2. Repeat it. Once is an event; three times is behavior.
3. Look for another explanation: a catch-all page, a cache, a firewall, a honeypot, your own session.
4. Look for the check you may have missed: middleware, a gateway, the framework.
5. Is it documented or standard behavior? A product doing what its manual says is a finding only if this deployment makes it harmful.
6. Does it matter here? The data is public, or the feature is off.

Do the same before **rejecting**. "It looks fine" is not evidence. A false positive needs the fact that refutes the claim.

## Choose the outcome

| Outcome | Needs |
|---|---|
| `true_positive` | Weakness and reach both shown, control passed |
| `false_positive` | A fact that contradicts the claim, quoted |
| `verified_benign` | It exists as reported, and someone checked that it does no harm |
| `needs_investigating` | Anything else, with the open question written down |

Not enough for `false_positive`: the request was blocked, the host was down, you ran out of time, or the scanner is often wrong. Not enough for `true_positive`: a version number, a scanner's confidence, a CVE's existence, or several tools agreeing on the same banner.

## Common cases

| Report | What decides it |
|---|---|
| Outdated version | Backported fix? Affected feature on and reachable? |
| Reflected input | Runs in a browser in that exact context, not just appears |
| SQL injection by delay | Delay follows the number you send, several times, against a control |
| Server fetches a URL | Callback came from the server's address, not your browser or a link scanner |
| Exposed file | Content is what the name suggests, not a 200 error page |
| Secret in a script | Not a public identifier; a person decides on testing it |
| Missing header | What attack does it allow on this page? If none, leave it out |

## Severity
Rate what you showed, not what might follow. Needing an account, a click or a rare setting lowers it. Combine findings into a chain only when you have shown each step. Set `cvss_vector` with `edit_finding`, and check that each part matches the evidence.

## What every finding holds
1. Host, port, route and time.
2. The request and response exactly as captured. Never rebuild or tidy them.
3. The control and its result.
4. The three-part sentence.
5. Steps another person can repeat without asking you.
6. What you did not test.

Attach the proof of concept and its exit result. Keep third-party intelligence apart from what you saw. Mask secrets and personal data. Attempts and observations go in the logbook; only confirmed issues become findings.

## When to stop
Stop once impact is shown. More data is not more proof. If only a harmful step would settle it, leave `needs_investigating` and ask a person. If evidence later changes or cannot be repeated, say so and lower the status.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
