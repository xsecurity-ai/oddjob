---
name: Command-line argument injection
description: Tests whether input can add options to a command that runs without a shell, or change files it reads. Use when an app passes your text to another program.
category: Exploitation
keywords: [option injection, argv, response file, end of options, Best-Fit, ProcessBuilder, execve, git, curl, tar]
roe_tier: operator-go
version: "1.0.0"
---

# Command-line argument injection

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
An application passes your input to a program such as `git`, `curl`, `tar`, `ffmpeg` or a PDF converter. Shell escaping does not help here: the program itself reads a value that starts with `-` as an option. When a shell parses the text, use `dcp-web-command-injection`, or `dcp-code-command-injection` for source.

## Follow the value
```text
request -> validation -> argument list or command string -> process start
        -> the program's option parser -> any file or URL it then reads
```

- A list passed to `execve`, `subprocess` without a shell, or `ProcessBuilder` keeps each value whole. A space does not create a second argument.
- Windows joins the list into one string, and the child program splits it again by its own rules.
- A log that prints the list as text can suggest splitting that did not happen.

## What to test
### Options in place of a value
- In source, find values placed where a file name, host or branch is expected, with no `--` before them.
- Read the manual of the installed version for options that write a file, load configuration, run a helper or choose a proxy.
- Start with a harmless option that changes visible output, such as `--version` or `--help`.
- `--` is not supported by every program, and a subcommand may parse options again.

### Files the program reads
- Some programs expand `@file` or accept `--config`. Check whether you control the path or the content.
- A line break in a value written to a key and value file can add a new setting.

### Windows character conversion
Programs that use the older narrow-character functions convert Unicode to the system code page. Some characters then become `-`, `/` or a quote after validation. The result depends on the code page, so record it and test the exact build.

## Verify
- Show the final argument list from source, a trace in a lab or the program's own output.
- Pair the test with a control where the same text stays an ordinary value.
- State what you proved: control of one option, of any argument, or execution. They are different.
- On a live target, stop at a harmless option. Writing files or running a helper needs approval.

## False positives
- The value is a single argument and the program treats it as a plain operand.
- `--` is in place and respected.
- The option exists in another version, not the deployed one.

## Fix to recommend
Pass a list, put `--` before untrusted values, reject a leading `-` where a value never needs it, and keep configuration paths out of user control.
