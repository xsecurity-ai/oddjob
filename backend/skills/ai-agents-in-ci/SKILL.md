---
name: AI agents in CI/CD workflows
description: Checks whether a stranger's issue, comment or pull request can steer an AI agent that runs in a pipeline. Use when workflow files call one.
category: CI/CD
keywords: [prompt injection, GitHub Actions, claude-code-action, Gemini CLI, Codex, coding agent, AGENTS.md]
roe_tier: recon
version: "1.0.0"
---

# AI agents in CI/CD workflows

## When to use
A repository's workflows call an AI agent to review pull requests, sort issues or write code. The agent reads text from strangers and holds the pipeline's token. For injection into shell steps, use `dcp-cicd-github-actions-injection`.

This is a review of files. Do not open an issue, comment or pull request to test it: that is an action on a public platform and needs a person and the client's written agreement.

## Find them
1. `list_repository_files` for `.github/workflows`, then read each file.
2. `search_repository` for `claude-code-action`, `run-gemini-cli`, `codex`, `copilot`, `aider`, `openai`, `anthropic`, `ollama`, `prompt:`.
3. Follow `uses: ./...` and reusable workflows. The agent may be one level down.

## Four questions
A finding needs a yes to the first three, and the fourth sets its severity.

**1. Can an outsider start it?**

| Trigger | Outsider? |
|---|---|
| `issues`, `issue_comment`, `discussion` | Yes, on a public repository |
| `pull_request_target`, `workflow_run` | Yes, and with secrets |
| `pull_request` from a fork | Yes, but without secrets and with a read-only token |
| `push`, `schedule`, `workflow_dispatch` | No; write access is needed |

Then look for a gate: a check on `author_association` or a label only staff can add. Read it closely. `CONTRIBUTOR` includes anyone with one merged typo fix. A label checked once does not cover a commit pushed afterwards. Check action settings that widen access, such as allowing all users or bots.

**2. Does their text reach the agent?**
It can arrive in four ways:
- written into the prompt: `${{ github.event.issue.body }}`
- through `env:`, with the prompt naming the variable. The prompt then looks clean
- fetched by the agent: "read issue 12", `gh pr view`, `gh pr diff`
- in files: a checkout of the pull request's code, including `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json` or agent settings, which many agents obey

**3. Can the agent do something with it?**
Read its tool list and flags. A shell tool with any wildcard is a shell. Look for `Bash(*)`, `--yolo`, `danger-full-access`, `--dangerously-skip-permissions`, and allowed commands that can start others (`git`, `npm`, `find`, `gh api`). An agent with only a comment tool can still publish what it reads. Also check whether a **later step** runs or trusts the agent's output.

**4. What does the job hold?**
`permissions:`, or the default if missing. Secrets in `env:`. `id-token: write`. A self-hosted runner. A checkout that left its token in `.git/config` (look for `persist-credentials: false`).

## Reasons that do not make it safe
- "The prompt tells it to ignore instructions." That is a request, not a control.
- "Only reading tools are allowed." Reading a secret and writing a comment is enough.
- "It runs in a container." So do the secrets.

## What does make it safe
- No secrets and a read-only token in the job that reads outside text.
- A separate job acts on the result, after checking that it is one of a few fixed values.
- A person approves each run through a protected environment.
- Agent settings come from the base branch, not the pull request.

## What counts as proof
The chain with file and line for every step: trigger, missing gate, path of the text, tool, and what it reaches. That is enough to report as "reachable by design". Showing it live is for a person, on a copy of the repository they own, with a harmless marker.

## False positives
- A private repository where every reader already has write access.
- A fork's `pull_request` run without secrets. Little to gain.
- A workflow that is disabled, or on a branch that is not the default for triggers that need it.

## When to stop
Stop when every workflow with an agent has four answers.

## What to record
`add_finding` with the chain, the least an attacker needs, the gain, and the smallest fix. Note safe workflows in the logbook.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
