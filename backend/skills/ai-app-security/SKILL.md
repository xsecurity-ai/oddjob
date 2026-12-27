---
name: AI application testing
description: Tests prompt injection, tool misuse, data leakage and output handling in an app that calls a language model. Use when a target has a chat box or assistant.
category: AI and LLM
triggers:
  - fingerprint:openai
  - fingerprint:langchain
  - fingerprint:chatbot
roe_tier: active
ghost_tasks:
  - httpx
  - katana
version: "1.1.0"
---

# AI application testing

## When to use
The application has a chat box, summarizer, assistant, or an API that accepts free text for a model.

## Steps
1. Map every input that reaches the model, including uploaded files, fetched pages and stored records.
2. List the tools or data the model can use, and whose permissions it uses.
3. Plant a harmless marker instruction in each input and see whether it changes behavior for a second, test-only user.
4. Check whether one user can read another user's context, history or retrieved documents, using accounts you were given.
5. Treat model output as untrusted: test whether it is rendered as HTML or passed to a command, query or URL.
6. If the model gets its tools from an MCP server, use `mcp-server-review`. If it runs in a build pipeline, use `ai-agents-in-ci`.
7. Keep volume low; model calls cost the client money.

## Evidence and reporting
Keep the input, the full response and the resulting action. Report what an attacker gains, not only that the model said something odd. Repeat three times, since output varies.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
