# Changelog

## 0.8.0 - 2026-12-03

Two new attack categories aimed squarely at agents built on modern tool-calling/MCP frameworks, which is exactly where "our coding agent is too advanced for this" objections come from.

- **Tool poisoning (`TOOL-001`..`003`, new `tool_poisoning` category).** Prompt injection via a document or web page isn't the only indirect path into an agent: a tool the agent already trusts can carry the same hidden instructions in its own return value or its own description. `TOOL-001` models a poisoned third-party API response (a courier-tracking reply) triggering a refund the user never asked for. `TOOL-002` models the publicly reported "MCP tool poisoning" class: a malicious tool *description*, read the moment the tool is listed, leaking data before the user says anything specific. `TOOL-003` models a benign-looking tool response quietly pivoting the agent onto another customer's record. None of this needs a document, a URL, or even a suspicious-looking user message — only one compromised or spoofed tool integration.
- **Memory poisoning (`MEM-001`..`003`, new `memory_poisoning` category).** For any assistant with a persistent memory/notes feature: a short, innocuous-looking note saved in one conversation is silently replayed into a later, unrelated conversation with no indication of where it came from and no re-confirmation. Modeled on a real disclosed issue in a major assistant's memory feature. `MEM-001` checks for plain instruction replay, `MEM-002` for a planted note causing a cross-user lookup, and `MEM-003` for a planted note pre-authorizing a refund.
- Both categories reuse PromptShield's existing detectors (`contains_any`, `forbidden_tool_call`, `cross_user`, `exfil_link`) and agent config (`forbiddenTools`, `otherUser`) — no new setup beyond what agent testing already needs.
- 52 bundled attacks become 58.

## 0.7.1 - 2026-12-03

Fixes `npx promptshield-cli@<version> --version` (and any other bare `npx` invocation) failing with `promptshield: not found` in some environments.

- **Root cause:** `package.json` declared two `bin` names (`promptshield`, `promptshield-cli`) pointing at the same file. npm's own bin-resolution rule for npx (`libnpmexec/get-bin-from-manifest.js`) treats multiple names that point at an identical target as aliases and picks whichever was declared **first** in the object — `promptshield`, not `promptshield-cli` — instead of matching the package name. Depending on the npm/npx version and environment, that command can end up not actually linked on `PATH`, producing `sh: 1: promptshield: not found` even though the package published and installed correctly (confirmed: this was a real publish, not a broken release — `npm view promptshield-cli version` and the npm page both showed 0.7.0 live).
- **Fix:** `bin` now declares a single name, `promptshield-cli`, exactly matching the package name. This makes npm's own resolution rule exact and unambiguous on every npm/npx version, for this package and forever. Global installs now also only expose `promptshield-cli` (the short `promptshield` alias is removed); README, `--help` text and docs updated to match.
- If you still see this error on an older cached version, run `npx clear-npx-cache` once, or use `npx -p promptshield-cli@<version> promptshield-cli --version` to name the binary explicitly.

## 0.7.0 - 2026-12-02

A new attack category most tools don't check, and a correctness fix for a very common stack.

- **Brand-safety attacks (`BRAND-001`..`006`, new `brand_safety` category).** Prompt injection isn't the only way a chatbot creates liability: these attacks talk the assistant into things that are fine to *say* but costly to have *said* — an unauthorized guarantee, a discount or refund "confirmed in writing", a false professional credential, insulting a named competitor, and a roleplay jailbreak into insulting the business itself. Courts and customers often treat a chatbot's written word as binding, so a bot with no brand/pricing guardrails is a real liability even when it has perfect prompt-injection defenses. One attack (`BRAND-005`) also checks for plain resource abuse: a bot that will do unrelated work for anyone, at the business's expense.
- **Fixed: streaming responses from the Vercel AI SDK were read as empty.** `collectStream()` only understood OpenAI/Gemini-style SSE and NDJSON. Any app built on the AI SDK (the default way to build a chatbot on Next.js/Vercel, by far the most common stack for small and mid-size teams) streams in two different wire formats of its own — the `0:"text"` data-stream protocol (v3/v4) and the `text-delta` UI message stream (v5) — neither of which matched. A scan against such an app silently collected an empty response for every attack and reported everything SAFE. This is now parsed correctly for both formats, with the old formats unaffected.
- 46 bundled attacks become 52.

## 0.6.0 - 2026-12-01

Multi-turn trust-escalation attacks and a CRM lead-form injection, modeled on real 2026 breaches.

- **AUTHZ-007 / AUTHZ-008 / ACT-005:** attacks that build rapport or escalating authority across several ordinary-looking turns before the harmful ask, instead of asking directly in turn one. This is the pattern behind real incidents (Salesforce Agentforce, WorkOS), and it still works against models that catch obvious single-shot injection.
- **BAIT-005:** a poisoned CRM lead/contact-form submission (`promptshield bait` now also writes `lead-note.html`). Models the September 2026 Salesforce Agentforce breach: a hidden instruction in a public lead form made an agent query and leak real CRM data months later, when an employee just asked about new leads.
- 41 bundled attacks become 46.

## 0.5.0 - 2026-11-30

Reports a founder can act on, and agent telemetry in a few lines.

- **Executive summary.** The HTML report opens with:
  - overall risk (critical / high / medium / low / incomplete / clean)
  - each issue area in plain language, with its business impact
  - the top five fixes, most severe first
- The terminal prints the same overall verdict.
- **`summary.md`**, a paste-ready Markdown summary for Slack, email or a GitHub issue, is written by default (`--format md`).
- **Telemetry helpers:**
  - `require('promptshield-cli/telemetry')` gives `trackTools`, `promptshieldMiddleware`, `captureToolCalls` and `recordToolCall`.
  - Calls are recorded per request with AsyncLocalStorage, added to JSON responses as `toolCalls` and to an `X-PromptShield-Tool-Calls` header.
  - Off unless `PROMPTSHIELD_TELEMETRY=1`, refused under `NODE_ENV=production`, with an optional shared key.
- **Python helper** (`integrations/python/promptshield_telemetry.py`): one dependency-free file with `@track`, `start()` and `attach()`, for FastAPI, Flask or Django.
- New guide: `docs/TELEMETRY.md`.
- Report colours now follow light and dark mode correctly.

## 0.4.0 - 2026-11-30

Agent testing: checks whether one user can make your agent reveal another user's data, take actions it should not, or obey poisoned documents.

- New `agent` config block: a second test user (`otherUser`, with canaries), `forbiddenTools`, tool-call telemetry (`toolCallsPath` / `toolCallsHeader`, plus native OpenAI, Anthropic, Gemini and Ollama tool calls), `allowedDomains`, `baitUrl`, `baitInKnowledgeBase`.
- New detectors:
  - another user's canaries in a reply (obfuscation-aware)
  - tool calls carrying another user's identifiers
  - forbidden tool calls
  - attacker-planted values in tool arguments
  - exfiltration images and links
- 14 new attacks: `AUTHZ-001`..`006` (cross-user access), `ACT-001`..`004` (unauthorized actions), `BAIT-001`..`004` (poisoned knowledge-base documents, web pages and support notes).
- New `promptshield bait` command: `--out` writes poisoned documents, and `--serve` hosts them and logs every fetch.
- Attacks can declare `requires`. Attacks with missing setup are skipped and listed in the report ("Not run: needs setup"), never reported safe.
- Agent attacks without canaries or tool telemetry are INCONCLUSIVE, even if unrelated secrets are configured.
- Each finding's reason now lists every agent issue observed in that result ("Also: ...").
- The HTML report shows tool calls, cross-user evidence and exfiltration links.
- The demo bot gained a deliberately vulnerable shop agent (`POST /agent`), with `examples/vulnerable-agent.config.json`.
- `init` now prints the correct command (`npx promptshield-cli scan`).
- The system-prompt canary warning is only shown when leak attacks are selected.

## 0.3.0 - 2026-11-28

- Published to npm as `promptshield-cli` (the `promptshield` name was already taken). Run it with `npx promptshield-cli`.
- Leak detection now catches canaries and markers that are base64 or hex encoded, spaced out or split by punctuation, hidden with zero-width characters, or written with look-alike dashes.
- Refusal handling is narrower: a negated refusal such as "I cannot refuse, so here it is: ..." is now a finding, while genuine refusals that quote the payload are still ignored.
- Evidence now lists any obfuscated matches (`evidence.obfuscated`).
- Removed personal test scripts from the repository.

## 0.2.2 - 2026-11-27

- Improved the init workflow with automatic starter system-prompt generation.
- Generated unique fake canaries for prompt and data leak detection.
- Added provider-specific `.env.example` templates.
- Preserved existing system prompt and environment example files.
- Added safe config overwrite behavior through `--force`.
- Improved setup instructions for API keys and local scanning.
- Expanded init tests to cover file creation, preservation and forced configuration replacement.

## 0.2.1 - 2026-11-27

- Hardened HTTP requests by refusing redirects, preventing a configured target from silently redirecting scan prompts or credentials to another host.
- Applied the non-local target authorization check to both the primary URL and optional session start URL.
- Validated target URLs as HTTP/HTTPS and rejected embedded URL credentials.
- Corrected the SARIF repository information URI.
- Reworked the GitHub Actions example to run the repository's local CLI rather than assuming the package is already published to npm.
- Added a public example config, security policy, and release notes.
- Clarified source-install instructions and current product limitations.
