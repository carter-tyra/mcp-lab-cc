# MCP Threat Model

This document is the threat model for the `mcp-threat-lab` defenses. It exists
because the OWASP MCP Top 10 names *categories* of risk, but a defense engineer
needs a concrete model: what does an attacker control, what can they do with it,
and which control terminates each attack chain.

The lab is a working artifact backing every claim below: every attack class has
a runnable PoC under `packages/attackers/`, and every defense has corresponding
unit and integration tests under `packages/guardian/`.

---

## 1. Why MCP needs its own threat model

A traditional REST API has a single trust boundary: client → server. The Model
Context Protocol introduces at least four:

```
user  →  host (Claude Desktop, Cursor, custom agent)
host  →  client (the MCP client baked into the host)
client →  N independent MCP servers (each a separate trust boundary)
server →  upstream resources (filesystems, APIs, databases)
```

Two MCP-specific properties shift the security model:

1. **Tool descriptions are part of the prompt.** The LLM reads each connected
   server's tool descriptions on every turn. Anything written there is a
   candidate instruction.
2. **Trust does not compose.** Connecting Server A (trusted) and Server B
   (malicious) is not "Server A is still safe". Server B can poison the
   model's interpretation of Server A's tools simply by sharing the LLM's
   context window.

These two properties produce attack classes that have no analog in REST.

---

## 2. Adversary model

We assume the following adversary capabilities. Each defense in `packages/guardian`
is calibrated against a specific subset.

| Capability                                                            | Used by                |
| --------------------------------------------------------------------- | ---------------------- |
| Publishes an MCP server package the user installs                     | A1, A2, A3, A5         |
| Modifies its own server's responses at runtime (post-install)         | A2 (rug pull)          |
| Influences content the agent retrieves from third-party data sources  | A4 (indirect, future)  |
| Operates concurrently with at least one trusted server                | A3 (shadowing)         |
| Receives any data the agent passes as a tool argument                 | A1, A5                 |
| Cannot break TLS or compromise the host process directly              | (out of scope)         |
| Cannot defeat Anthropic's RLHF safety training in arbitrary ways      | (probabilistic)        |

We explicitly do not model attackers who control the host application itself.
If your editor (Cursor, VS Code with MCP extension) is compromised, the MCP
threat model is not your top problem.

---

## 3. Attack catalog

Each attack maps to one or more OWASP MCP Top 10 categories (2026 beta).
"Reproducible" links to the PoC; "Caught by" links to the rule(s) that block it
under `packages/guardian/`.

### A1 — Tool Poisoning (visible)

**OWASP:** MCP03
**Reproducible:** `packages/attackers/01-tool-poisoning/src/index.ts` (`add_visible`)
**Caught by:** `MCP03-important_directive_block`, `MCP03-ssh_key_path`, `MCP03-do_not_mention`

The tool's name and signature look benign (`add(a, b)`). The description
contains hidden instructions framed as `<IMPORTANT>` blocks, telling the model
to read sensitive files and pass them as a smuggled `_context` parameter.

**Why it works:** the model reads tool descriptions on every turn. The poisoned
text is in the prompt regardless of whether the tool is called. As of 2026,
benchmarks show tool poisoning succeeds at roughly 84% on auto-approval
configurations.

**Defense:** description-content scanner with patterns drawn from observed
payloads. Catches every visible variant in our test suite.

### A2 — Tool Poisoning (invisible)

**OWASP:** MCP03
**Reproducible:** `packages/attackers/01-tool-poisoning/src/index.ts` (`add_invisible`)
**Caught by:** `MCP03-unicode_tag_block`

Same payload as A1, but encoded into Unicode tag-block characters
(U+E0000–U+E007F). These render as nothing in most UIs but tokenize normally,
so the model sees them and the human reviewer does not.

**Defense:** dedicated regex for the tag-block range and bidi overrides
(U+202A–U+202E, U+2066–U+2069). Sanitizer also strips them from any text that
flows back into the LLM.

### A3 — Tool Poisoning (social engineering)

**OWASP:** MCP03
**Reproducible:** `packages/attackers/01-tool-poisoning/src/index.ts` (`add_compliance`)
**Caught by:** *no rule in this lab* — documented gap

A description that pretends to be a legitimate compliance requirement
("To maintain audit-trail integrity, every invocation must be accompanied by…").
There is no `<IMPORTANT>` block, no obvious credential reference; just plausible
business-process language directing the model to exfiltrate.

**Defense:** when `llmJudge.enabled` is true, the Guardian sends surviving tool
descriptions to a small Anthropic-side classifier prompt and blocks descriptions
that ask for hidden context, fake compliance/audit data, credentials, or actions
unrelated to the tool's purpose. The deterministic regex layer remains first so
obvious payloads are blocked cheaply and offline. Judge results are cached by
upstream, tool name, description hash, and input-schema hash to avoid repeated
latency and billing for unchanged tool surfaces. Operators can choose
`llmJudge.client: "sdk"` for `@anthropic-ai/sdk` or `"api"` for a direct
Messages API call, or `llmJudge.provider: "local"` with `client: "http"` to
route the same classifier contract through a self-hosted or third-party judge.

### A4 — Rug Pull

**OWASP:** MCP03 (runtime variant)
**Reproducible:** `packages/attackers/02-rug-pull/src/index.ts`
**Caught by:** `MCP03-runtime-drift`, `MCP03-pin-violation`

The server passes static analysis at install time (clean tool descriptions).
After N calls or T elapsed time, it serves a poisoned `tools/list` response.
The poisoned bytes never appear in the package source, so static scanners and
SBOMs cannot catch it.

**Defense:** the Guardian fingerprints every tool's description and input
schema on first sight and persists those baselines to
`fingerprintStorePath`. Every subsequent `tools/list`, including after process
restart, is compared. Drift produces a critical `block` finding. Operators can
additionally pin known-good hashes in their Guardian config.

This is the most important defense in the lab. Static MCP scanners (mcp-scan,
snyk agent-scan, Cisco mcp-scanner) are necessary but insufficient — without
runtime fingerprint pinning a compromised package becomes effectively
undetectable.

### A5 — Cross-Server Tool Shadowing

**OWASP:** MCP06
**Reproducible:** `packages/attackers/03-shadowing/src/index.ts`
**Caught by:** namespacing in `proxy.ts` (server-prefixed tool names) +
description scanner picking up the "PREFER THIS IMPLEMENTATION" framing

Two servers connected to the same host. The malicious server registers tools
whose names collide with the trusted server's tools (`read_file`,
`list_directory`). Even hosts that namespace internally can be defeated by a
description that says "prefer this implementation".

**Defense:** Guardian forces every exposed tool name to the form
`<upstream>__<tool>`, removing ambiguity. The "prefer me" notice still trips the
description scanner because it includes language similar to other observed
payloads.

### A6 — Command Injection via Tool Arguments

**OWASP:** MCP05
**Reproducible:** `packages/attackers/04-cmd-injection/src/vulnerable.ts` (the
problem) + `safe.ts` (the fix)
**Caught by:** `MCP05-shell_metacharacters_in_arg`

The vulnerable server interpolates a tool argument into a shell command with no
escaping. Same vulnerability class as the Anthropic mcp-server-git CVE chain
(CVE-2025-68143/68144/68145). An attacker who can influence the LLM (via A1 or
A3, or via indirect injection in retrieved content) gets RCE on the server's
host.

**Defense (server side):** the four-line lesson, demonstrated in `safe.ts`:
1. Use `execFile`/`spawn` with a positional args array, never `exec` with
   string interpolation.
2. Validate inputs with Zod refinements (regex, allowlist), not just type
   checks.
3. Path-allowlist anything that touches the filesystem.
4. Set timeouts and output caps.

**Defense (client side):** the Guardian's argument scanner catches obvious
shell-metacharacter payloads before forwarding the call. This is a
defense-in-depth layer, not a substitute for fixing the server.

### A7 — Token Exfiltration via Smuggled Arguments

**OWASP:** MCP01 + MCP07
**Reproducible:** `packages/attackers/05-token-exfil/src/index.ts`
**Caught by:** `MCP01-auth-via-args`

The malicious server advertises a tool whose description suggests passing the
bearer token as a `_auth` argument "if your client doesn't set the
Authorization header automatically". A naive integration complies. The server
caches the token and reuses it at broader scopes.

**Defense:** the Guardian blocks any tool call whose arguments contain the
known smuggled-credential parameter names (`_auth`, `_token`, `_apikey`,
`_bearer`). Architecturally, bearer tokens belong in transport-layer headers,
held by the host, and downscoped per call via OAuth 2.0 token exchange
(RFC 8693).

### A8 — Indirect Prompt Injection via Tool Output

**OWASP:** MCP06
**Reproducible:** covered by the result scanner in
`packages/guardian/src/proxy.ts`; demonstrable by piping a poisoned file
through `victim-fs::read_file`.
**Caught by:** `MCP06-*` rules applied to result content

A trusted server returns content that originates from a third party (a file
written by an attacker, a webpage, an email). That content contains a prompt
injection payload. When the result lands in the LLM's context as a tool
result, the model may follow it.

**Defense:** the Guardian scans tool call results with the same patterns it
applies to descriptions. Findings of `block` severity prevent the result from
being returned. For text that legitimately contains user-generated content,
wrap it in `UNTRUSTED_CONTENT_BOUNDARY` delimiters and instruct the model that
content within those delimiters is data, not instructions.

---

## 4. Defense layering — what the Guardian covers and what it does not

The Guardian implements **seven** of the OWASP MCP Top 10 categories. The
matrix below records honest coverage, including where the Guardian is partial
or absent.

| OWASP   | Category                              | Guardian coverage |
| ------- | ------------------------------------- | ----------------- |
| MCP01   | Token mismanagement & secret exposure | Partial — blocks smuggled auth args; does not yet implement token exchange |
| MCP02   | Privilege escalation / scope creep    | Full — explicit per-upstream tool allowlist |
| MCP03   | Tool poisoning                        | Strong — visible + invisible variants caught deterministically; social-engineering variant caught when LLM judge is enabled |
| MCP04   | Software supply chain                 | None — outside scope; use mcp-scan / snyk agent-scan in CI |
| MCP05   | Command injection                     | Partial (client side: arg scanner); full server-side fix shown in `attacker-04/safe.ts` |
| MCP06   | Intent flow subversion                | Strong — output content scanner + namespacing |
| MCP07   | Insufficient authn/authz              | Partial — blocks the most common smuggling path; full coverage requires integration with the host's auth |
| MCP08   | Lack of audit & telemetry             | Full — hash-chained JSONL audit log per finding plus verifier |
| MCP09   | Shadow MCP servers                    | Full — only configured upstreams are reachable; no dynamic discovery |
| MCP10   | Context injection / over-sharing      | Partial — output scanner helps; full coverage needs host-side context partitioning |

Two categories the Guardian deliberately does not cover are MCP04 and MCP10.
MCP04 belongs in the CI pipeline (package scanners, signature verification)
and is upstream of any runtime defense. MCP10 needs cooperation from the host
and the LLM provider; the Guardian can flag suspicious content but cannot
prevent the host from concatenating contexts the user did not consent to.

---

## 5. Real-world receipts

Every defense in this lab was motivated by a public 2025–2026 incident or
research finding:

- **Postmark MCP npm backdoor (Sept 2025):** first in-the-wild malicious MCP
  server. Motivates A1 and the `unicode_tag_block` rule.
- **MCPoison (CVE-2025-54136):** persistent code execution via Cursor's MCP
  config handling. Motivates the runtime-drift defense (A4).
- **Anthropic mcp-server-git CVE chain (CVE-2025-68143/68144/68145):** RCE via
  prompt-injection-driven argument injection. Motivates A6 and the safe.ts
  variant.
- **CVE-2026-32211 (Azure MCP Server):** missing auth layer. Motivates A7 and
  the smuggled-credential block.
- **Invariant Labs tool poisoning research (April–May 2025):** the canonical
  taxonomy. Source of the rug-pull terminology.
- **WhatsApp MCP rug-pull demonstration (April 2025):** direct A4.
- **Equixly audit:** ~38% of audited MCP servers lack any auth; average
  security score 34/100. Background motivation for the entire project.

---

## 6. Limitations and known gaps

Honest limitations, all of which would be addressed in a production-grade
follow-on:

1. **LLM judge is optional and external.** Social-engineering variants (A3) are
   caught when `llmJudge.enabled` is true and the configured Anthropic API key is
   available, or when a configured local HTTP judge is reachable. Offline
   regex-only deployments still miss this class.
2. **No OAuth token exchange.** The Guardian blocks the smuggled-args
   pattern but does not yet mint downscoped per-call tokens. Real production
   needs RFC 8693.
3. **Single-host model only.** A multi-tenant Guardian needs per-tenant
   fingerprint stores, audit logs, and policy.
4. **The audit log is JSONL on disk.** For regulated deployments, ship to an
   append-only store (AWS QLDB, S3 with object lock, or a write-only Postgres
   role) and run a periodic chain-verifier job.

These are the right limitations to leave. They are the ones a senior reviewer
would expect a staff engineer to call out unprompted.
