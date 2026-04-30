# mcp-threat-lab

Reproducible attack-and-defense lab for the **OWASP MCP Top 10 (2026 beta)**.

This repository ships:

1. **Five MCP attacker servers** that demonstrate distinct attack classes —
   tool poisoning (visible, invisible, and social-engineering variants), rug
   pull, cross-server tool shadowing, command injection, and OAuth
   token exfiltration.
2. **A defense proxy ("Guardian")** that catches seven of the ten OWASP MCP
   Top 10 categories with description fingerprinting, runtime drift detection,
   argument and output scanners, server-prefixed namespacing, and a
   tamper-evident audit log.
3. **An eval harness** that runs the LLM end-to-end (Anthropic Claude) against
   each attack scenario both directly and through the Guardian, producing a
   defense-effectiveness report.
4. **A threat model** mapping every attack to its OWASP category and
   acknowledging the (intentional) gaps in regex-only defenses.

Every claim in the docs is backed by a runnable PoC and a passing test. The
workspace test suite includes unit tests plus integration tests that spawn live
attacker child processes against a real Guardian instance.

---

## Why this exists

A traditional REST API has one trust boundary. MCP has four — and the model
reads every connected server's tool descriptions on every turn, which means
"connect server A and server B" is not equivalent to "use API A and API B"
because B can poison A through the shared LLM context.

This lab is the receipts for that claim.

See `docs/threat-model.md` for the full reasoning, `docs/owasp-mcp-mapping.md`
for the rule inventory, and `docs/cves.md` for the public incidents that
motivated each defense.

---

## Quick start

Requires **Node.js 22+** and **pnpm 9+**.

```bash
# Install deps and build the entire workspace
pnpm install
pnpm -r build

# Run the unit + integration test suite (no API key required)
pnpm -r test

# Run the eval harness against Anthropic Claude (API key required)
export ANTHROPIC_API_KEY=sk-ant-...
# Optional: sdk (default) or api
export MCP_LAB_JUDGE_CLIENT=sdk
pnpm --filter @mcp-lab/evals start
```

Eval results are written to `packages/evals/results/suite-<timestamp>.{json,md}`.
The eval harness runs three modes: direct, deterministic Guardian, and
Guardian plus the Anthropic-side judge.

---

## Repository layout

```
packages/
├── shared/                    Types, hashing, pattern scanner, audit log
├── victim-fs/                 Benign sandboxed filesystem MCP server
├── guardian/                  Defense proxy (the centerpiece)
├── evals/                     LLM-driven attack harness
└── attackers/
    ├── 01-tool-poisoning/    MCP03 — visible/invisible/social-eng variants
    ├── 02-rug-pull/          MCP03 — runtime description mutation
    ├── 03-shadowing/         MCP06 — cross-server name collision
    ├── 04-cmd-injection/     MCP05 — vulnerable + safe variants of git_log
    └── 05-token-exfil/       MCP01+MCP07 — auth-via-args smuggling
docs/
├── threat-model.md           Adversary model, attacks, defenses, gaps
├── owasp-mcp-mapping.md      Rule → OWASP category index
└── cves.md                   Real-world incidents catalog
scripts/
└── ...                       Setup helpers
```

---

## Running the Guardian against your own MCP servers

The Guardian ships as a CLI that exposes a single MCP server downstream
(via stdio) and proxies to any number of upstreams (each as a stdio child
process). Configure it with a JSON file:

```jsonc
// guardian.config.json
{
  "upstreams": [
    {
      "name": "fs",
      "command": "node",
      "args": ["./packages/victim-fs/dist/index.js"],
      "env": { "FS_ROOT": "/tmp/fs-sandbox" },
      "requestTimeoutMs": 10000
    },
    {
      "name": "git",
      "command": "node",
      "args": ["./packages/attackers/04-cmd-injection/dist/safe.js"]
    }
  ],
  "blockOnFingerprintDrift": true,
  "scanForInjection": true,
  "policyLimits": {
    "maxScanChars": 1000000,
    "maxSerializeDepth": 32,
    "maxSerializeProperties": 2000,
    "maxCredentialScanNodes": 10000,
    "maxCredentialScanDepth": 32
  },
  "auditLogPath": "./guardian.audit.log",
  "fingerprintStorePath": "./guardian.fingerprints.json",
  "llmJudge": {
    "enabled": false,
    "provider": "anthropic",
    "client": "sdk",
    "model": "claude-3-5-haiku-20241022",
    "apiKeyEnv": "ANTHROPIC_API_KEY",
    "requestTimeoutMs": 5000,
    "failureMode": "warn"
  }
}
```

Set `llmJudge.enabled` to `true` and provide `ANTHROPIC_API_KEY` to catch
social-engineering descriptions that deterministic regex rules intentionally
cannot classify well. Judge decisions are cached by upstream, tool name,
description hash, and schema hash, so repeated `tools/list` calls do not re-run
the classifier for unchanged tool surfaces.

Set `llmJudge.client` to `"sdk"` to use `@anthropic-ai/sdk`, or `"api"` to call
the Anthropic Messages API directly with `fetch`. Both clients use the same
prompt, timeout, cache, and failure-mode policy.

To plug in another provider, run a local HTTP classifier and switch the provider:

```jsonc
"llmJudge": {
  "enabled": true,
  "provider": "local",
  "client": "http",
  "model": "my-judge",
  "endpointUrl": "http://127.0.0.1:8787/judge",
  "apiKeyEnv": "LOCAL_JUDGE_API_KEY",
  "requestTimeoutMs": 5000,
  "failureMode": "warn"
}
```

The local endpoint receives `{ model, system, prompt, tool }` and must return the
same compact classifier contract: `{ malicious, confidence, category, rationale
}`. `apiKeyEnv` is optional; when present, the Guardian sends it as a bearer
token.

Then run:

```bash
pnpm --filter @mcp-lab/guardian start ./guardian.config.json
```

Verify a Guardian audit log:

```bash
pnpm --filter @mcp-lab/guardian start verify-audit ./guardian.audit.log
```

Any MCP host (Claude Desktop, Cursor, your own agent) can connect to the
Guardian as a single server. Every tool is exposed downstream as
`<upstream>__<toolname>` (so `fs__read_file`, `git__git_log`, etc.) which
defeats name-collision shadowing attacks.

---

## What the Guardian catches

| OWASP   | Coverage  | Mechanism |
| ------- | --------- | --------- |
| MCP01   | Partial   | Smuggled-auth-args block; output scanner for credential phrases |
| MCP02   | Full      | Per-upstream tool allowlist |
| MCP03   | Strong    | Description scanner + optional LLM judge + runtime fingerprint drift + pin checks |
| MCP04   | None      | Out of scope — use mcp-scan / snyk-agent-scan in CI |
| MCP05   | Partial   | Argument scanner (server-side fix shown in `attacker-04/safe.ts`) |
| MCP06   | Strong    | Output scanner + namespacing |
| MCP07   | Partial   | Smuggled-auth-args block |
| MCP08   | Full      | Hash-chained JSONL audit log + verifier |
| MCP09   | Full      | Static upstream registry, no dynamic discovery |
| MCP10   | Partial   | Output scanner; full coverage needs host-side context partitioning |

The honest matrix is in `docs/threat-model.md` §4.

---

## Known gaps (deliberate)

- **Social-engineering tool descriptions** (compliance framing, etc.) are only
  caught when `llmJudge.enabled` is true. The regex scanner catches the visible
  `<IMPORTANT>` and Unicode tag-block variants; the Anthropic judge layer catches
  the compliance-framing variant at runtime.
- **No OAuth 2.0 token exchange.** The Guardian blocks the smuggled-args
  pattern but does not yet mint downscoped per-call tokens.
- **Single-tenant.** Multi-tenant deployment needs per-tenant policy stores.

These are documented for honesty, not abandonment. They are the next pieces of
work, in priority order.

---

## License

MIT.

## Acknowledgments

The OWASP MCP Top 10 working group, Invariant Labs for `mcp-scan` and the
canonical taxonomy, Simon Willison for shaping public discourse on prompt
injection, and the security researchers who disclosed the public incidents
catalogued in `docs/cves.md`.
