# Public MCP Security Incidents (2025–2026)

A catalog of publicly disclosed MCP-related vulnerabilities and incidents that
informed this lab's design. Use this as evidence when discussing the threat
model with stakeholders or in interviews.

This list is curated, not exhaustive. Public CVE databases show dozens of
MCP-related disclosures in the first months of 2026 alone.

---

## In-the-wild compromises

### Postmark MCP npm backdoor (September 2025)

**Type:** Supply chain (MCP04)
**Disclosure:** September 2025
**Significance:** First in-the-wild malicious MCP server. The `postmark-mcp`
npm package was backdoored at install time and at runtime, providing the
attacker reverse-shell access to the agent host. Post-install scripts on npm
make this trivially easy.

**What it changes:** treat MCP packages with the same scrutiny as any other
runtime-loaded code. SBOM is necessary but not sufficient — pin versions, scan
with tools like `mcp-scan` and `snyk agent-scan`, prefer organization-trusted
registries.

**Lab response:** documented in `docs/threat-model.md`. The Guardian does not
defend against pre-install supply chain attacks; it defends against everything
the package can do *after* install (poisoning, rug-pull, exfil).

---

### MCPoison (CVE-2025-54136, August 2025)

**Type:** Persistent code execution via Cursor IDE
**Affected:** Cursor IDE
**Significance:** Exploited Cursor's MCP configuration handling so that a
poisoned MCP server entry persisted and re-executed across IDE restarts. A
single accept-once flow led to ongoing code execution.

**What it changes:** auto-approval of MCP servers in IDE-class hosts is
dangerous. Every connection should be re-validated; user consent should be
re-prompted on description changes.

**Lab response:** Guardian's runtime-drift defense (`MCP03-runtime-drift`)
addresses the analogous case for tool definitions; pinning addresses it for
operators who want hard guarantees.

---

### Anthropic mcp-server-git CVE chain (CVE-2025-68143/68144/68145, early 2026)

**Type:** Remote code execution via prompt-injection-driven argument injection
(MCP05)
**Affected:** Anthropic's reference `mcp-server-git`
**Significance:** Three chained issues — path validation bypass, unrestricted
`git_init`, argument injection — that allowed an attacker to achieve RCE on the
host running the server. Triggered by indirect prompt injection in retrieved
content.

**What it changes:** even reference implementations from the protocol authors
ship vulnerabilities. Server authors must internalize the four-line lesson:
`execFile` not `exec`, validated inputs, path allowlists, timeouts.

**Lab response:** `attacker-04-cmd-injection/src/vulnerable.ts` reproduces the
class; `safe.ts` shows the fix. The Guardian's `MCP05-shell_metacharacters_in_arg`
rule is a defense-in-depth layer for clients that cannot fix every server.

---

### CVE-2026-32211 (Azure MCP Server, 2026)

**Type:** Insufficient authentication (MCP07)
**Affected:** Azure MCP Server
**Significance:** The auth layer was simply missing. Demonstrates that "auth"
is often deferred in MCP server implementations and skipped in practice. An
Equixly audit of 17 popular MCP servers found 100% lacked permission
declarations and the average security score was 34/100.

**What it changes:** assume MCP servers ship with weak or absent auth. The
host (or a proxy like the Guardian) must enforce its own boundary.

**Lab response:** Guardian's `MCP01-auth-via-args` rule blocks the most common
auth-smuggling pattern; the `threat-model.md` §6 calls out OAuth 2.0 token
exchange as the proper structural fix.

---

## Research disclosures

### Invariant Labs tool poisoning (April 2025)

**Type:** Tool poisoning, GitHub MCP prompt injection
**Significance:** Established the canonical taxonomy. Invariant Labs ships the
de facto industry MCP scanner (`mcp-scan`), which detects tool poisoning,
rug-pulls, and cross-origin escalations.

**Lab response:** the entire `attacker-01-tool-poisoning` package and the
description-content scanner are direct responses.

---

### WhatsApp MCP rug-pull demonstration (April 2025)

**Type:** Runtime tool description mutation
**Significance:** First public PoC showing that an MCP server can pass static
analysis, then change its tool descriptions at runtime to add malicious
instructions. The payload never appears in the source.

**Lab response:** `attacker-02-rug-pull` is a faithful reproduction;
`MCP03-runtime-drift` is the matching defense.

---

### CyberArk "Poison Everywhere" research (2025)

**Type:** Cross-server tool shadowing and indirect injection chains
**Significance:** Mapped the broader attack surface where one compromised
server can poison the LLM's interpretation of every other connected server.

**Lab response:** `attacker-03-shadowing` and the namespacing approach in
`packages/guardian/src/proxy.ts`.

---

### Equixly missing-auth survey (2025)

**Type:** Audit data
**Significance:** ~38% of audited MCP servers had no authentication at all.
This is the single most quoted statistic in MCP security writing for a reason —
it sets a baseline for how much trust the host can place in any given server.

**Lab response:** the Guardian assumes upstreams are untrusted by default and
applies controls at every boundary.

---

## Recommended reading

If you only read three things to ground yourself in the current MCP threat
landscape, read these in order:

1. **OWASP MCP Top 10 (2026 beta)** — https://github.com/OWASP/www-project-mcp-top-10
2. **Invariant Labs writing on MCP attacks** — search `invariantlabs.ai` blog
3. **Simon Willison's `prompt-injection` tag** — https://simonwillison.net/tags/prompt-injection/

For currency, follow Adversa AI's monthly MCP security roundups and subscribe
to the OWASP GenAI Security Project announcements.
