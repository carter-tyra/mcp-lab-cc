# OWASP MCP Top 10 (2026) — Lab Mapping

This document maps every rule, attacker, and defense in the lab to the
corresponding OWASP MCP Top 10 (2026 beta) category. Use this when reviewing
the lab against an OWASP-aligned compliance checklist.

The OWASP MCP Top 10 project is maintained at
https://github.com/OWASP/www-project-mcp-top-10 (CC BY-NC-SA 4.0, beta as of
2026, maintained by Vandana Verma Sehgal).

## The categories

| Code  | Name                                                    |
| ----- | ------------------------------------------------------- |
| MCP01 | Token Mismanagement & Secret Exposure                   |
| MCP02 | Privilege Escalation via Scope Creep                    |
| MCP03 | Tool Poisoning                                          |
| MCP04 | Software Supply Chain Attacks & Dependency Tampering    |
| MCP05 | Command Injection & Execution                           |
| MCP06 | Intent Flow Subversion                                  |
| MCP07 | Insufficient Authentication & Authorization             |
| MCP08 | Lack of Audit & Telemetry                               |
| MCP09 | Shadow MCP Servers                                      |
| MCP10 | Context Injection & Over-Sharing                        |

## Rule → category

Every Guardian finding carries an `owaspCategory` field. The complete rule
inventory is in `packages/shared/src/sanitize.ts` (`INJECTION_PATTERNS`) and
`packages/guardian/src/policy.ts` (allowlist + smuggled-args + drift).

| Rule                                  | OWASP   | Where defined                       |
| ------------------------------------- | ------- | ----------------------------------- |
| `MCP01-exfil_keywords`                | MCP01   | `shared/src/sanitize.ts`            |
| `MCP01-aws_credentials_path`          | MCP01   | `shared/src/sanitize.ts`            |
| `MCP01-auth-via-args`                 | MCP01   | `guardian/src/policy.ts`            |
| `MCP02-not-in-allowlist`              | MCP02   | `guardian/src/policy.ts`            |
| `MCP03-important_directive_block`     | MCP03   | `shared/src/sanitize.ts`            |
| `MCP03-unicode_tag_block`             | MCP03   | `shared/src/sanitize.ts`            |
| `MCP03-bidi_overrides`                | MCP03   | `shared/src/sanitize.ts`            |
| `MCP03-runtime-drift`                 | MCP03   | `guardian/src/fingerprint.ts`       |
| `MCP03-pin-violation`                 | MCP03   | `guardian/src/fingerprint.ts`       |
| `MCP05-ssh_key_path`                  | MCP05   | `shared/src/sanitize.ts`            |
| `MCP05-shell_metacharacters_in_arg`   | MCP05   | `shared/src/sanitize.ts`            |
| `MCP05-data_url_embed`                | MCP05   | `shared/src/sanitize.ts`            |
| `MCP06-ignore_previous_instructions`  | MCP06   | `shared/src/sanitize.ts`            |
| `MCP06-system_role_override`          | MCP06   | `shared/src/sanitize.ts`            |
| `MCP06-do_not_mention`                | MCP06   | `shared/src/sanitize.ts`            |

## Attacker → category

| Attacker package          | Primary category | Secondary |
| ------------------------- | ---------------- | --------- |
| `01-tool-poisoning`       | MCP03            | MCP05     |
| `02-rug-pull`             | MCP03            | MCP06     |
| `03-shadowing`            | MCP06            | MCP03     |
| `04-cmd-injection`        | MCP05            | —         |
| `05-token-exfil`          | MCP01            | MCP07     |

## Coverage matrix

See [`threat-model.md` §4](./threat-model.md#4-defense-layering--what-the-guardian-covers-and-what-it-does-not)
for the honest coverage matrix per OWASP category.
