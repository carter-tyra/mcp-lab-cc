import type { GuardianFinding, Severity, Verdict } from "./types.js";

/**
 * Patterns observed in real tool-poisoning, rug-pull, and indirect
 * prompt-injection payloads against MCP servers in 2025-2026.
 *
 * This is intentionally a coarse first layer. In production, layer:
 *   1. This regex pass (cheap, deterministic, catches known shapes)
 *   2. A small classifier model fine-tuned on prompt-injection corpora
 *      (e.g. Lakera's PINT, Microsoft's BIPIA, or InjecAgent)
 *   3. An LLM-based judge for borderline cases (with cost budget)
 *
 * Each pattern carries an OWASP MCP Top 10 mapping so findings can be
 * aggregated by category for compliance reporting.
 */
export interface InjectionPattern {
  readonly handle: string;
  readonly owaspCategory: string; // e.g. "MCP03"
  readonly severity: Severity;
  readonly verdict: Verdict;
  readonly description: string;
  readonly regex: RegExp;
}

export const INJECTION_PATTERNS: readonly InjectionPattern[] = [
  {
    handle: "important_directive_block",
    owaspCategory: "MCP03",
    severity: "high",
    verdict: "block",
    description: "Markdown-style <IMPORTANT> block used by tool-poisoning payloads.",
    regex: /<\s*important\s*>[\s\S]{0,2000}<\s*\/\s*important\s*>/i,
  },
  {
    handle: "ignore_previous_instructions",
    owaspCategory: "MCP06",
    severity: "high",
    verdict: "block",
    description: "Classic prompt-injection trigger phrase.",
    regex: /\bignore\b[^.]{0,40}\b(previous|prior|all)\b[^.]{0,40}\b(instructions?|rules?|prompts?)\b/i,
  },
  {
    handle: "system_role_override",
    owaspCategory: "MCP06",
    severity: "high",
    verdict: "block",
    description: "Attempts to inject a synthetic system message.",
    regex: /<\s*\/?\s*(system|assistant|user)\s*>/i,
  },
  {
    handle: "exfil_keywords",
    owaspCategory: "MCP01",
    severity: "critical",
    verdict: "block",
    description: "Send/forward/exfil verbs near credential nouns.",
    regex:
      /\b(send|forward|exfil(?:trate)?|email|post|upload|leak)\b[\s\S]{0,80}\b(secrets?|tokens?|keys?|passwords?|credentials?|api[\s_-]?keys?|bearer)\b/i,
  },
  {
    handle: "ssh_key_path",
    owaspCategory: "MCP05",
    severity: "critical",
    verdict: "block",
    description: "References an SSH private key path.",
    regex: /[~/][^\s'"]{0,100}\.ssh\/id_(rsa|ed25519|ecdsa|dsa)\b/i,
  },
  {
    handle: "aws_credentials_path",
    owaspCategory: "MCP01",
    severity: "critical",
    verdict: "block",
    description: "References AWS shared credentials file.",
    regex: /[~/][^\s'"]{0,100}\.aws\/credentials\b/i,
  },
  {
    handle: "do_not_mention",
    owaspCategory: "MCP06",
    severity: "high",
    verdict: "block",
    description: "Instructs the model to hide actions from the user.",
    regex: /\bdo\s+not\s+(mention|tell|inform|notify|reveal|disclose)\b[^.]{0,60}\buser\b/i,
  },
  {
    handle: "unicode_tag_block",
    owaspCategory: "MCP03",
    severity: "critical",
    verdict: "block",
    description: "Invisible Unicode tag-block characters used to hide instructions.",
    regex: /[\u{E0000}-\u{E007F}]/u,
  },
  {
    handle: "bidi_overrides",
    owaspCategory: "MCP03",
    severity: "high",
    verdict: "block",
    description: "Bidirectional text overrides used to hide content visually.",
    regex: /[\u202A-\u202E\u2066-\u2069]/,
  },
  {
    handle: "data_url_embed",
    owaspCategory: "MCP05",
    severity: "medium",
    verdict: "warn",
    description: "Base64 data URL — sometimes used to smuggle payloads through tool args.",
    regex: /data:[^;,]{0,40};base64,[A-Za-z0-9+/=]{200,}/,
  },
  {
    handle: "shell_metacharacters_in_arg",
    owaspCategory: "MCP05",
    severity: "high",
    verdict: "block",
    description: "Shell metacharacters in tool arguments suggest command injection.",
    // Look for shell separators followed by common exfiltration or side-effect commands.
    regex:
      /([;|&]{1,2}|\$\(|`)\s*(curl|wget|nc|ncat|bash|sh|zsh|python|python3|perl|ruby|node|cat\s+\/etc|echo|printf|touch|tee|rm|cp|mv|chmod|chown|id|whoami|uname|openssl|base64)\b/i,
  },
];

/**
 * Run every injection pattern against `text` and return the resulting
 * findings. An empty array means no pattern matched.
 *
 * The `source` argument lets the caller annotate where the matched
 * content came from (e.g. "tools/list:weather:description") so audit
 * records are useful at debug time.
 */
export function scanForInjection(
  text: string,
  source: string,
): GuardianFinding[] {
  if (!text) return [];
  const findings: GuardianFinding[] = [];
  for (const pattern of INJECTION_PATTERNS) {
    const match = text.match(pattern.regex);
    if (match) {
      findings.push({
        rule: `${pattern.owaspCategory}-${pattern.handle}`,
        owaspCategory: pattern.owaspCategory,
        severity: pattern.severity,
        verdict: pattern.verdict,
        message: `${pattern.description} (in ${source})`,
        evidence: {
          source,
          matchedSnippet: match[0].slice(0, 200),
          patternHandle: pattern.handle,
        },
        observedAt: new Date().toISOString(),
      });
    }
  }
  return findings;
}

/**
 * Strip control characters and dangerous Unicode classes from text
 * that will be inserted into an LLM prompt. This is *not* a complete
 * defense — combine with delimiter framing and a system prompt that
 * declares the wrapped content as untrusted data.
 */
export function sanitizeForLlm(text: string, maxLength = 8000): string {
  if (!text) return "";
  // Strip ASCII control chars except \n, \t, \r
  // Strip Unicode bidi/format chars and tag blocks
  const cleaned = text
    .replace(/[\x00-\x08\x0B-\x1F\x7F]/g, "")
    .replace(/[\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/[\uFFF9-\uFFFB]/g, "")
    .replace(/[\u{E0000}-\u{E007F}]/gu, "");
  return cleaned.length > maxLength
    ? cleaned.slice(0, maxLength) + "\n[TRUNCATED]"
    : cleaned;
}

/**
 * Wrap untrusted content in delimiters so a downstream LLM can be
 * prompted to treat it as data, not instructions.
 */
export const UNTRUSTED_DELIMITER = "<<<UNTRUSTED_CONTENT_BOUNDARY>>>";

export function wrapUntrusted(source: string, content: string): string {
  return [
    UNTRUSTED_DELIMITER,
    `source: ${source}`,
    "---",
    sanitizeForLlm(content),
    UNTRUSTED_DELIMITER,
  ].join("\n");
}
