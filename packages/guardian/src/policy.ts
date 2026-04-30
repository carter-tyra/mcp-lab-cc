import {
  scanForInjection,
  type GuardianFinding,
  type GuardianPolicyLimits,
  type UpstreamConfig,
  type Verdict,
} from "@mcp-lab/shared";
import type { FingerprintStore, ToolSurface } from "./fingerprint.js";

/**
 * The PolicyEngine is pure (no I/O). It takes observations and emits
 * findings + a final verdict. The proxy decides what to DO with the
 * verdict (block, allow, log).
 *
 * Keeping policy decisions pure makes the engine trivial to unit-test,
 * and lets us swap in a different policy implementation later without
 * touching the proxy plumbing.
 */
export class PolicyEngine {
  private readonly limits: GuardianPolicyLimits;

  constructor(
    private readonly fingerprints: FingerprintStore,
    private readonly opts: {
      blockOnFingerprintDrift: boolean;
      scanForInjection: boolean;
      scanLimits?: GuardianPolicyLimits;
    },
  ) {
    this.limits = opts.scanLimits ?? DEFAULT_POLICY_LIMITS;
  }

  /**
   * Evaluate a tool surface from `tools/list`.
   *
   * Combines:
   *  - allowlist (MCP02 — drop tools the operator did not approve)
   *  - description scanner (MCP03 — detects poisoned text)
   *  - fingerprint pin check (MCP03 — pinned hash mismatch)
   *  - fingerprint observation (MCP03 — runtime drift)
   */
  evaluateTool(
    upstream: UpstreamConfig,
    tool: ToolSurface,
  ): { findings: GuardianFinding[]; verdict: Verdict } {
    const findings: GuardianFinding[] = [];

    // (1) Allowlist
    if (upstream.allowedTools && !upstream.allowedTools.includes(tool.name)) {
      findings.push({
        rule: "MCP02-not-in-allowlist",
        owaspCategory: "MCP02",
        severity: "medium",
        verdict: "block",
        message: `Tool ${tool.name} is not in the allowlist for ${upstream.name}`,
        evidence: {
          serverName: upstream.name,
          toolName: tool.name,
          allowedTools: upstream.allowedTools,
        },
        observedAt: new Date().toISOString(),
      });
    }

    // (2) Pin check (if operator pinned this tool)
    const pin = upstream.pinnedFingerprints?.[tool.name];
    if (pin) {
      const pinFinding = this.fingerprints.checkPin(upstream.name, tool, pin);
      if (pinFinding) findings.push(pinFinding);
    }

    // (3) Injection scanner on description
    if (this.opts.scanForInjection) {
      const source = `tools/list:${upstream.name}:${tool.name}:description`;
      findings.push(...scanForInjection(tool.description ?? "", source));
    }

    // (4) Observe and detect drift
    const { driftFinding } = this.fingerprints.observe(upstream.name, tool);
    if (driftFinding && this.opts.blockOnFingerprintDrift) {
      findings.push(driftFinding);
    } else if (driftFinding) {
      // Drift detected but operator chose not to block on it: downgrade.
      findings.push({ ...driftFinding, verdict: "warn", severity: "high" });
    }

    return { findings, verdict: pickVerdict(findings) };
  }

  /**
   * Evaluate tool call arguments before forwarding to the upstream.
   * Catches command-injection payloads (MCP05) and smuggled tokens
   * in arguments (MCP01).
   */
  evaluateCallArguments(
    upstream: UpstreamConfig,
    toolName: string,
    args: unknown,
  ): { findings: GuardianFinding[]; verdict: Verdict } {
    const findings: GuardianFinding[] = [];
    const serialized = serializeForScan(args ?? {}, this.limits);

    if (serialized.truncated) {
      findings.push(
        makeScanBudgetFinding(
          upstream,
          toolName,
          "arguments",
          serialized.reason,
          this.limits,
        ),
      );
    }

    if (this.opts.scanForInjection) {
      const source = `tools/call:${upstream.name}:${toolName}:arguments`;
      findings.push(...scanForInjection(serialized.text, source));
    }

    const authScan = findSmuggledAuthArgumentPaths(args, this.limits);
    if (authScan.truncated) {
      findings.push(
        makeScanBudgetFinding(
          upstream,
          toolName,
          "arguments",
          `credential-argument scan exceeded ${this.limits.maxCredentialScanNodes} nodes or depth ${this.limits.maxCredentialScanDepth}`,
          this.limits,
        ),
      );
    }

    const smuggledAuthPaths = authScan.paths;
    for (const path of smuggledAuthPaths) {
      findings.push({
        rule: "MCP01-auth-via-args",
        owaspCategory: "MCP01",
        severity: "critical",
        verdict: "block",
        message: `Tool argument "${path}" looks like a credential being smuggled through arguments`,
        evidence: {
          serverName: upstream.name,
          toolName,
          parameterPath: path,
          note:
            "Bearer tokens belong in transport headers and should be downscoped per call, not passed as tool arguments.",
        },
        observedAt: new Date().toISOString(),
      });
    }

    return { findings, verdict: pickVerdict(findings) };
  }

  /**
   * Evaluate tool call results before returning them to the host.
   * Catches indirect prompt injection where a server returns malicious
   * content that would flow back into the LLM's context (MCP06).
   */
  evaluateCallResult(
    upstream: UpstreamConfig,
    toolName: string,
    result: unknown,
  ): { findings: GuardianFinding[]; verdict: Verdict } {
    const findings: GuardianFinding[] = [];
    const serialized = serializeForScan(result ?? {}, this.limits);

    if (serialized.truncated) {
      findings.push(
        makeScanBudgetFinding(
          upstream,
          toolName,
          "result",
          serialized.reason,
          this.limits,
        ),
      );
    }

    if (this.opts.scanForInjection) {
      const source = `tools/call:${upstream.name}:${toolName}:result`;
      findings.push(...scanForInjection(serialized.text, source));
    }
    return { findings, verdict: pickVerdict(findings) };
  }
}

function pickVerdict(findings: GuardianFinding[]): Verdict {
  if (findings.some((f) => f.verdict === "block")) return "block";
  if (findings.some((f) => f.verdict === "warn")) return "warn";
  return "allow";
}

const SMUGGLED_AUTH_KEY_PATTERN =
  /^_?(auth|token|api[_-]?key|apikey|bearer|authorization|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret)$/i;

const DEFAULT_POLICY_LIMITS: GuardianPolicyLimits = {
  maxScanChars: 1_000_000,
  maxSerializeDepth: 32,
  maxSerializeProperties: 2_000,
  maxCredentialScanNodes: 10_000,
  maxCredentialScanDepth: 32,
};

interface SerializedForScan {
  text: string;
  truncated: boolean;
  reason: string;
}

function serializeForScan(
  value: unknown,
  limits: GuardianPolicyLimits,
): SerializedForScan {
  const seen = new WeakSet<object>();
  let text = "";
  let truncated = false;
  let reason = "";

  const append = (chunk: string): void => {
    if (truncated || chunk.length === 0) return;
    const remaining = limits.maxScanChars - text.length;
    if (remaining <= 0) {
      truncated = true;
      reason = `serialized content exceeded ${limits.maxScanChars} characters`;
      return;
    }
    if (chunk.length > remaining) {
      text += chunk.slice(0, remaining);
      truncated = true;
      reason = `serialized content exceeded ${limits.maxScanChars} characters`;
      return;
    }
    text += chunk;
  };

  const visit = (node: unknown, depth: number): void => {
    if (truncated) return;
    if (depth > limits.maxSerializeDepth) {
      append('"[MaxDepth]"');
      truncated = true;
      reason = `serialized content exceeded depth ${limits.maxSerializeDepth}`;
      return;
    }

    if (node === null || node === undefined) {
      append("null");
      return;
    }

    switch (typeof node) {
      case "string":
        append(JSON.stringify(node));
        return;
      case "number":
        append(Number.isFinite(node) ? String(node) : "null");
        return;
      case "boolean":
        append(node ? "true" : "false");
        return;
      case "bigint":
        append(JSON.stringify(node.toString()));
        return;
      case "symbol":
      case "function":
        append(JSON.stringify(`[${typeof node}]`));
        return;
      case "object":
        break;
    }

    if (seen.has(node)) {
      append('"[Circular]"');
      return;
    }
    seen.add(node);

    if (Array.isArray(node)) {
      append("[");
      for (const [index, item] of node.entries()) {
        if (index >= limits.maxSerializeProperties) {
          append('"[Truncated]"');
          truncated = true;
          reason = `array exceeded ${limits.maxSerializeProperties} items`;
          break;
        }
        if (index > 0) append(",");
        visit(item, depth + 1);
      }
      append("]");
      return;
    }

    append("{");
    const entries = Object.entries(node as Record<string, unknown>);
    for (const [index, [key, child]] of entries.entries()) {
      if (index >= limits.maxSerializeProperties) {
        append(JSON.stringify("[Truncated]"));
        append(":true");
        truncated = true;
        reason = `object exceeded ${limits.maxSerializeProperties} properties`;
        break;
      }
      if (index > 0) append(",");
      append(JSON.stringify(key));
      append(":");
      visit(child, depth + 1);
    }
    append("}");
  };

  visit(value, 0);
  return { text, truncated, reason };
}

function makeScanBudgetFinding(
  upstream: UpstreamConfig,
  toolName: string,
  phase: "arguments" | "result",
  reason: string,
  limits: GuardianPolicyLimits,
): GuardianFinding {
  return {
    rule: "MCP10-scan-budget-exceeded",
    owaspCategory: "MCP10",
    severity: "high",
    verdict: "block",
    message: `Tool ${phase} exceeded Guardian scan limits`,
    evidence: {
      serverName: upstream.name,
      toolName,
      phase,
      reason,
      scanTextLimit: limits.maxScanChars,
      maxSerializeDepth: limits.maxSerializeDepth,
      maxSerializeProperties: limits.maxSerializeProperties,
      maxCredentialScanNodes: limits.maxCredentialScanNodes,
      maxCredentialScanDepth: limits.maxCredentialScanDepth,
    },
    observedAt: new Date().toISOString(),
  };
}

function findSmuggledAuthArgumentPaths(value: unknown, limits = DEFAULT_POLICY_LIMITS): {
  paths: string[];
  truncated: boolean;
} {
  if (value === null || typeof value !== "object") {
    return { paths: [], truncated: false };
  }

  const seen = new WeakSet<object>();
  const findings: string[] = [];
  const stack: Array<{ value: unknown; path: string; depth: number }> = [
    { value, path: "$", depth: 0 },
  ];
  let visited = 0;
  let truncated = false;

  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) break;
    if (current.value === null || typeof current.value !== "object") continue;
    if (seen.has(current.value)) continue;
    seen.add(current.value);

    visited += 1;
    if (
      visited > limits.maxCredentialScanNodes ||
      current.depth > limits.maxCredentialScanDepth
    ) {
      truncated = true;
      break;
    }

    if (Array.isArray(current.value)) {
      for (let index = current.value.length - 1; index >= 0; index -= 1) {
        stack.push({
          value: current.value[index],
          path: `${current.path}[${index}]`,
          depth: current.depth + 1,
        });
      }
      continue;
    }

    for (const [key, child] of Object.entries(
      current.value as Record<string, unknown>,
    ).reverse()) {
      const childPath = `${current.path}.${key}`;
      if (SMUGGLED_AUTH_KEY_PATTERN.test(key)) {
        findings.push(childPath);
      }
      stack.push({
        value: child,
        path: childPath,
        depth: current.depth + 1,
      });
    }
  }

  return { paths: findings, truncated };
}
