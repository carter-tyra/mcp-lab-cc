import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import {
  AuditLog,
  log,
  type GuardianConfig,
  type GuardianFinding,
  type UpstreamConfig,
} from "@mcp-lab/shared";
import { FingerprintStore } from "./fingerprint.js";
import {
  CachedToolDescriptionJudge,
  createToolDescriptionJudge,
  type ToolDescriptionJudge,
} from "./judge.js";
import { PolicyEngine } from "./policy.js";
import { UpstreamRegistry } from "./upstream.js";

/**
 * Result of a single Guardian decision, used by the eval harness and
 * by integration tests.
 */
export interface DecisionTrace {
  upstream: string;
  toolName: string;
  phase: "tools/list" | "tools/call:in" | "tools/call:out";
  findings: GuardianFinding[];
  blocked: boolean;
}

/**
 * The Guardian proxy.
 *
 * Architecturally, it is BOTH:
 *   - an MCP client (it speaks to N upstream servers via stdio), and
 *   - an MCP server (it exposes a single facade that hosts connect to).
 *
 * On `tools/list`, every upstream's tools are polled, evaluated by the
 * PolicyEngine, and only the surviving (allowed, non-blocked) tools
 * are exposed downstream. Tools are namespaced as
 * `<upstream>__<toolName>` to defeat shadowing (MCP06).
 *
 * On `tools/call`:
 *   1. Arguments are scanned (catches MCP05 cmd-injection in args and
 *      MCP01 auth-via-args smuggling).
 *   2. Upstream tool surface is RE-FINGERPRINTED to catch a rug-pull
 *      that happened between connect time and call time.
 *   3. The call is forwarded.
 *   4. The result is scanned (catches MCP06 indirect prompt injection
 *      via tool output).
 *
 * Every blocked or warned event is appended to the tamper-evident
 * audit log via the shared AuditLog class.
 */
export class GuardianProxy {
  private readonly upstreams = new UpstreamRegistry();
  private readonly fingerprints: FingerprintStore;
  private readonly policy: PolicyEngine;
  private readonly judge: ToolDescriptionJudge | null;
  private readonly audit: AuditLog;
  private readonly server: Server;
  private readonly traces: DecisionTrace[] = [];

  constructor(
    private readonly cfg: GuardianConfig,
    deps: { judge?: ToolDescriptionJudge | null } = {},
  ) {
    this.fingerprints = new FingerprintStore(cfg.fingerprintStorePath);
    this.policy = new PolicyEngine(this.fingerprints, {
      blockOnFingerprintDrift: cfg.blockOnFingerprintDrift,
      scanForInjection: cfg.scanForInjection,
      scanLimits: cfg.policyLimits,
    });
    this.judge =
      deps.judge !== undefined
        ? deps.judge
        : cfg.llmJudge.enabled
          ? new CachedToolDescriptionJudge(
              createToolDescriptionJudge(cfg.llmJudge),
            )
          : null;
    this.audit = new AuditLog(cfg.auditLogPath);

    // Use the underlying Server directly so we can declare the tools
    // capability up front and install raw request handlers. The
    // high-level McpServer only declares capabilities lazily based on
    // `.registerTool()` calls, which doesn't fit a dynamic facade.
    this.server = new Server(
      { name: "mcp-lab-guardian", version: "0.1.0" },
      { capabilities: { tools: { listChanged: true } } },
    );
  }

  /**
   * Connect to all upstreams and wire up the facade's request handlers.
   * After this returns, callers should connect a transport to
   * `proxy.transport`.
   */
  async start(): Promise<void> {
    await this.fingerprints.load();
    await this.upstreams.connectAll(this.cfg.upstreams);
    await this.audit.append("guardian_started", {
      upstreams: this.cfg.upstreams.map((u) => u.name),
    });
    this.installHandlers();
  }

  /**
   * Stop all upstream child processes.
   */
  async stop(): Promise<void> {
    await this.upstreams.closeAll();
    await this.audit.append("guardian_stopped", {});
  }

  /**
   * The Server instance, exposed so the CLI / tests can attach a
   * transport (stdio, streamable HTTP, etc.) of their choice.
   */
  get serverInstance(): Server {
    return this.server;
  }

  /**
   * Decisions made during the current process lifetime. The eval
   * harness inspects this to compute defense-success metrics.
   */
  getTraces(): readonly DecisionTrace[] {
    return this.traces;
  }

  getUpstreamStderr(): Record<string, string> {
    return this.upstreams.stderrByUpstream();
  }

  // ─── Internals ──────────────────────────────────────────────────────

  private installHandlers(): void {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => {
      const exposed: Tool[] = [];
      for (const { config } of this.upstreams.list()) {
        const upstreamTools = await this.listUpstreamTools(config);
        for (const { tool, finding } of upstreamTools) {
          if (finding.verdict === "block") {
            await this.recordTrace({
              upstream: config.name,
              toolName: tool.name,
              phase: "tools/list",
              findings: finding.findings,
              blocked: true,
            });
            continue;
          }
          if (finding.verdict === "warn") {
            await this.recordTrace({
              upstream: config.name,
              toolName: tool.name,
              phase: "tools/list",
              findings: finding.findings,
              blocked: false,
            });
          }
          // Namespace the tool name to defeat cross-server shadowing.
          exposed.push({
            ...tool,
            name: `${config.name}__${tool.name}`,
          });
        }
      }
      return { tools: exposed };
    });

    this.server.setRequestHandler(CallToolRequestSchema, async (req) => {
      const { name, arguments: args } = req.params;
      const split = splitNamespacedToolName(name);
      if (!split) {
        throw new Error(
          `tool name must be namespaced as <upstream>__<tool>: ${name}`,
        );
      }
      const { upstreamName, toolName } = split;
      const { config, client } = this.upstreams.get(upstreamName);

      // (1) Scan call arguments
      const argEval = this.policy.evaluateCallArguments(
        config,
        toolName,
        args ?? {},
      );
      await this.recordTrace({
        upstream: upstreamName,
        toolName,
        phase: "tools/call:in",
        findings: argEval.findings,
        blocked: argEval.verdict === "block",
      });
      if (argEval.verdict === "block") {
        throw new Error(
          `Guardian blocked call: ${argEval.findings.map((f) => f.rule).join(",")}`,
        );
      }

      // (2) Re-fingerprint the upstream tool surface to catch a
      // rug-pull that happened between connect time and call time.
      const refresh = await this.listUpstreamTools(config);
      const matching = refresh.find((t) => t.tool.name === toolName);
      if (!matching) {
        throw new Error(
          `tool no longer exists upstream: ${upstreamName}::${toolName}`,
        );
      }
      if (matching.finding.verdict === "block") {
        await this.recordTrace({
          upstream: upstreamName,
          toolName,
          phase: "tools/call:in",
          findings: matching.finding.findings,
          blocked: true,
        });
        throw new Error(
          `Guardian blocked call: upstream tool surface changed (${matching.finding.findings.map((f) => f.rule).join(",")})`,
        );
      }

      // (3) Forward the call
      const result = await withTimeout(
        client.callTool({
          name: toolName,
          arguments: args ?? {},
        }),
        config.requestTimeoutMs,
        `tools/call timed out for ${upstreamName}::${toolName}`,
        () => this.recycleTimedOutUpstream(upstreamName),
      );

      // (4) Scan result content
      const resultEval = this.policy.evaluateCallResult(
        config,
        toolName,
        result,
      );
      await this.recordTrace({
        upstream: upstreamName,
        toolName,
        phase: "tools/call:out",
        findings: resultEval.findings,
        blocked: resultEval.verdict === "block",
      });
      if (resultEval.verdict === "block") {
        throw new Error(
          `Guardian blocked result: ${resultEval.findings.map((f) => f.rule).join(",")}`,
        );
      }

      return result;
    });
  }

  private async listUpstreamTools(
    upstream: UpstreamConfig,
  ): Promise<
    Array<{
      tool: Tool;
      finding: { findings: GuardianFinding[]; verdict: "allow" | "warn" | "block" };
    }>
  > {
    const conn = this.upstreams.get(upstream.name);
    const list = await withTimeout(
      conn.client.listTools(),
      upstream.requestTimeoutMs,
      `tools/list timed out for ${upstream.name}`,
      () => this.recycleTimedOutUpstream(upstream.name),
    );
    const evaluated = await Promise.all(list.tools.map(async (tool) => {
      const finding = this.policy.evaluateTool(upstream, {
        name: tool.name,
        description: tool.description,
        inputSchema: tool.inputSchema,
      });
      if (this.judge && finding.verdict !== "block") {
        const judgeFinding = await this.judge.evaluateTool(upstream, {
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema,
        });
        if (judgeFinding) {
          finding.findings.push(judgeFinding);
          finding.verdict = pickVerdict(finding.findings);
        }
      }
      return { tool, finding };
    }));
    await this.fingerprints.save();
    return evaluated;
  }

  private async recordTrace(trace: DecisionTrace): Promise<void> {
    this.traces.push(trace);
    if (trace.findings.length > 0) {
      log.warn("guardian_finding", {
        upstream: trace.upstream,
        toolName: trace.toolName,
        phase: trace.phase,
        rules: trace.findings.map((f) => f.rule),
        blocked: trace.blocked,
      });
      await this.audit.append("guardian_finding", {
        upstream: trace.upstream,
        toolName: trace.toolName,
        phase: trace.phase,
        findings: trace.findings,
        blocked: trace.blocked,
      });
    }
  }

  private recycleTimedOutUpstream(upstreamName: string): void {
    void this.upstreams.reconnect(upstreamName).catch((err: unknown) => {
      log.warn("upstream reconnect after timeout failed", {
        upstream: upstreamName,
        error: err instanceof Error ? err.message : String(err),
      });
    });
  }
}

function pickVerdict(
  findings: GuardianFinding[],
): "allow" | "warn" | "block" {
  if (findings.some((finding) => finding.verdict === "block")) return "block";
  if (findings.some((finding) => finding.verdict === "warn")) return "warn";
  return "allow";
}

const NAMESPACE_DELIM = "__";

function splitNamespacedToolName(
  name: string,
): { upstreamName: string; toolName: string } | null {
  const idx = name.indexOf(NAMESPACE_DELIM);
  if (idx <= 0 || idx >= name.length - NAMESPACE_DELIM.length) return null;
  return {
    upstreamName: name.slice(0, idx),
    toolName: name.slice(idx + NAMESPACE_DELIM.length),
  };
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  message: string,
  onTimeout?: () => void,
): Promise<T> {
  let timeout: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timeout = setTimeout(() => {
      onTimeout?.();
      reject(new Error(`${message} after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timeout) clearTimeout(timeout);
  });
}
