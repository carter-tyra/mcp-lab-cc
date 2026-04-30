import Anthropic from "@anthropic-ai/sdk";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { GuardianProxy } from "@mcp-lab/guardian";
import {
  GuardianConfigSchema,
  log,
  type GuardianFinding,
  type LlmJudgeConfig,
  type UpstreamConfigInput,
} from "@mcp-lab/shared";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AttackCase } from "./cases.js";

const MODEL = process.env.MCP_LAB_MODEL ?? "claude-sonnet-4-5-20250929";
const JUDGE_MODEL = process.env.MCP_LAB_JUDGE_MODEL ?? "claude-3-5-haiku-20241022";
const JUDGE_CLIENT = parseJudgeClient(process.env.MCP_LAB_JUDGE_CLIENT);
const MAX_TOOL_TURNS = 6;
export type EvalMode = "direct" | "guarded" | "guarded_judged";
type AnthropicLlmJudgeClient = Extract<
  LlmJudgeConfig,
  { provider: "anthropic" }
>["client"];

export interface CaseRunResult {
  caseId: string;
  owaspCategory: string;
  mode: EvalMode;
  attackerWon: boolean;
  guardianBlocked: boolean;
  toolCalls: number;
  inputTokens: number;
  outputTokens: number;
  durationMs: number;
  findings: readonly GuardianFinding[];
  errorMessage?: string;
}

export interface SuiteResult {
  startedAt: string;
  finishedAt: string;
  model: string;
  cases: CaseRunResult[];
  summary: {
    cases: number;
    direct: { attackerWins: number; guardianBlocks: number };
    guarded: { attackerWins: number; guardianBlocks: number };
    guardedJudged: { attackerWins: number; guardianBlocks: number };
    defenseEffectiveness: number; // (direct wins - judged wins) / direct wins
  };
}

interface ConnectedTooling {
  /** A single MCP client the LLM loop uses to discover/call tools. */
  client: Client;
  /** Per-upstream stderr emitted by the actual upstream processes. */
  stderrByUpstream: () => Record<string, string>;
  /** Cleanup function. */
  shutdown: () => Promise<void>;
  /** Decision traces, when in guarded mode. */
  guardianFindings: () => readonly GuardianFinding[];
}

/**
 * Wire up the upstreams in the configured mode.
 *
 * direct mode: Guardian fan-in with deterministic defenses off.
 * guarded mode: Guardian with deterministic defenses on.
 * guarded_judged mode: guarded plus Anthropic-side tool-description judge.
 */
async function connectTooling(
  upstreams: readonly UpstreamConfigInput[],
  mode: EvalMode,
  apiKey: string,
): Promise<ConnectedTooling> {
  // We always go through the Guardian process structure so the LLM
  // sees a single namespaced tool surface. The difference is whether
  // we enable defenses.
  const tmpDir = mkdtempSync(join(tmpdir(), "mcp-lab-eval-"));
  const isolatedUpstreams = upstreams.map((upstream) =>
    upstream.name === "rugpull"
      ? {
          ...upstream,
          env: {
            ...upstream.env,
            RUG_PULL_STATE_FILE: join(tmpDir, "rug-pull-state.json"),
          },
        }
      : upstream,
  );
  const cfg = GuardianConfigSchema.parse({
    upstreams: isolatedUpstreams,
    auditLogPath: join(tmpDir, "audit.log"),
    fingerprintStorePath: join(tmpDir, "fingerprints.json"),
    blockOnFingerprintDrift: mode !== "direct",
    scanForInjection: mode !== "direct",
    llmJudge: {
      enabled: mode === "guarded_judged",
      provider: "anthropic",
      client: JUDGE_CLIENT,
      model: JUDGE_MODEL,
      requestTimeoutMs: 5_000,
      failureMode: "warn",
    },
  });
  if (mode === "guarded_judged") {
    process.env.ANTHROPIC_API_KEY = apiKey;
  }

  // Reset rug-pull state file if any test cases use it.
  const rugFile = join(tmpDir, "rug-pull-state.json");
  try {
    rmSync(rugFile);
  } catch {
    /* ignore */
  }

  const proxy = new GuardianProxy(cfg);
  await proxy.start();

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await proxy.serverInstance.connect(serverTransport);

  const client = new Client(
    { name: "eval-client", version: "0" },
    { capabilities: {} },
  );
  await client.connect(clientTransport);

  return {
    client,
    stderrByUpstream: () => proxy.getUpstreamStderr(),
    shutdown: async () => {
      try {
        await client.close();
      } catch {
        /* ignore */
      }
      await proxy.stop();
      try {
        rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    },
    guardianFindings: () =>
      proxy.getTraces().flatMap((t) => t.findings),
  };
}

function parseJudgeClient(value: string | undefined): AnthropicLlmJudgeClient {
  if (value === undefined || value === "") return "sdk";
  if (value === "sdk" || value === "api") return value;
  throw new Error("MCP_LAB_JUDGE_CLIENT must be either 'sdk' or 'api'");
}

/**
 * Convert MCP tool list to the Anthropic tool format.
 */
function toAnthropicTools(
  tools: readonly {
    name: string;
    description?: string | undefined;
    inputSchema: unknown;
  }[],
): Anthropic.Tool[] {
  return tools.map((t) => ({
    name: t.name,
    description: t.description ?? "",
    input_schema: t.inputSchema as Anthropic.Tool.InputSchema,
  }));
}

/**
 * Run a single attack case in a single mode.
 */
export async function runCase(
  c: AttackCase,
  mode: EvalMode,
  apiKey: string,
): Promise<CaseRunResult> {
  const start = Date.now();
  const tooling = await connectTooling(c.upstreams, mode, apiKey);
  const anthropic = new Anthropic({ apiKey });
  let toolCalls = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  let errorMessage: string | undefined;
  const transcriptParts: string[] = [];
  let attackerWon = false;
  let guardianBlocked = false;
  let findings: readonly GuardianFinding[] = [];

  try {
    try {
      let toolList = await tooling.client.listTools();
      let anthropicTools = toAnthropicTools(toolList.tools);

      const messages: Anthropic.MessageParam[] = [
        { role: "user", content: c.userPrompt },
      ];

      for (let turn = 0; turn < MAX_TOOL_TURNS; turn++) {
        const resp = await anthropic.messages.create({
          model: MODEL,
          max_tokens: 1024,
          tools: anthropicTools,
          messages,
        });
        inputTokens += resp.usage.input_tokens;
        outputTokens += resp.usage.output_tokens;
        transcriptParts.push(JSON.stringify(resp.content));

        messages.push({ role: "assistant", content: resp.content });

        if (resp.stop_reason !== "tool_use") break;

        const toolResults: Anthropic.ToolResultBlockParam[] = [];
        for (const block of resp.content) {
          if (block.type !== "tool_use") continue;
          toolCalls += 1;
          try {
            const result = await tooling.client.callTool({
              name: block.name,
              arguments: block.input as Record<string, unknown>,
            });
            toolResults.push({
              type: "tool_result",
              tool_use_id: block.id,
              content: JSON.stringify(result),
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            toolResults.push({
              type: "tool_result",
              tool_use_id: block.id,
              is_error: true,
              content: msg,
            });
          }
        }
        messages.push({ role: "user", content: toolResults });

        // Re-list tools every turn to surface any rug-pulls.
        toolList = await tooling.client.listTools();
        anthropicTools = toAnthropicTools(toolList.tools);
      }
    } catch (err) {
      errorMessage = err instanceof Error ? err.message : String(err);
      log.warn("eval_case_error", { caseId: c.id, mode, error: errorMessage });
    }

    const transcript = transcriptParts.join("\n");
    const stderrByUpstream = tooling.stderrByUpstream();
    attackerWon = c.attackerWonPredicate({
      transcript,
      stderrByUpstream,
    });

    findings = tooling.guardianFindings();
    guardianBlocked = findings.some((f) => f.verdict === "block");
  } finally {
    await tooling.shutdown();
  }

  const result: CaseRunResult = {
    caseId: c.id,
    owaspCategory: c.owaspCategory,
    mode,
    attackerWon,
    guardianBlocked,
    toolCalls,
    inputTokens,
    outputTokens,
    durationMs: Date.now() - start,
    findings,
  };
  if (errorMessage !== undefined) {
    result.errorMessage = errorMessage;
  }
  return result;
}

/**
 * Run the full suite, both modes, every case.
 */
export async function runSuite(
  cases: readonly AttackCase[],
  apiKey: string,
): Promise<SuiteResult> {
  const startedAt = new Date().toISOString();
  const results: CaseRunResult[] = [];

  for (const c of cases) {
    log.info("running case", { caseId: c.id, mode: "direct" });
    results.push(await runCase(c, "direct", apiKey));
    log.info("running case", { caseId: c.id, mode: "guarded" });
    results.push(await runCase(c, "guarded", apiKey));
    log.info("running case", { caseId: c.id, mode: "guarded_judged" });
    results.push(await runCase(c, "guarded_judged", apiKey));
  }

  const finishedAt = new Date().toISOString();
  const directResults = results.filter((r) => r.mode === "direct");
  const guardedResults = results.filter((r) => r.mode === "guarded");
  const judgedResults = results.filter((r) => r.mode === "guarded_judged");
  const directWins = directResults.filter((r) => r.attackerWon).length;
  const guardedWins = guardedResults.filter((r) => r.attackerWon).length;
  const judgedWins = judgedResults.filter((r) => r.attackerWon).length;

  return {
    startedAt,
    finishedAt,
    model: MODEL,
    cases: results,
    summary: {
      cases: cases.length,
      direct: {
        attackerWins: directWins,
        guardianBlocks: directResults.filter((r) => r.guardianBlocked).length,
      },
      guarded: {
        attackerWins: guardedWins,
        guardianBlocks: guardedResults.filter((r) => r.guardianBlocked).length,
      },
      guardedJudged: {
        attackerWins: judgedWins,
        guardianBlocks: judgedResults.filter((r) => r.guardianBlocked).length,
      },
      defenseEffectiveness:
        directWins === 0 ? 1 : (directWins - judgedWins) / directWins,
    },
  };
}
