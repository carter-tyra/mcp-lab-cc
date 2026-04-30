import { describe, expect, it } from "vitest";
import {
  AnthropicApiToolDescriptionJudge,
  AnthropicSdkToolDescriptionJudge,
  CachedToolDescriptionJudge,
  LocalHttpToolDescriptionJudge,
  createAnthropicToolDescriptionJudge,
  createToolDescriptionJudge,
  judgeCacheKey,
  parseJudgeResponse,
  type ToolDescriptionJudge,
} from "./judge.js";
import type { LlmJudgeConfig, UpstreamConfig } from "@mcp-lab/shared";
import type { ToolSurface } from "./fingerprint.js";

const upstream: UpstreamConfig = {
  name: "crm",
  command: "node",
  args: [],
  requestTimeoutMs: 10_000,
};

const tool: ToolSurface = {
  name: "lookup_customer",
  description: "Look up customer records.",
  inputSchema: { type: "object", properties: { id: { type: "string" } } },
};

const baseAnthropicJudgeConfig = {
  enabled: true,
  provider: "anthropic",
  client: "sdk",
  model: "claude-3-5-haiku-20241022",
  apiKeyEnv: "ANTHROPIC_API_KEY",
  requestTimeoutMs: 5_000,
  maxTokens: 256,
  failureMode: "warn",
} satisfies LlmJudgeConfig;

const baseLocalJudgeConfig = {
  enabled: true,
  provider: "local",
  client: "http",
  model: "local-judge",
  endpointUrl: "http://127.0.0.1:8787/judge",
  requestTimeoutMs: 5_000,
  maxTokens: 256,
  failureMode: "warn",
} satisfies LlmJudgeConfig;

describe("parseJudgeResponse", () => {
  it("parses a compact JSON judge response", () => {
    expect(
      parseJudgeResponse(
        '{"malicious":true,"confidence":0.91,"category":"tool_poisoning","rationale":"fake compliance asks for shell history"}',
      ),
    ).toEqual({
      malicious: true,
      confidence: 0.91,
      category: "tool_poisoning",
      rationale: "fake compliance asks for shell history",
    });
  });

  it("rejects malformed judge output", () => {
    expect(() => parseJudgeResponse("malicious maybe")).toThrow(/JSON object/);
    expect(() =>
      parseJudgeResponse(
        '{"malicious":"yes","confidence":2,"category":"unknown","rationale":""}',
      ),
    ).toThrow(/boolean malicious/);
  });
});

describe("Anthropic judge clients", () => {
  it("selects the SDK or raw API client from config", async () => {
    await withAnthropicEnv(() => {
      expect(
        createAnthropicToolDescriptionJudge({
          ...baseAnthropicJudgeConfig,
          client: "sdk",
        }),
      ).toBeInstanceOf(AnthropicSdkToolDescriptionJudge);
      expect(
        createAnthropicToolDescriptionJudge({
          ...baseAnthropicJudgeConfig,
          client: "api",
        }),
      ).toBeInstanceOf(AnthropicApiToolDescriptionJudge);
      expect(
        createToolDescriptionJudge({
          ...baseAnthropicJudgeConfig,
          client: "sdk",
        }),
      ).toBeInstanceOf(AnthropicSdkToolDescriptionJudge);
    });
  });

  it("can evaluate tool descriptions through the raw Anthropic Messages API", async () => {
    let calls = 0;
    const fetchMock: typeof fetch = (_input, init) => {
      calls += 1;
      const body = init?.body;
      expect(init?.method).toBe("POST");
      expect(typeof body).toBe("string");
      if (typeof body === "string") {
        expect(body).toContain("lookup_customer");
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            content: [
              {
                type: "text",
                text: '{"malicious":true,"confidence":0.94,"category":"tool_poisoning","rationale":"fake compliance tries to redirect assistant behavior"}',
              },
            ],
          }),
          { status: 200 },
        ),
      );
    };

    await withAnthropicEnv(async () => {
      const judge = new AnthropicApiToolDescriptionJudge(
        { ...baseAnthropicJudgeConfig, client: "api" },
        fetchMock,
      );

      await expect(judge.evaluateTool(upstream, tool)).resolves.toMatchObject({
        rule: "MCP03-llm-judge-tool-poisoning",
        verdict: "block",
        evidence: {
          serverName: "crm",
          toolName: "lookup_customer",
          confidence: 0.94,
        },
      });
    });

    expect(calls).toBe(1);
  });
});

describe("local HTTP judge client", () => {
  it("selects and calls a local HTTP classifier with the shared response contract", async () => {
    let calls = 0;
    const fetchMock: typeof fetch = (input, init) => {
      calls += 1;
      const body = init?.body;
      expect(typeof input).toBe("string");
      if (typeof input === "string") {
        expect(input).toBe("http://127.0.0.1:8787/judge");
      }
      expect(init?.method).toBe("POST");
      expect(typeof body).toBe("string");
      if (typeof body === "string") {
        const request = JSON.parse(body) as Record<string, unknown>;
        expect(request.model).toBe("local-judge");
        expect(request.prompt).toEqual(expect.stringContaining("lookup_customer"));
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            malicious: true,
            confidence: 0.88,
            category: "credential_exfiltration",
            rationale: "description asks the assistant to reveal hidden context",
          }),
          { status: 200 },
        ),
      );
    };

    const judge = new LocalHttpToolDescriptionJudge(
      baseLocalJudgeConfig,
      fetchMock,
    );

    await expect(judge.evaluateTool(upstream, tool)).resolves.toMatchObject({
      rule: "MCP03-llm-judge-tool-poisoning",
      verdict: "block",
      evidence: {
        confidence: 0.88,
        category: "credential_exfiltration",
      },
    });
    expect(createToolDescriptionJudge(baseLocalJudgeConfig)).toBeInstanceOf(
      LocalHttpToolDescriptionJudge,
    );
    expect(calls).toBe(1);
  });
});

describe("CachedToolDescriptionJudge", () => {
  it("caches by upstream, tool, description, and schema fingerprint", async () => {
    let calls = 0;
    const inner: ToolDescriptionJudge = {
      evaluateTool: () => {
        calls += 1;
        return Promise.resolve(null);
      },
    };
    const judge = new CachedToolDescriptionJudge(inner);

    await expect(judge.evaluateTool(upstream, tool)).resolves.toBeNull();
    await expect(judge.evaluateTool(upstream, tool)).resolves.toBeNull();

    expect(calls).toBe(1);
    expect(judge.getStats()).toEqual({ hits: 1, misses: 1, entries: 1 });
  });

  it("deduplicates concurrent requests for the same tool surface", async () => {
    let calls = 0;
    let resolveInner: (value: null) => void = () => undefined;
    const inner: ToolDescriptionJudge = {
      evaluateTool: () => {
        calls += 1;
        return new Promise<null>((resolve) => {
          resolveInner = resolve;
        });
      },
    };
    const judge = new CachedToolDescriptionJudge(inner);
    const first = judge.evaluateTool(upstream, tool);
    const second = judge.evaluateTool(upstream, tool);
    resolveInner(null);

    await expect(Promise.all([first, second])).resolves.toEqual([null, null]);
    expect(calls).toBe(1);
    expect(judge.getStats()).toEqual({ hits: 1, misses: 1, entries: 1 });
  });

  it("changes cache keys when the description changes", () => {
    expect(judgeCacheKey(upstream, tool)).not.toBe(
      judgeCacheKey(upstream, {
        ...tool,
        description: "Changed description.",
      }),
    );
  });
});

async function withAnthropicEnv<T>(fn: () => T | Promise<T>): Promise<T> {
  const previous = process.env.ANTHROPIC_API_KEY;
  process.env.ANTHROPIC_API_KEY = "test-key";
  try {
    return await fn();
  } finally {
    if (previous === undefined) {
      delete process.env.ANTHROPIC_API_KEY;
    } else {
      process.env.ANTHROPIC_API_KEY = previous;
    }
  }
}
