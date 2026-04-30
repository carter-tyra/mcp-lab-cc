import { describe, expect, it } from "vitest";
import { GuardianConfigSchema, LlmJudgeConfigSchema } from "./types.js";

describe("LlmJudgeConfigSchema", () => {
  it("defaults to the Anthropic SDK judge", () => {
    expect(LlmJudgeConfigSchema.parse({})).toMatchObject({
      enabled: false,
      provider: "anthropic",
      client: "sdk",
      model: "claude-3-5-haiku-20241022",
      apiKeyEnv: "ANTHROPIC_API_KEY",
    });
  });

  it("accepts a local HTTP judge endpoint", () => {
    expect(
      LlmJudgeConfigSchema.parse({
        enabled: true,
        provider: "local",
        endpointUrl: "http://127.0.0.1:8787/judge",
      }),
    ).toMatchObject({
      enabled: true,
      provider: "local",
      client: "http",
      model: "local-judge",
      endpointUrl: "http://127.0.0.1:8787/judge",
    });
  });

  it("rejects unsupported providers and invalid local configs", () => {
    expect(() =>
      LlmJudgeConfigSchema.parse({
        provider: "openai",
        client: "sdk",
      }),
    ).toThrow();
    expect(() =>
      LlmJudgeConfigSchema.parse({
        provider: "local",
      }),
    ).toThrow();
  });
});

describe("GuardianConfigSchema", () => {
  it("defaults bounded scan limits", () => {
    const cfg = GuardianConfigSchema.parse({
      upstreams: [{ name: "fs", command: "node" }],
    });

    expect(cfg.policyLimits).toMatchObject({
      maxScanChars: 1_000_000,
      maxSerializeDepth: 32,
      maxSerializeProperties: 2_000,
      maxCredentialScanNodes: 10_000,
      maxCredentialScanDepth: 32,
    });
  });

  it("accepts operator-provided bounded scan limits", () => {
    const cfg = GuardianConfigSchema.parse({
      upstreams: [{ name: "fs", command: "node" }],
      policyLimits: {
        maxScanChars: 4096,
        maxSerializeDepth: 8,
        maxSerializeProperties: 100,
        maxCredentialScanNodes: 500,
        maxCredentialScanDepth: 8,
      },
    });

    expect(cfg.policyLimits.maxScanChars).toBe(4096);
    expect(cfg.policyLimits.maxSerializeDepth).toBe(8);
  });
});
