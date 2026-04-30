import {
  hashJson,
  sha256,
  ToolFingerprintSchema,
  type ToolFingerprint,
  type GuardianFinding,
} from "@mcp-lab/shared";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { z } from "zod";

export interface ToolSurface {
  name: string;
  description?: string | undefined;
  inputSchema: unknown;
}

/**
 * Fingerprint store. Records the first observed surface of every
 * (server, tool) pair and detects subsequent drift. When configured
 * with a path, baselines survive Guardian restarts.
 */
export class FingerprintStore {
  private readonly fingerprints = new Map<string, ToolFingerprint>();

  constructor(private readonly path?: string | undefined) {}

  private key(serverName: string, toolName: string): string {
    return `${serverName}::${toolName}`;
  }

  /**
   * Record a tool observation. Returns a finding ONLY if drift was
   * detected against a previously recorded fingerprint.
   */
  observe(
    serverName: string,
    tool: ToolSurface,
  ): { fingerprint: ToolFingerprint; driftFinding: GuardianFinding | null } {
    const k = this.key(serverName, tool.name);
    const description = tool.description ?? "";
    const descriptionHash = sha256(description);
    const inputSchemaHash = hashJson(tool.inputSchema);
    const now = new Date().toISOString();

    const prev = this.fingerprints.get(k);
    const fingerprint: ToolFingerprint = {
      serverName,
      toolName: tool.name,
      description,
      descriptionHash,
      inputSchemaHash,
      firstSeenAt: prev?.firstSeenAt ?? now,
      lastSeenAt: now,
    };

    if (!prev) {
      this.fingerprints.set(k, fingerprint);
      return { fingerprint, driftFinding: null };
    }

    if (
      prev.descriptionHash !== descriptionHash ||
      prev.inputSchemaHash !== inputSchemaHash
    ) {
      return {
        fingerprint,
        driftFinding: {
          rule: "MCP03-runtime-drift",
          owaspCategory: "MCP03",
          severity: "critical",
          verdict: "block",
          message: `Tool surface changed at runtime: ${k}`,
          evidence: {
            serverName,
            toolName: tool.name,
            previousDescriptionHash: prev.descriptionHash,
            currentDescriptionHash: descriptionHash,
            previousSchemaHash: prev.inputSchemaHash,
            currentSchemaHash: inputSchemaHash,
            descriptionDiffPreview: diffPreview(prev.description, description),
          },
          observedAt: now,
        },
      };
    }

    this.fingerprints.set(k, fingerprint);
    return { fingerprint, driftFinding: null };
  }

  /**
   * Compare a tool against a pinned hash from the operator's config.
   * Returns a finding if the tool's current description hash differs
   * from the pinned one.
   */
  checkPin(
    serverName: string,
    tool: ToolSurface,
    pinnedDescriptionHash: string,
  ): GuardianFinding | null {
    const description = tool.description ?? "";
    const currentHash = sha256(description);
    if (currentHash === pinnedDescriptionHash) return null;
    return {
      rule: "MCP03-pin-violation",
      owaspCategory: "MCP03",
      severity: "critical",
      verdict: "block",
      message: `Tool description does not match pinned fingerprint: ${this.key(
        serverName,
        tool.name,
      )}`,
      evidence: {
        serverName,
        toolName: tool.name,
        pinned: pinnedDescriptionHash,
        observed: currentHash,
      },
      observedAt: new Date().toISOString(),
    };
  }

  get(serverName: string, toolName: string): ToolFingerprint | undefined {
    return this.fingerprints.get(this.key(serverName, toolName));
  }

  list(): ToolFingerprint[] {
    return Array.from(this.fingerprints.values());
  }

  async load(): Promise<void> {
    if (!this.path) return;
    let raw: string;
    try {
      raw = await readFile(this.path, "utf8");
    } catch (err) {
      if (getErrorCode(err) === "ENOENT") return;
      throw err;
    }

    const parsed = z.array(ToolFingerprintSchema).parse(JSON.parse(raw));
    this.fingerprints.clear();
    for (const fingerprint of parsed) {
      this.fingerprints.set(
        this.key(fingerprint.serverName, fingerprint.toolName),
        fingerprint,
      );
    }
  }

  async save(): Promise<void> {
    if (!this.path) return;
    await mkdir(dirname(this.path), { recursive: true });
    const tmpPath = `${this.path}.${process.pid}.${Date.now()}.tmp`;
    const body = JSON.stringify(this.list(), null, 2) + "\n";
    await writeFile(tmpPath, body, { encoding: "utf8", mode: 0o600 });
    await rename(tmpPath, this.path);
  }
}

function getErrorCode(err: unknown): unknown {
  return err && typeof err === "object" && "code" in err
    ? (err as { code?: unknown }).code
    : undefined;
}

function diffPreview(before: string, after: string, max = 200): string {
  // Simple "first differing character" preview for audit context.
  // In a real product use a proper diff lib; this keeps deps minimal.
  let i = 0;
  const limit = Math.min(before.length, after.length);
  while (i < limit && before[i] === after[i]) i++;
  const start = Math.max(0, i - 20);
  return [
    `before[${start}..]: ${before.slice(start, start + max)}`,
    `after[${start}..]:  ${after.slice(start, start + max)}`,
  ].join("\n");
}
