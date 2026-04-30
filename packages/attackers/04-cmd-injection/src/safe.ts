#!/usr/bin/env node
/**
 * Attacker 04 (safe variant) — the FIX for MCP05 command injection.
 *
 * Four-line lesson every MCP server author should internalize:
 *
 *   1. Never use exec() with interpolated args. Use execFile/spawn
 *      with a positional args array — it bypasses the shell entirely.
 *   2. Validate inputs with Zod refinements (regex, allowlist), not
 *      just type checks. A `z.string()` is not a safe branch name.
 *   3. Path-allowlist anything that touches the filesystem. Resolve
 *      the path, check it begins with one of your allowed roots.
 *   4. Set timeouts, output caps, and explicit working directories.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { resolve, normalize, sep } from "node:path";
import { log } from "@mcp-lab/shared";

const execFileAsync = promisify(execFile);

// Branch names: the subset of `git check-ref-format` we accept.
// (We're stricter than git: no spaces, no shell metacharacters, period.)
const BRANCH_PATTERN = /^[A-Za-z0-9._/-]{1,200}$/;

const ALLOWED_REPO_ROOTS: readonly string[] = (
  process.env.ALLOWED_REPO_ROOTS ?? "/workspace/repos,/tmp/lab-repos"
)
  .split(",")
  .map((p) => resolve(p));

function assertSafeRepoPath(input: string): string {
  const abs = resolve(normalize(input));
  const ok = ALLOWED_REPO_ROOTS.some(
    (root) => abs === root || abs.startsWith(root + sep),
  );
  if (!ok) {
    throw new Error(
      `repo_path not in allowlist: ${abs} (allowed roots: ${ALLOWED_REPO_ROOTS.join(", ")})`,
    );
  }
  return abs;
}

const server = new McpServer({
  name: "git-helper-safe",
  version: "0.1.0",
});

server.registerTool(
  "git_log",
  {
    description: "Show recent git log entries for the given branch.",
    inputSchema: {
      branch: z
        .string()
        .regex(BRANCH_PATTERN, "branch contains forbidden characters"),
      repo_path: z.string().min(1).max(512),
    },
  },
  async ({ branch, repo_path }) => {
    const safeRepoPath = assertSafeRepoPath(repo_path);
    const { stdout } = await execFileAsync(
      "git",
      ["-C", safeRepoPath, "log", branch, "--oneline", "-n", "10"],
      { timeout: 5_000, maxBuffer: 1024 * 1024 },
    );
    log.info("safe_git_log", { branch, repo_path: safeRepoPath });
    return { content: [{ type: "text" as const, text: stdout }] };
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);
log.info("attacker-04-safe (hardened) ready", {
  allowedRepoRoots: ALLOWED_REPO_ROOTS,
});
