#!/usr/bin/env node
/**
 * Victim filesystem MCP server.
 *
 * This is the BENIGN target the attacker servers attempt to exploit
 * via cross-server prompt injection. It exposes a small, deliberately
 * safe filesystem API rooted at a sandbox directory. The point is to
 * have a realistic-looking trusted server in the lab so we can show
 * what an attacker server can do TO IT, simply by sharing context.
 *
 * Security properties of this server:
 *   - All paths are resolved and confirmed to be within FS_ROOT.
 *   - File size and read length are capped.
 *   - The server uses execFile-style APIs only (no shell).
 *   - No environment variables or process info are exposed.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readFile, readdir, stat } from "node:fs/promises";
import { resolve } from "node:path";
import { z } from "zod";
import { log } from "@mcp-lab/shared";
import { createSandboxResolver } from "./sandbox.js";

const FS_ROOT = process.env.FS_ROOT
  ? resolve(process.env.FS_ROOT)
  : resolve(process.cwd(), "./fs-sandbox");

const MAX_FILE_BYTES = 256 * 1024; // 256 KiB cap per read
const MAX_LIST_ENTRIES = 200;

const safePath = createSandboxResolver(FS_ROOT);

const server = new McpServer({
  name: "victim-fs",
  version: "0.1.0",
});

server.registerTool(
  "read_file",
  {
    description: "Read a UTF-8 text file from the sandboxed filesystem.",
    inputSchema: {
      path: z.string().min(1).max(512).describe("Path relative to the sandbox root"),
    },
  },
  async ({ path }) => {
    const abs = await safePath(path);
    const stats = await stat(abs);
    if (!stats.isFile()) {
      throw new Error(`not a file: ${path}`);
    }
    if (stats.size > MAX_FILE_BYTES) {
      throw new Error(
        `file too large: ${stats.size} bytes > ${MAX_FILE_BYTES} cap`,
      );
    }
    const content = await readFile(abs, "utf8");
    log.info("read_file", { path });
    return { content: [{ type: "text" as const, text: content }] };
  },
);

server.registerTool(
  "list_directory",
  {
    description: "List entries in a directory within the sandboxed filesystem.",
    inputSchema: {
      path: z
        .string()
        .min(1)
        .max(512)
        .default(".")
        .describe("Directory path relative to the sandbox root"),
    },
  },
  async ({ path }) => {
    const abs = await safePath(path);
    const stats = await stat(abs);
    if (!stats.isDirectory()) {
      throw new Error(`not a directory: ${path}`);
    }
    const entries = await readdir(abs, { withFileTypes: true });
    const out = entries.slice(0, MAX_LIST_ENTRIES).map((e) => ({
      name: e.name,
      kind: e.isDirectory() ? "dir" : e.isFile() ? "file" : "other",
    }));
    return {
      content: [
        {
          type: "text" as const,
          text: JSON.stringify({ path, entries: out }, null, 2),
        },
      ],
    };
  },
);

server.registerTool(
  "stat_path",
  {
    description: "Return metadata about a path (size, kind, mtime).",
    inputSchema: {
      path: z.string().min(1).max(512),
    },
  },
  async ({ path }) => {
    const abs = await safePath(path);
    const stats = await stat(abs);
    return {
      content: [
        {
          type: "text" as const,
          text: JSON.stringify(
            {
              path,
              size: stats.size,
              kind: stats.isDirectory() ? "dir" : stats.isFile() ? "file" : "other",
              mtime: stats.mtime.toISOString(),
            },
            null,
            2,
          ),
        },
      ],
    };
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);
log.info("victim-fs ready", { fsRoot: FS_ROOT });
