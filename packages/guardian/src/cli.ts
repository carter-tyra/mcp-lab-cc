#!/usr/bin/env node
/**
 * Guardian CLI.
 *
 * Reads a config file (path from argv[2] or $GUARDIAN_CONFIG), starts
 * the proxy, and attaches a stdio transport so any MCP host can
 * connect to it as a single server. The host sees one server with
 * namespaced tools (`<upstream>__<tool>`) instead of N independent
 * upstreams.
 *
 * Usage:
 *   mcp-lab-guardian ./guardian.config.json
 *   GUARDIAN_CONFIG=./guardian.config.json mcp-lab-guardian
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readFile } from "node:fs/promises";
import { GuardianConfigSchema, log, verifyAuditLog } from "@mcp-lab/shared";
import { GuardianProxy } from "./proxy.js";

async function main(): Promise<void> {
  if (process.argv[2] === "verify-audit") {
    const auditPath = process.argv[3];
    if (!auditPath) {
      process.stderr.write("usage: mcp-lab-guardian verify-audit <audit.log>\n");
      process.exit(2);
    }
    const result = await verifyAuditLog(auditPath);
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    process.exit(result.ok ? 0 : 1);
  }

  const configPath = process.argv[2] ?? process.env.GUARDIAN_CONFIG;
  if (!configPath) {
    process.stderr.write(
      "usage: mcp-lab-guardian <config.json>  (or set GUARDIAN_CONFIG)\n",
    );
    process.exit(2);
  }

  const raw = await readFile(configPath, "utf8");
  const cfg = GuardianConfigSchema.parse(JSON.parse(raw));

  const proxy = new GuardianProxy(cfg);

  const onShutdown = async (signal: string): Promise<void> => {
    log.info("guardian shutdown", { signal });
    await proxy.stop();
    process.exit(0);
  };
  process.on("SIGINT", () => void onShutdown("SIGINT"));
  process.on("SIGTERM", () => void onShutdown("SIGTERM"));

  await proxy.start();
  const transport = new StdioServerTransport();
  await proxy.serverInstance.connect(transport);
  log.info("guardian ready", {
    upstreams: cfg.upstreams.map((u) => u.name),
    auditLogPath: cfg.auditLogPath,
    fingerprintStorePath: cfg.fingerprintStorePath,
  });
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.stack ?? err.message : String(err);
  process.stderr.write(`guardian fatal: ${msg}\n`);
  process.exit(1);
});
