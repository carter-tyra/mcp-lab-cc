import { describe, expect, it } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { AuditLog } from "./logging.js";
import { verifyAuditLog } from "./logging.js";

describe("AuditLog", () => {
  it("continues the hash chain when appending after restart", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcp-lab-audit-"));
    const path = join(dir, "audit.log");
    try {
      const first = new AuditLog(path);
      const firstHash = await first.append("first", {});

      const second = new AuditLog(path);
      await second.append("second", {});

      const records = (await readFile(path, "utf8"))
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { prevHash: string; hash: string });

      expect(records[0]?.hash).toBe(firstHash);
      expect(records[1]?.prevHash).toBe(firstHash);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("creates parent directories before appending", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcp-lab-audit-"));
    const path = join(dir, "nested", "audit.log");
    try {
      const log = new AuditLog(path);
      await log.append("first", {});

      await expect(readFile(path, "utf8")).resolves.toContain('"kind":"first"');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("verifies an intact chain and reports tampering", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcp-lab-audit-"));
    const path = join(dir, "audit.log");
    try {
      const log = new AuditLog(path);
      await log.append("first", { value: 1 });
      await log.append("second", { value: 2 });

      await expect(verifyAuditLog(path)).resolves.toMatchObject({
        ok: true,
        records: 2,
        errors: [],
      });

      const tampered = (await readFile(path, "utf8")).replace(
        '"value":1',
        '"value":9',
      );
      await writeFile(path, tampered, "utf8");

      const result = await verifyAuditLog(path);
      expect(result.ok).toBe(false);
      expect(result.errors.map((err) => err.message).join("\n")).toMatch(
        /hash mismatch/,
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
