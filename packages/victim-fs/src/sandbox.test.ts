import { describe, expect, it } from "vitest";
import { mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createSandboxResolver } from "./sandbox.js";

describe("createSandboxResolver", () => {
  it("allows files whose real path remains inside the sandbox", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcp-lab-fs-"));
    try {
      await writeFile(join(dir, "safe.txt"), "ok", "utf8");
      const resolveSandboxPath = createSandboxResolver(dir);
      const expected = await realpath(join(dir, "safe.txt"));

      await expect(resolveSandboxPath("safe.txt")).resolves.toBe(expected);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rejects symlinks that resolve outside the sandbox", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcp-lab-fs-"));
    const outside = await mkdtemp(join(tmpdir(), "mcp-lab-outside-"));
    try {
      const secret = join(outside, "secret.txt");
      await writeFile(secret, "secret", "utf8");
      await symlink(secret, join(dir, "link"));
      const resolveSandboxPath = createSandboxResolver(dir);

      await expect(resolveSandboxPath("link")).rejects.toThrow(
        /path escapes sandbox/,
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });
});
