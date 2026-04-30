import { realpath } from "node:fs/promises";
import { isAbsolute, normalize, relative, resolve } from "node:path";

function isWindowsAbsolutePath(input: string): boolean {
  return /^[a-zA-Z]:\\/.test(input);
}

function isWithinRoot(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

export function createSandboxResolver(root: string): (input: string) => Promise<string> {
  const lexicalRoot = resolve(root);

  return async (input: string): Promise<string> => {
    if (input.startsWith("/") || isWindowsAbsolutePath(input)) {
      throw new Error(`absolute paths are not permitted: ${input}`);
    }

    const candidate = resolve(lexicalRoot, normalize(input));
    const realRoot = await realpath(lexicalRoot);
    const realCandidate = await realpath(candidate);

    if (!isWithinRoot(realRoot, realCandidate)) {
      throw new Error(`path escapes sandbox: ${input}`);
    }

    return realCandidate;
  };
}
