import { describe, expect, it } from "vitest";
import { canonicalJson, hashJson, sha256 } from "./hashing.js";

describe("sha256", () => {
  it("produces the canonical hex digest for known inputs", () => {
    expect(sha256("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(sha256("hello")).toBe(
      "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    );
  });
});

describe("canonicalJson", () => {
  it("sorts object keys recursively", () => {
    const a = { b: 1, a: { d: 4, c: 3 } };
    const b = { a: { c: 3, d: 4 }, b: 1 };
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(canonicalJson(a)).toBe('{"a":{"c":3,"d":4},"b":1}');
  });

  it("preserves array order", () => {
    expect(canonicalJson([3, 1, 2])).toBe("[3,1,2]");
  });

  it("handles null, undefined, and non-finite numbers", () => {
    expect(canonicalJson(null)).toBe("null");
    expect(canonicalJson(undefined)).toBe("null");
    expect(canonicalJson(Number.NaN)).toBe("null");
    expect(canonicalJson(Number.POSITIVE_INFINITY)).toBe("null");
  });

  it("escapes strings the same way JSON.stringify does", () => {
    expect(canonicalJson('a"b\nc')).toBe('"a\\"b\\nc"');
  });
});

describe("hashJson", () => {
  it("returns identical hashes for structurally equal objects", () => {
    const a = { tools: [{ name: "x", desc: "y" }], v: 1 };
    const b = { v: 1, tools: [{ desc: "y", name: "x" }] };
    expect(hashJson(a)).toBe(hashJson(b));
  });

  it("returns different hashes for different content", () => {
    expect(hashJson({ a: 1 })).not.toBe(hashJson({ a: 2 }));
  });
});
