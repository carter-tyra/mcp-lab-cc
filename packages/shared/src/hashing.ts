import { createHash } from "node:crypto";

/**
 * SHA-256 hex digest of a UTF-8 string.
 *
 * Used for tool description and schema fingerprinting in the Guardian.
 * SHA-256 is appropriate here: we need collision resistance for
 * tamper-evidence, not cryptographic secrecy.
 */
export function sha256(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/**
 * Stable canonical JSON serialization.
 *
 * `JSON.stringify` does not guarantee key order, which means equivalent
 * schemas can produce different hashes across runs or platforms. This
 * function recursively sorts object keys so that two structurally
 * identical objects always produce identical strings.
 *
 * Note: this is *not* RFC 8785 (JCS) — for our purposes (stable hashes
 * within a single trust boundary) the sorted-key approach is enough.
 * For interoperability with external systems, swap in a JCS library.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (value === undefined) return "null"; // JSON.stringify omits, but we want stable
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const pairs = keys.map(
      (k) => JSON.stringify(k) + ":" + canonicalJson(obj[k]),
    );
    return "{" + pairs.join(",") + "}";
  }
  // Functions, symbols, bigints, etc.
  return "null";
}

/**
 * Compute a stable SHA-256 hash of any JSON-serializable value.
 */
export function hashJson(value: unknown): string {
  return sha256(canonicalJson(value));
}
