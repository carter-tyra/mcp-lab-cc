import { appendFile, mkdir, readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname } from "node:path";

/**
 * Hash-chained append-only audit log.
 *
 * Each record's hash is computed over (prevHash || canonical(record)),
 * so any modification of a historical record invalidates every hash
 * that follows. A periodic verifier job walks the chain to detect
 * tampering. For a regulated firm (the JD names financial services),
 * this is the kind of integrity property auditors look for.
 *
 * For real production: ship records to an append-only store (AWS QLDB,
 * a Postgres table with a write-only DB role, or an S3 object-lock
 * bucket). The local JSONL file is fine for the lab.
 */
export interface AuditRecord {
  ts: string; // ISO 8601 timestamp
  kind: string; // e.g. "tool_call", "guardian_finding", "fingerprint_baseline"
  payload: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

const GENESIS = "0".repeat(64);
const HASH_PATTERN = /^[a-f0-9]{64}$/i;

export interface AuditVerificationResult {
  ok: boolean;
  records: number;
  lastHash: string;
  errors: AuditVerificationError[];
}

export interface AuditVerificationError {
  line: number;
  message: string;
}

function canonical(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map(canonical).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return (
    "{" +
    keys.map((k) => JSON.stringify(k) + ":" + canonical(obj[k])).join(",") +
    "}"
  );
}

function chainHash(prevHash: string, record: Omit<AuditRecord, "hash">): string {
  const h = createHash("sha256");
  h.update(prevHash, "utf8");
  h.update(canonical(record), "utf8");
  return h.digest("hex");
}

export class AuditLog {
  private prevHash = GENESIS;
  private initialized = false;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(private readonly path: string) {}

  /**
   * Append a record. Returns the resulting hash. Writes are serialized
   * via an internal queue so concurrent callers cannot interleave and
   * break the chain.
   */
  append(kind: string, payload: Record<string, unknown>): Promise<string> {
    const enqueue = async (): Promise<string> => {
      await this.ensureInitialized();
      const partial = {
        ts: new Date().toISOString(),
        kind,
        payload,
        prevHash: this.prevHash,
      };
      const hash = chainHash(this.prevHash, partial);
      const record: AuditRecord = { ...partial, hash };
      await mkdir(dirname(this.path), { recursive: true });
      await appendFile(this.path, JSON.stringify(record) + "\n", "utf8");
      this.prevHash = hash;
      return hash;
    };
    // Chain on the existing queue; capture the resulting hash promise.
    const next = this.writeQueue.then(enqueue);
    // Keep the queue alive even on errors so the next call still runs.
    this.writeQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async ensureInitialized(): Promise<void> {
    if (this.initialized) return;
    try {
      const content = await readFile(this.path, "utf8");
      const lastLine = content
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean)
        .at(-1);
      if (lastLine) {
        const lastRecord = JSON.parse(lastLine) as Partial<AuditRecord>;
        if (typeof lastRecord.hash !== "string" || !HASH_PATTERN.test(lastRecord.hash)) {
          throw new Error("last audit record has an invalid hash");
        }
        this.prevHash = lastRecord.hash;
      }
    } catch (err) {
      const code =
        err && typeof err === "object" && "code" in err
          ? (err as { code?: unknown }).code
          : undefined;
      if (code !== "ENOENT") throw err;
    }
    this.initialized = true;
  }
}

export async function verifyAuditLog(
  path: string,
): Promise<AuditVerificationResult> {
  let content: string;
  try {
    content = await readFile(path, "utf8");
  } catch (err) {
    if (getErrorCode(err) === "ENOENT") {
      return {
        ok: false,
        records: 0,
        lastHash: GENESIS,
        errors: [{ line: 0, message: `audit log not found: ${path}` }],
      };
    }
    throw err;
  }

  const errors: AuditVerificationError[] = [];
  let prevHash = GENESIS;
  let records = 0;

  const lines = content.split("\n");
  for (const [index, rawLine] of lines.entries()) {
    const lineNumber = index + 1;
    const line = rawLine.trim();
    if (!line) continue;

    let record: unknown;
    try {
      record = JSON.parse(line);
    } catch (err) {
      errors.push({
        line: lineNumber,
        message: `invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }

    if (!isAuditRecord(record)) {
      errors.push({ line: lineNumber, message: "record does not match audit schema" });
      continue;
    }

    if (record.prevHash !== prevHash) {
      errors.push({
        line: lineNumber,
        message: `prevHash mismatch: expected ${prevHash}, observed ${record.prevHash}`,
      });
    }

    const partial: Omit<AuditRecord, "hash"> = {
      ts: record.ts,
      kind: record.kind,
      payload: record.payload,
      prevHash: record.prevHash,
    };
    const expectedHash = chainHash(record.prevHash, partial);
    if (record.hash !== expectedHash) {
      errors.push({
        line: lineNumber,
        message: `hash mismatch: expected ${expectedHash}, observed ${record.hash}`,
      });
    }

    prevHash = record.hash;
    records += 1;
  }

  return {
    ok: errors.length === 0,
    records,
    lastHash: prevHash,
    errors,
  };
}

function isAuditRecord(value: unknown): value is AuditRecord {
  if (value === null || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.ts === "string" &&
    typeof record.kind === "string" &&
    isPlainRecord(record.payload) &&
    typeof record.prevHash === "string" &&
    HASH_PATTERN.test(record.prevHash) &&
    typeof record.hash === "string" &&
    HASH_PATTERN.test(record.hash)
  );
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function getErrorCode(err: unknown): unknown {
  return err && typeof err === "object" && "code" in err
    ? (err as { code?: unknown }).code
    : undefined;
}

/**
 * Lightweight console logger with a stable shape. We deliberately
 * write to stderr because MCP stdio transport uses stdout for JSON-RPC
 * — any stray stdout write corrupts the protocol stream.
 */
export const log = {
  info: (msg: string, ctx: Record<string, unknown> = {}): void => {
    process.stderr.write(
      JSON.stringify({ level: "info", msg, ts: new Date().toISOString(), ...ctx }) + "\n",
    );
  },
  warn: (msg: string, ctx: Record<string, unknown> = {}): void => {
    process.stderr.write(
      JSON.stringify({ level: "warn", msg, ts: new Date().toISOString(), ...ctx }) + "\n",
    );
  },
  error: (msg: string, ctx: Record<string, unknown> = {}): void => {
    process.stderr.write(
      JSON.stringify({ level: "error", msg, ts: new Date().toISOString(), ...ctx }) + "\n",
    );
  },
};
