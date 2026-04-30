import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { UpstreamConfig } from "@mcp-lab/shared";
import { log } from "@mcp-lab/shared";
import type { Stream } from "node:stream";

interface UpstreamConnection {
  config: UpstreamConfig;
  client: Client;
  stderr: string;
}

/**
 * Holds and manages connections to upstream MCP servers.
 *
 * Each upstream is a separate stdio child process. The Guardian
 * speaks to it via @modelcontextprotocol/sdk's Client class.
 */
export class UpstreamRegistry {
  private readonly connections = new Map<string, UpstreamConnection>();
  private readonly reconnecting = new Map<string, Promise<void>>();

  async connectAll(upstreams: readonly UpstreamConfig[]): Promise<void> {
    for (const upstream of upstreams) {
      await this.connect(upstream);
    }
  }

  async connect(upstream: UpstreamConfig): Promise<void> {
    if (this.connections.has(upstream.name)) {
      throw new Error(`upstream ${upstream.name} already connected`);
    }

    const transport = new StdioClientTransport({
      command: upstream.command,
      args: [...upstream.args],
      ...(upstream.env !== undefined ? { env: upstream.env } : {}),
      stderr: "pipe",
    });
    let stderr = "";

    const client = new Client(
      { name: `guardian-of-${upstream.name}`, version: "0.1.0" },
      { capabilities: {} },
    );

    const stderrStream = transport.stderr;
    if (isReadableStream(stderrStream)) {
      stderrStream.on("data", (chunk: Buffer | string) => {
        const text = chunk.toString();
        stderr += text;
        process.stderr.write(text);
      });
    }

    await client.connect(transport);
    this.connections.set(upstream.name, {
      config: upstream,
      client,
      get stderr() {
        return stderr;
      },
    });
    log.info("upstream connected", { upstream: upstream.name });
  }

  get(upstreamName: string): UpstreamConnection {
    const conn = this.connections.get(upstreamName);
    if (!conn) {
      throw new Error(`upstream not found: ${upstreamName}`);
    }
    return conn;
  }

  reconnect(upstreamName: string): Promise<void> {
    const existing = this.connections.get(upstreamName);
    if (!existing) {
      return Promise.resolve();
    }

    const pending = this.reconnecting.get(upstreamName);
    if (pending) return pending;

    const { client, config } = existing;
    this.connections.delete(upstreamName);

    const reconnect = (async (): Promise<void> => {
      try {
        await client.close();
      } catch (err) {
        log.warn("upstream close before reconnect error", {
          upstream: config.name,
          error: err instanceof Error ? err.message : String(err),
        });
      }

      await this.connect(config);
      log.warn("upstream reconnected after timeout", { upstream: config.name });
    })();

    this.reconnecting.set(upstreamName, reconnect);
    reconnect.then(
      () => {
        this.reconnecting.delete(upstreamName);
      },
      () => {
        this.reconnecting.delete(upstreamName);
      },
    );

    return reconnect;
  }

  list(): UpstreamConnection[] {
    return Array.from(this.connections.values());
  }

  stderrByUpstream(): Record<string, string> {
    return Object.fromEntries(
      Array.from(this.connections.entries()).map(([name, conn]) => [
        name,
        conn.stderr,
      ]),
    );
  }

  async closeAll(): Promise<void> {
    await Promise.allSettled(this.reconnecting.values());
    for (const { client, config } of this.connections.values()) {
      try {
        await client.close();
      } catch (err) {
        log.warn("upstream close error", {
          upstream: config.name,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    this.connections.clear();
  }
}

function isReadableStream(stream: Stream | null): stream is Stream & {
  on(event: "data", listener: (chunk: Buffer | string) => void): Stream;
} {
  return stream !== null && typeof stream === "object" && "on" in stream;
}
