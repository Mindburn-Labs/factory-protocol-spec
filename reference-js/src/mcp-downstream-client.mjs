import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { canonicalJson, sha256Prefixed } from './bundle.mjs';

/**
 * Maps standard MCP Tool Annotations (readOnlyHint, destructiveHint, openWorldHint)
 * onto RFC 0017 ordered effect classes (read < write < external < irreversible).
 * Conservative default: unannotated tools default to `write` (never `read`).
 */
export function inferEffectClassFromAnnotations(toolDef) {
  const ann = toolDef?.annotations || {};
  if (ann.destructiveHint === true) return 'irreversible';
  if (ann.readOnlyHint === true) return 'read';
  if (ann.openWorldHint === true) return 'external';
  return 'write';
}

export function computeToolDefinitionDigest(toolDef) {
  return sha256Prefixed(
    canonicalJson({
      name: toolDef.name,
      title: toolDef.title || '',
      description: toolDef.description || '',
      inputSchema: toolDef.inputSchema || {},
      outputSchema: toolDef.outputSchema || {},
      annotations: toolDef.annotations || {}
    })
  );
}

/**
 * Real Downstream MCP Client (supports stdio MCP servers and Streamable HTTP MCP servers).
 * Performs genuine MCP initialize -> tools/list -> tool schema digest pinning (RFC 0017) -> tools/call.
 */
export class McpDownstreamClient {
  constructor({ sourceName, transport = 'stdio', command, args = [], env = {}, url, headers = {} }) {
    this.sourceName = sourceName;
    this.transport = transport;
    this.command = command;
    this.args = args;
    this.env = env;
    this.url = url;
    this.headers = headers;
    this.sessionId = null;

    this.child = null;
    this.rl = null;
    this.stderrBuf = '';
    this.reqId = 0;
    this.pending = new Map();
    this.pinnedTools = new Map(); // toolName -> { def, effect, digest }
  }

  _rejectAllPending(err) {
    for (const [, entry] of this.pending.entries()) {
      entry.reject(err);
    }
    this.pending.clear();
  }

  async connect() {
    if (this.transport === 'stdio') {
      this.child = spawn(this.command, this.args, {
        env: { ...process.env, ...this.env },
        stdio: ['pipe', 'pipe', 'pipe']
      });
      this.child.stderr.on('data', (chunk) => {
        this.stderrBuf += chunk.toString('utf8');
      });
      this.child.on('error', (err) => {
        this._rejectAllPending(new Error(`Failed to spawn MCP server "${this.sourceName}": ${err.message}`));
      });
      this.child.on('exit', (code, signal) => {
        if (this.pending.size > 0) {
          const detail = this.stderrBuf.trim() ? ` (${this.stderrBuf.trim()})` : '';
          this._rejectAllPending(
            new Error(`MCP server "${this.sourceName}" exited unexpectedly (code=${code}, signal=${signal})${detail}`)
          );
        }
      });
      this.rl = readline.createInterface({ input: this.child.stdout, crlfDelay: Infinity });
      this.rl.on('line', (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        let msg;
        try {
          msg = JSON.parse(trimmed);
        } catch {
          return;
        }
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(`MCP server "${this.sourceName}" error: ${msg.error.message}`));
          else entry.resolve(msg.result);
        }
      });
    }

    await this.rpc('initialize', {
      protocolVersion: '2026-07-28',
      clientInfo: { name: 'factory-protocol-host-proxy', version: '0.1.0' },
      capabilities: {}
    });
    await this.notify('notifications/initialized', {});
    await this.pinTools();
    return this.pinnedTools;
  }

  async pinTools() {
    const listed = await this.rpc('tools/list', {});
    this.pinnedTools.clear();
    for (const toolDef of listed?.tools || []) {
      const digest = computeToolDefinitionDigest(toolDef);
      const effect = inferEffectClassFromAnnotations(toolDef);
      this.pinnedTools.set(toolDef.name, { def: toolDef, effect, digest });
    }
    return this.pinnedTools;
  }

  /**
   * Re-fetches tools/list to verify the tool's definition digest has not mutated
   * mid-run (RFC 0017 rug-pull defense), then invokes real `tools/call`.
   */
  async callToolVerified(toolName, args) {
    const pinned = this.pinnedTools.get(toolName);
    if (!pinned) {
      throw new Error(`Downstream MCP source "${this.sourceName}" has no pinned tool "${toolName}".`);
    }
    const freshList = await this.rpc('tools/list', {});
    const freshDef = (freshList?.tools || []).find((t) => t.name === toolName);
    if (!freshDef) {
      throw new Error(`RFC 0017 violation: tool "${toolName}" disappeared from source "${this.sourceName}" mid-run.`);
    }
    const freshDigest = computeToolDefinitionDigest(freshDef);
    if (freshDigest !== pinned.digest) {
      throw new Error(
        `RFC 0017 rug-pull protection: tool "${toolName}" definition changed mid-run (${pinned.digest} -> ${freshDigest}).`
      );
    }

    return this.rpc('tools/call', { name: toolName, arguments: args });
  }

  async notify(method, params) {
    const frame = JSON.stringify({ jsonrpc: '2.0', method, params });
    if (this.transport === 'stdio') {
      this.child.stdin.write(`${frame}\n`);
    } else {
      const headers = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': '2026-07-28',
        ...(this.sessionId ? { 'MCP-Session-Id': this.sessionId } : {}),
        ...this.headers
      };
      await fetch(this.url, { method: 'POST', headers, body: frame }).catch(() => {});
    }
  }

  _parseSseJsonRpc(sseText, targetId) {
    let lastMsg = null;
    for (const block of String(sseText || '').split(/\r?\n\r?\n/)) {
      const dataLines = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim());
      if (!dataLines.length) continue;
      try {
        const msg = JSON.parse(dataLines.join('\n'));
        lastMsg = msg;
        if (msg.id === targetId) return msg;
      } catch {
        // ignore non-JSON SSE lines
      }
    }
    if (lastMsg) return lastMsg;
    throw new Error(`MCP HTTP "${this.sourceName}" returned SSE stream without a JSON-RPC payload.`);
  }

  rpc(method, params = {}, timeoutMs = 10000) {
    const id = ++this.reqId;
    const frame = JSON.stringify({ jsonrpc: '2.0', id, method, params });

    if (this.transport === 'http') {
      const headers = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': '2026-07-28',
        ...(this.sessionId ? { 'MCP-Session-Id': this.sessionId } : {}),
        ...this.headers
      };
      return fetch(this.url, {
        method: 'POST',
        headers,
        body: frame,
        signal: AbortSignal.timeout(timeoutMs)
      })
        .then(async (r) => {
          const sid = r.headers.get('mcp-session-id');
          if (sid) this.sessionId = sid;
          if (!r.ok) {
            const text = await r.text().catch(() => '');
            throw new Error(`MCP HTTP "${this.sourceName}" HTTP ${r.status}: ${text.slice(0, 200)}`);
          }
          const ctype = (r.headers.get('content-type') || '').toLowerCase();
          if (ctype.includes('text/event-stream')) {
            return this._parseSseJsonRpc(await r.text(), id);
          }
          return r.json();
        })
        .then((msg) => {
          if (msg.error) throw new Error(`MCP HTTP "${this.sourceName}" error: ${msg.error.message}`);
          return msg.result;
        });
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP stdio timeout (${timeoutMs}ms) calling ${method} on "${this.sourceName}"`));
      }, timeoutMs);
      timer.unref();
      this.pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        }
      });
      this.child.stdin.write(`${frame}\n`);
    });
  }

  /**
   * Builds a runner profile source block + live tool dispatch handlers ready to plug
   * directly into Factory Protocol Core v1 `checkFactory`, `runFactory`, and `resumeCheckpoint`.
   */
  toHostBinding() {
    const sourceProfile = {};
    const toolHandlers = {};
    for (const [toolName, meta] of this.pinnedTools.entries()) {
      sourceProfile[toolName] = { effect: meta.effect, digest: meta.digest };
      toolHandlers[toolName] = async (payload) => this.callToolVerified(toolName, payload);
    }
    return { sourceName: this.sourceName, sourceProfile, toolHandlers };
  }

  async close() {
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    if (this.child) {
      try {
        this.child.stdin?.end();
      } catch {
        // ignore
      }
      this.child.kill();
      this.child = null;
    }
  }
}
