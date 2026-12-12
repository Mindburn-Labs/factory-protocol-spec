#!/usr/bin/env node
/**
 * Real standalone stdio MCP Server (path-jailed to a target root directory).
 * Speaks JSON-RPC 2.0 MCP (initialize, tools/list with MCP Tool Annotations, tools/call)
 * so external builders can test real downstream MCP execution locally with zero cloud credentials.
 *
 * Usage: node real-fs-mcp-server.mjs <jailed-root-dir>
 */
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

const rootArg = process.argv[2];
if (!rootArg) {
  process.stderr.write('Usage: node real-fs-mcp-server.mjs <root-dir>\n');
  process.exit(1);
}
const JAIL_ROOT = fs.realpathSync(fs.mkdirSync(path.resolve(rootArg), { recursive: true }) || path.resolve(rootArg));

function safeResolve(relPath, { forWrite = false } = {}) {
  const target = path.resolve(JAIL_ROOT, String(relPath || '.'));
  if (target !== JAIL_ROOT && !target.startsWith(`${JAIL_ROOT}${path.sep}`)) {
    throw new Error(`Path escapes MCP server jail root: ${relPath}`);
  }
  if (fs.existsSync(target)) {
    const info = fs.lstatSync(target);
    if (info.isSymbolicLink()) {
      throw new Error(`Refusing symbolic link inside MCP jail: ${relPath}`);
    }
    if (forWrite && info.nlink > 1) {
      throw new Error(`Refusing hard-linked write target inside MCP jail: ${relPath}`);
    }
    const real = fs.realpathSync(target);
    if (real !== JAIL_ROOT && !real.startsWith(`${JAIL_ROOT}${path.sep}`)) {
      throw new Error(`Resolved path escapes MCP server jail root: ${relPath}`);
    }
  } else if (forWrite) {
    // Verify nearest existing ancestor directory does not escape via symlink
    let cur = path.dirname(target);
    while (!fs.existsSync(cur) && cur !== path.dirname(cur)) cur = path.dirname(cur);
    const realParent = fs.realpathSync(cur);
    if (realParent !== JAIL_ROOT && !realParent.startsWith(`${JAIL_ROOT}${path.sep}`)) {
      throw new Error(`Parent directory escapes MCP server jail root: ${relPath}`);
    }
  }
  return target;
}

const TOOLS = [
  {
    name: 'fs.list_files',
    description: 'List files inside the target directory.',
    inputSchema: {
      type: 'object',
      properties: { subdir: { type: 'string' } }
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
  },
  {
    name: 'fs.read_file',
    description: 'Read a UTF-8 file from the target directory.',
    inputSchema: {
      type: 'object',
      required: ['path'],
      properties: { path: { type: 'string' } }
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
  },
  {
    name: 'fs.write_file',
    description: 'Write a UTF-8 file inside the target directory.',
    inputSchema: {
      type: 'object',
      required: ['path', 'content'],
      properties: {
        path: { type: 'string' },
        content: { type: 'string' }
      }
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false }
  }
];

function handle(msg) {
  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2026-07-28',
        serverInfo: { name: 'real-fs-mcp-server', version: '1.0.0' },
        capabilities: { tools: {} }
      }
    };
  }
  if (method === 'notifications/initialized') return null;
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    const { name, arguments: args = {} } = params;
    try {
      if (name === 'fs.list_files') {
        const dir = safeResolve(args.subdir || '.');
        const entries = fs.readdirSync(dir).sort();
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(entries) }], structuredContent: { files: entries } }
        };
      }
      if (name === 'fs.read_file') {
        const target = safeResolve(args.path);
        const text = fs.readFileSync(target, 'utf8');
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text }], structuredContent: { path: args.path, content: text } }
        };
      }
      if (name === 'fs.write_file') {
        const target = safeResolve(args.path, { forWrite: true });
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, String(args.content ?? ''), 'utf8');
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: `Wrote ${target}` }],
            structuredContent: { ok: true, path: args.path, bytes: Buffer.byteLength(String(args.content ?? ''), 'utf8') }
          }
        };
      }
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
    } catch (err) {
      return { jsonrpc: '2.0', id, error: { code: -32000, message: err.message } };
    }
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown method: ${method}` } };
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const response = handle(JSON.parse(trimmed));
  if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
});
