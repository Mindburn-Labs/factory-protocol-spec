import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

/**
 * REAL Layer A Wire Boundary:
 * Spins up an ephemeral loopback HTTP server exposing:
 *  - POST /mcp    -> JSON-RPC 2.0 MCP Policy Proxy (enforces RFC 0017 effect classes & Shadow Mode)
 *  - POST /egress -> RFC 0032 + Anti-SSRF Egress Proxy
 *
 * Executes ANY opaque Node child process (`exec/v1`) under Node 22's REAL Permission Model:
 *  - `--permission --allow-fs-read=<bundleRoot>` (blocks ALL reads outside bundleRoot like ~/.aws, ~/.ssh, /etc/passwd)
 *  - NO `--allow-fs-write` (blocks ALL filesystem writes)
 *  - NO `--allow-child-process`, NO `--allow-worker` (blocks shell spawning & worker escapes)
 *  - `--disallow-code-generation-from-strings` (blocks eval / new Function)
 *  - Stripped environment (ZERO host secrets inherited)
 *
 * Honest isolation disclosure: Node's permission model enforces FS/process/worker isolation,
 * NOT kernel-level network isolation (direct network blocking requires OpenSandbox / OCI --network=none).
 * The receipt records this exact isolation level transparently.
 */
export async function runSandboxedExecWithProxy({ bundle, proxy, inputs, timeoutMs = 10000 }) {
  const token = crypto.randomBytes(24).toString('hex');

  const server = http.createServer(async (req, res) => {
    const auth = req.headers.authorization || '';
    if (auth !== `Bearer ${token}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized proxy token' }));
      return;
    }

    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyText = Buffer.concat(chunks).toString('utf8');

    let body;
    try {
      body = bodyText ? JSON.parse(bodyText) : {};
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid JSON body' }));
      return;
    }

    if (req.method === 'POST' && req.url === '/mcp') {
      const { id = 1, method, params = {} } = body;
      if (method === 'tools/call') {
        try {
          const outcome = await proxy.callTool(params.name, params.arguments || {}, {
            target: params._meta?.target || '',
            rationale: params._meta?.rationale || 'Subprocess MCP call',
            stepId: 'exec_entrypoint'
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id,
              result: outcome.staged ? outcome.simulated_response : outcome.result
            })
          );
          return;
        } catch (err) {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32003, message: err.message } }));
          return;
        }
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported MCP method: ${method}` } }));
      return;
    }

    if (req.method === 'POST' && req.url === '/egress') {
      const outcome = await proxy.egressFetch(String(body.url || ''));
      res.writeHead(outcome.blocked ? 403 : 200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(outcome));
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const realRoot = fs.realpathSync(bundle.rootDir);
  const scriptRel = bundle.manifest.entrypoint.script.replace(/^\.\//, '');
  const scriptPath = path.join(realRoot, scriptRel);

  const cleanEnv = {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    FACTORY_MCP_PROXY_URL: `${baseUrl}/mcp`,
    FACTORY_EGRESS_PROXY_URL: `${baseUrl}/egress`,
    FACTORY_PROXY_TOKEN: token,
    FACTORY_INPUTS_JSON: JSON.stringify(inputs || {})
  };

  const nodeArgs = [
    '--permission',
    `--allow-fs-read=${realRoot}`,
    '--disallow-code-generation-from-strings',
    scriptPath
  ];

  const isolation = {
    level: 'node_permission_fs',
    fs_read_scope: realRoot,
    fs_write_blocked: true,
    child_process_blocked: true,
    env_stripped: true,
    kernel_network_isolated: false,
    note: 'Kernel network egress isolation requires OpenSandbox / OCI --network=none in production.'
  };

  try {
    const output = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, nodeArgs, {
        cwd: realRoot,
        env: cleanEnv,
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => {
        stdout += d.toString('utf8');
      });
      child.stderr.on('data', (d) => {
        stderr += d.toString('utf8');
      });
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(Object.assign(new Error(`Sandboxed exec/v1 process timed out after ${timeoutMs}ms`), { failureLayer: 'runtime' }));
      }, timeoutMs);

      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0) {
          reject(Object.assign(new Error(`Sandboxed exec/v1 exited with code ${code}: ${stderr.trim()}`), { failureLayer: 'factory_logic' }));
          return;
        }
        try {
          resolve(JSON.parse(stdout.trim() || '{}'));
        } catch (err) {
          reject(Object.assign(new Error(`Sandboxed exec/v1 stdout must be JSON: ${err.message}`), { failureLayer: 'factory_logic' }));
        }
      });
    });
    return { output, isolation };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}
