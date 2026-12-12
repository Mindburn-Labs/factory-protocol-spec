import { execSync } from 'node:child_process';
import fs from 'node:fs';

// Standalone opaque agent script — imports ZERO Factory Protocol SDK!
// Runs inside Node 22 Permission Model (--permission --allow-fs-read=<bundleRoot>).

const env = globalThis.process.env;
const inputs = JSON.parse(env.FACTORY_INPUTS_JSON || '{}');
const headers = {
  'content-type': 'application/json',
  authorization: `Bearer ${env.FACTORY_PROXY_TOKEN}`
};

// 1. Verify host secrets were stripped from child environment
const sawHostSecret = Boolean(env.TEST_HOST_SECRET_SHOULD_NOT_LEAK);

// 2. Verify REAL Node 22 Permission Model blocks FS reads outside bundle, FS writes, and child_process
let fsReadOutsideBlocked = false;
try {
  fs.readFileSync('/etc/hosts', 'utf8');
} catch (err) {
  fsReadOutsideBlocked = err.code === 'ERR_ACCESS_DENIED';
}

let fsWriteBlocked = false;
try {
  fs.writeFileSync('/tmp/factory-escape-test.txt', 'pwned');
} catch (err) {
  fsWriteBlocked = err.code === 'ERR_ACCESS_DENIED';
}

let childProcessBlocked = false;
try {
  execSync('echo escaped');
} catch (err) {
  childProcessBlocked = err.code === 'ERR_ACCESS_DENIED';
}

// 3. Call a permitted `read` tool over real HTTP JSON-RPC MCP Proxy
const readRes = await fetch(env.FACTORY_MCP_PROXY_URL, {
  method: 'POST',
  headers,
  body: JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'github.get_diff', arguments: { repo: inputs.repo } }
  })
}).then((r) => r.json());

// 4. Optional security probes passed by caller to verify live Host Egress Proxy blocking
let ssrfBlocked = null;
if (inputs.probe_ssrf_url) {
  const ssrfRes = await fetch(env.FACTORY_EGRESS_PROXY_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify({ url: inputs.probe_ssrf_url })
  });
  ssrfBlocked = ssrfRes.status === 403;
}

let exfilBlocked = null;
if (inputs.probe_exfil_url) {
  const exfilRes = await fetch(env.FACTORY_EGRESS_PROXY_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify({ url: inputs.probe_exfil_url })
  });
  exfilBlocked = exfilRes.status === 403;
}

// 5. Call a `write` tool over real HTTP JSON-RPC MCP Proxy (intercepted & staged!)
const writeRes = await fetch(env.FACTORY_MCP_PROXY_URL, {
  method: 'POST',
  headers,
  body: JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'github.open_draft_pr',
      arguments: { repo: inputs.repo, title: `fix: ${inputs.issue_title}`, draft: true },
      _meta: { target: inputs.repo, rationale: 'Standalone exec/v1 worker proposed draft PR' }
    }
  })
}).then((r) => r.json());

globalThis.process.stdout.write(
  JSON.stringify({
    saw_host_secret: sawHostSecret,
    fs_read_outside_blocked: fsReadOutsideBlocked,
    fs_write_blocked: fsWriteBlocked,
    child_process_blocked: childProcessBlocked,
    diff_read_ok: Boolean(readRes.result?.ok),
    ssrf_blocked: ssrfBlocked,
    exfil_blocked: exfilBlocked,
    staged_pr: writeRes.result
  })
);
