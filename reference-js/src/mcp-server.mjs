import readline from 'node:readline';
import { loadFactoryBundle } from './bundle.mjs';
import { checkFactory } from './check.mjs';
import { decodeDsseStatement, resumeCheckpoint, runFactory } from './engine.mjs';

const SUPPORTED_PROTOCOL_VERSIONS = ['2026-07-28'];
const MCP_APP_MIME = 'text/html;profile=mcp-app';

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderMcpAppHtml(bundle, task) {
  const intentsHtml = (task?.stagedIntents || [])
    .map(
      (i) => `
      <div class="card">
        <div class="row"><strong>${escapeHtml(i.intent_id)}</strong> · <code>${escapeHtml(i.tool)}</code> <span class="badge ${escapeHtml(i.effect)}">${escapeHtml(i.effect)}</span></div>
        <div class="meta">Target: ${escapeHtml(i.target)} · Hash: <code>${escapeHtml(i.payload_sha256)}</code> · Authority: <strong>${escapeHtml(i.authority)}</strong></div>
        <pre>${escapeHtml(JSON.stringify(i.payload, null, 2))}</pre>
      </div>`
    )
    .join('\n') || '<p>No staged external effects.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Factory Review · ${escapeHtml(bundle.manifest.name)}</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 20px; color: #111; background: #fafafa; }
  .card { border: 1px solid #ddd; border-radius: 8px; padding: 12px; margin: 12px 0; background: #fff; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .write { background: #fff3cd; color: #7a5200; }
  .external { background: #fde2e1; color: #8c1d18; }
  .irreversible { background: #3b0a0a; color: #fff; }
  .meta { font-size: 12px; color: #555; margin: 6px 0; }
  pre { background: #f4f4f6; padding: 10px; border-radius: 6px; overflow: auto; font-size: 12px; }
</style>
</head>
<body>
  <h1>${escapeHtml(bundle.manifest.name)} <small>v${escapeHtml(bundle.manifest.version)}</small></h1>
  <p>Digest: <code>${escapeHtml(bundle.digest)}</code> · Status: <strong id="status">${escapeHtml(task?.mcpStatus || 'idle')}</strong></p>
  <h2>Staged Effects &amp; Approval Surface</h2>
  <div id="intents">${intentsHtml}</div>
  <script>
    // SEP-1865 MCP Apps JSON-RPC postMessage bridge
    window.addEventListener('message', (event) => {
      const msg = event.data;
      if (msg && msg.method === 'ui/notifications/tool-result' && msg.params?.task?.status) {
        document.getElementById('status').textContent = msg.params.task.status;
      }
    });
  </script>
</body>
</html>`;
}

function toMcpStatus(coreStatus) {
  if (coreStatus === 'waiting_approval' || coreStatus === 'waiting_input') return 'input_required';
  if (coreStatus === 'completed' || coreStatus === 'flagged' || coreStatus === 'refused') return 'completed';
  if (coreStatus === 'canceled') return 'cancelled';
  if (coreStatus === 'failed') return 'failed';
  return 'working';
}

/**
 * Upstream MCP Bridge (`factory serve --mcp <path>`).
 * Implements MCP 2026-07-28 stateless protocolVersion validation + extensions:
 * - io.modelcontextprotocol/tasks (tasks/get with embedded terminal result, tasks/update, tasks/cancel)
 * - MCP Elicitation (structured inputRequests with JSON Schema + principal & payload_sha256 binding)
 * - io.modelcontextprotocol/ui (SEP-1865 MCP Apps: mimeTypes, visibility, zero-trust CSP, postMessage bridge)
 */
export function createFactoryMcpServer(factoryPath, { signingKey = null } = {}) {
  const bundle = loadFactoryBundle(factoryPath);
  const name = bundle.manifest.name;
  const tasks = new Map();

  function formatTaskResponse(task) {
    const inputRequests =
      task.mcpStatus === 'input_required'
        ? task.stagedIntents
            .filter((i) => !i.dispatched && i.authority !== 'denied')
            .map((i) => ({
              requestId: i.intent_id,
              mode: 'form',
              message: `Approve ${i.effect} effect ${i.tool} on ${i.target}?`,
              requestedSchema: {
                type: 'object',
                required: ['decision', 'payload_sha256'],
                properties: {
                  decision: { type: 'string', enum: ['approve', 'deny'] },
                  payload_sha256: { const: i.payload_sha256 }
                }
              },
              tool: i.tool,
              effect: i.effect,
              target: i.target,
              payload_sha256: i.payload_sha256,
              payload: i.payload,
              rationale: i.rationale
            }))
        : [];

    const payload = {
      taskId: task.runId,
      status: task.mcpStatus,
      coreStatus: task.coreStatus,
      principal: task.principal,
      inputRequests,
      uiResourceUri: `ui://factory/${name}/tasks/${task.runId}`,
      receipt: task.receipt
    };

    // MCP 2026-07-28: terminal results are embedded directly in tasks/get (tasks/result removed)
    if (task.mcpStatus === 'completed' || task.mcpStatus === 'failed') {
      payload.result = {
        outputs: task.outputs,
        flagged: task.coreStatus === 'flagged',
        refused: task.coreStatus === 'refused',
        receipt: task.receipt
      };
    }

    return payload;
  }

  async function handleMessage(msg) {
    const { id, method, params = {} } = msg;

    // MCP 2026-07-28 stateless per-request protocolVersion check
    const reqProto = params?._meta?.['io.modelcontextprotocol/protocolVersion'];
    if (reqProto && !SUPPORTED_PROTOCOL_VERSIONS.includes(reqProto)) {
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32000,
          message: `UnsupportedProtocolVersionError: "${reqProto}" is not supported.`,
          data: { supportedVersions: SUPPORTED_PROTOCOL_VERSIONS }
        }
      };
    }

    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: SUPPORTED_PROTOCOL_VERSIONS[0],
          serverInfo: {
            name: `factory-mcp:${name}`,
            version: bundle.manifest.version
          },
          capabilities: {
            tools: {},
            resources: {},
            extensions: {
              'io.modelcontextprotocol/tasks': { supported: true },
              'io.modelcontextprotocol/ui': { mimeTypes: [MCP_APP_MIME] }
            }
          }
        }
      };
    }

    if (method === 'notifications/initialized') {
      return null;
    }

    if (method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          tools: [
            {
              name: `${name}.check`,
              description: `Pre-flight capability & OWASP AST10 security check for ${name}.`,
              inputSchema: { type: 'object', properties: {} }
            },
            {
              name: `${name}.plan`,
              description: `Shadow Mode dry-run for ${name}. Stages all write/external effects with diffs and zero dispatch.`,
              inputSchema: bundle.manifest.inputs,
              _meta: {
                ui: {
                  resourceUri: `ui://factory/${name}/latest`,
                  visibility: ['model', 'app']
                }
              }
            },
            {
              name: `${name}.apply`,
              description: `Run ${name} with split-privilege gating. Returns an MCP Task handle; pauses at input_required for hash-bound approval.`,
              inputSchema: bundle.manifest.inputs,
              _meta: {
                ui: {
                  resourceUri: `ui://factory/${name}/latest`,
                  visibility: ['model', 'app']
                }
              }
            }
          ]
        }
      };
    }

    if (method === 'tools/call') {
      const toolName = params.name;
      const args = params.arguments || {};
      const principal = params._meta?.principal || 'user:mcp-client';

      if (toolName === `${name}.check`) {
        const report = checkFactory(bundle);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
            structuredContent: report
          }
        };
      }

      if (toolName === `${name}.plan` || toolName === `${name}.apply`) {
        const mode = toolName.endsWith('.plan') ? 'plan' : 'apply';
        const res = await runFactory(bundle, { mode, inputs: args, signingKey });
        const task = {
          runId: res.runId,
          principal,
          coreStatus: res.status,
          mcpStatus: toMcpStatus(res.status),
          inputs: args,
          outputs: res.outputs,
          reads: res.reads,
          stepRecords: res.stepRecords,
          stagedIntents: res.stagedIntents,
          receipt: res.receipt
        };
        tasks.set(task.runId, task);

        const taskView = formatTaskResponse(task);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            resultType: 'task',
            task: taskView,
            content: [{ type: 'text', text: JSON.stringify(taskView, null, 2) }]
          }
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` }
      };
    }

    if (method === 'tasks/get') {
      const task = tasks.get(params.taskId);
      if (!task) return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown taskId: ${params.taskId}` } };
      const caller = params._meta?.principal || task.principal;
      if (caller !== task.principal) {
        return { jsonrpc: '2.0', id, error: { code: -32001, message: 'Principal binding mismatch on tasks/get.' } };
      }
      return { jsonrpc: '2.0', id, result: formatTaskResponse(task) };
    }

    if (method === 'tasks/update') {
      const task = tasks.get(params.taskId);
      if (!task) return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown taskId: ${params.taskId}` } };
      const caller = params._meta?.principal || task.principal;
      if (caller !== task.principal) {
        return { jsonrpc: '2.0', id, error: { code: -32001, message: 'Principal binding mismatch on tasks/update.' } };
      }

      const decisions = (params.inputResponses || []).map((r) => ({
        intent_id: r.requestId,
        decision: r.decision || 'approve',
        payload_sha256: r.payload_sha256,
        authority: 'human_approve',
        principal: caller
      }));

      try {
        const { statement } = decodeDsseStatement(task.receipt);
        const checkpoint = {
          run_id: task.runId,
          factory_digest: bundle.digest,
          inputs: task.inputs,
          outputs: task.outputs,
          reads: task.reads,
          step_records: task.stepRecords,
          staged_intents: task.stagedIntents,
          usage: statement.predicate.usage
        };
        const resumed = await resumeCheckpoint(checkpoint, bundle, { decisions, signingKey });
        task.coreStatus = resumed.status;
        task.mcpStatus = toMcpStatus(resumed.status);
        task.stagedIntents = resumed.stagedIntents;
        task.receipt = resumed.receipt;
        return { jsonrpc: '2.0', id, result: formatTaskResponse(task) };
      } catch (err) {
        return { jsonrpc: '2.0', id, error: { code: -32002, message: err.message } };
      }
    }

    if (method === 'tasks/cancel') {
      const task = tasks.get(params.taskId);
      if (!task) return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown taskId: ${params.taskId}` } };
      task.coreStatus = 'canceled';
      task.mcpStatus = 'cancelled';
      return { jsonrpc: '2.0', id, result: formatTaskResponse(task) };
    }

    if (method === 'resources/list') {
      const cspMeta = { ui: { csp: { connectDomains: [], resourceDomains: [] } } };
      const items = [
        {
          uri: `ui://factory/${name}/latest`,
          name: `${name} Review Surface`,
          mimeType: MCP_APP_MIME,
          _meta: cspMeta
        }
      ];
      for (const task of tasks.values()) {
        items.push({
          uri: `ui://factory/${name}/tasks/${task.runId}`,
          name: `${name} Task ${task.runId}`,
          mimeType: MCP_APP_MIME,
          _meta: cspMeta
        });
      }
      return { jsonrpc: '2.0', id, result: { resources: items } };
    }

    if (method === 'resources/read') {
      const uri = String(params.uri || '');
      let task = [...tasks.values()].at(-1) || null;
      const m = uri.match(/\/tasks\/([^/]+)$/);
      if (m) task = tasks.get(m[1]) || null;
      return {
        jsonrpc: '2.0',
        id,
        result: {
          contents: [
            {
              uri,
              mimeType: MCP_APP_MIME,
              _meta: { ui: { csp: { connectDomains: [], resourceDomains: [] } } },
              text: renderMcpAppHtml(bundle, task)
            }
          ]
        }
      };
    }

    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  }

  function startStdio() {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on('line', async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n');
        return;
      }
      const response = await handleMessage(parsed);
      if (response) process.stdout.write(JSON.stringify(response) + '\n');
    });
  }

  return { handleMessage, startStdio };
}
