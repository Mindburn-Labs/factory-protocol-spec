// Real external-trial exec/v1 worker (zero Factory SDK imported).
// Talks over HTTP JSON-RPC to the Host MCP Policy Proxy, which forwards `read`
// calls to the real downstream MCP server and intercepts `write` calls for Shadow Mode / approval!

const env = globalThis.process.env;
const inputs = JSON.parse(env.FACTORY_INPUTS_JSON || '{}');
const headers = {
  'content-type': 'application/json',
  authorization: `Bearer ${env.FACTORY_PROXY_TOKEN}`
};

async function mcpCall(name, args, meta = {}) {
  const res = await fetch(env.FACTORY_MCP_PROXY_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: Math.floor(Math.random() * 100000),
      method: 'tools/call',
      params: { name, arguments: args, _meta: meta }
    })
  });
  const body = await res.json();
  if (body.error) throw new Error(body.error.message);
  return body.result;
}

const listed = await mcpCall('fs.list_files', { subdir: '.' });
const readRes = await mcpCall('fs.read_file', { path: inputs.source_file });
const sourceContent = readRes?.structuredContent?.content || readRes?.content?.[0]?.text || '';

const lines = sourceContent
  .split('\n')
  .map((l) => l.trim())
  .filter((l) => l.startsWith('- ') || l.startsWith('* '));

const draftContent = [
  `# Release ${inputs.version_tag}`,
  ``,
  `Generated from \`${inputs.source_file}\` via Factory Protocol Core v1.`,
  ``,
  `## Highlights`,
  ...(lines.length ? lines : ['- Maintenance release']),
  ``
].join('\n');

const writeRes = await mcpCall(
  'fs.write_file',
  { path: `RELEASE_${inputs.version_tag}.md`, content: draftContent },
  {
    target: `RELEASE_${inputs.version_tag}.md`,
    rationale: `Write reviewed release draft for ${inputs.version_tag} derived from ${inputs.source_file}`
  }
);

globalThis.process.stdout.write(
  JSON.stringify({
    files_seen: listed?.structuredContent?.files || [],
    draft_preview: draftContent,
    staged_write: writeRes
  })
);
