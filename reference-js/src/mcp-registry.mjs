/**
 * Generates an Official MCP Registry `server.json` manifest (registry.modelcontextprotocol.io)
 * for any Factory Protocol Core v1 bundle so it is directly discoverable and installable
 * through MCP clients and registries.
 */
export function exportMcpRegistryServerJson(bundle, {
  namespace = 'io.github.example',
  packageIdentifier = 'factory-protocol-core',
  repositoryUrl = null
} = {}) {
  const m = bundle.manifest;
  const cleanNs = String(namespace).replace(/\/+$/, '');
  const server = {
    $schema: 'https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json',
    name: `${cleanNs}/${m.name}`,
    title: m.name,
    description: m.description,
    version: m.version,
    packages: [
      {
        registryType: 'npm',
        identifier: packageIdentifier,
        version: '0.1.0',
        transport: { type: 'stdio' },
        packageArguments: [
          { type: 'positional', value: 'serve' },
          { type: 'named', name: '--mcp', value: `./${m.name}` }
        ]
      }
    ],
    _meta: {
      'org.factoryprotocol/manifest': {
        spec: m.spec,
        dialect: m.dialect,
        digest: bundle.digest,
        license: m.license || null,
        reads: m.requires?.reads || [],
        effects: (m.requires?.tools || []).map((t) => ({ source: t.source, tool: t.tool, effect: t.effect }))
      }
    }
  };
  if (repositoryUrl) {
    server.repository = { url: repositoryUrl, source: 'github' };
  }
  return server;
}
