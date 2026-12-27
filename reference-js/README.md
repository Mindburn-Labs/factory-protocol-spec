# Factory Protocol Core v1 — Reference Prototype

Use Node.js 22 or later. The reference CLI has no package dependencies.

- `check` validates the manifest and resolves tools.
- `plan` previews proposed tool writes. `apply` can pause for approval.
  Use `resume` with the exact payload hash.
- `verify-receipt` checks the signed record offline.

See the [local file trial](trial-kit/EXTERNAL-TRIAL-GUIDE.md) or
the [protocol](../SPEC.md) for tool permissions, network rules and receipts.

## Quickstart

```sh
# 1. Run the conformance suite
npm test

# 2. Pre-flight capability & OWASP AST10 security check
node ./bin/factory.mjs check ./examples/skill-release-audit
node ./bin/factory.mjs check ./examples/skill-release-audit-poisoned

# 3. Shadow Mode (plan) — declarative YAML & real cross-process HTTP proxy (exec/v1)
node ./bin/factory.mjs plan ./examples/issue-to-verified-pr
node ./bin/factory.mjs plan ./examples/invoice-triage-and-followup
node ./bin/factory.mjs plan ./examples/exec-standalone-agent

# 4. Live Mode (apply -> pauses at waiting_approval -> resume with exact payload_sha256)
node ./bin/factory.mjs apply ./examples/invoice-triage-and-followup

# 5. Connect to a REAL downstream stdio or Streamable HTTP MCP server (External Trial Kit)
# See trial-kit/EXTERNAL-TRIAL-GUIDE.md for setup
node ./bin/factory.mjs check ./trial-kit/repo-release-draft \
  --mcp-stdio "fs=node ./trial-kit/real-fs-mcp-server.mjs /tmp/trial-repo"

# 6. Wrap any existing SKILL.md into a Layer A Factory
node ./bin/factory.mjs wrap-skill ./examples/skill-release-audit/SKILL.md --out /tmp/wrapped-skill

# 7. Export Official MCP Registry server.json manifest
node ./bin/factory.mjs export-mcp-registry ./examples/invoice-triage-and-followup --namespace io.github.acme

# 8. Serve any Factory over stdio MCP (Tasks + Elicitation + SEP-1865 MCP Apps)
node ./bin/factory.mjs serve --mcp ./examples/invoice-triage-and-followup
```
