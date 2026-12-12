# Factory Protocol Core v1 — Reference Prototype

Zero-dependency Node.js (>=22) reference implementation of **Factory Protocol Core v1** (two-layer OCI architecture):

- **Layer A (Universal Operational Contract):** Manifest & RFC 0066 pre-flight resolution (`check`), OWASP AST10 scanner (including Unicode Tag smuggling & macOS Keychain stealers), RFC 0032 zero-exfiltration & anti-SSRF Egress Proxy, RFC 0017 split-privilege Host MCP Policy Proxy (in-process AND real loopback HTTP proxy for `exec/v1` sandboxed subprocesses with stripped host secrets), native Shadow Mode (`plan`), TOCTOU-safe hash-bound Stage-and-Exit approvals (`apply` / `resume`), and **strict DSSE v1 (`application/vnd.in-toto+json`) + Ed25519 PAE** receipts (`verify-receipt`).
- **Layer B (Authoring Dialects):** `declarative/v1` (Git-native `factory.yaml` with deterministic `code` gates & transitive-dependent `send_back`), `skill-wrap/v1` (`wrap-skill` over unmodified `SKILL.md`), and `exec/v1` (opaque standalone processes with zero SDK).
- **Upstream MCP 2026-07-28 + SEP-1865 Bridge (`serve --mcp`):** Stateless `_meta["io.modelcontextprotocol/protocolVersion"]` validation, `tools/*`, **`io.modelcontextprotocol/tasks`** (`tasks/get` with embedded terminal results, `tasks/update`, `tasks/cancel`), **MCP Elicitation** (JSON-Schema form + principal & `payload_sha256` binding), and **`io.modelcontextprotocol/ui` (SEP-1865 MCP Apps: `mimeTypes`, `visibility`, zero-trust CSP, `postMessage` bridge)**.

## Quickstart

```sh
# 1. Run full 23-test conformance, security, cross-process HTTP proxy & live downstream MCP suite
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
# See trial-kit/EXTERNAL-TRIAL-GUIDE.md for the 5-minute zero-cost walkthrough
node ./bin/factory.mjs check ./trial-kit/repo-release-draft \
  --mcp-stdio "fs=node ./trial-kit/real-fs-mcp-server.mjs /tmp/trial-repo"

# 6. Wrap any existing SKILL.md into a Layer A Factory
node ./bin/factory.mjs wrap-skill ./examples/skill-release-audit/SKILL.md --out /tmp/wrapped-skill

# 7. Export Official MCP Registry server.json manifest
node ./bin/factory.mjs export-mcp-registry ./examples/invoice-triage-and-followup --namespace io.github.acme

# 8. Serve any Factory over stdio MCP (Tasks + Elicitation + SEP-1865 MCP Apps)
node ./bin/factory.mjs serve --mcp ./examples/invoice-triage-and-followup
```
