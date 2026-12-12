# Factory Protocol (`factory-protocol/v1`)

An open, vendor-neutral operational contract for portable AI factories — the operational boundary above MCP tools and Agent Skills.

## Architecture (Two-Layer OCI Model)

- **Layer A — Universal Operational Contract (Mandatory):**
  1. **Manifest, Content Identity & Pre-Flight Resolution:** Strict JSON Schema Draft 2020-12 (`schemas/factory-core-v1.schema.json`), canonical SHA-256 bundle digest, pre-cost capability resolution (`valid` vs `runnable`), and OWASP AST10 static scanning.
  2. **Split-Privilege Effects, Egress Control & Native Shadow Mode:** Host MCP Policy Proxy enforcing non-downgradeable tool effect classes (`read < write < external < irreversible`) and mid-run tool-definition digest pinning; RFC-aligned zero-exfiltration & anti-SSRF Egress Proxy; native Shadow Mode (`plan`) staging every write with zero side effects.
  3. **Durable Lifecycle & Principal-Bound Authority:** Hash-bound Stage-and-Exit approvals (`{ source, tool, effect, target, payload }`), TOCTOU tamper defense, and upstream MCP `2026-07-28` (`io.modelcontextprotocol/tasks`, Elicitation, SEP-1865 MCP Apps) alignment.
  4. **Strict DSSE v1 / in-toto Statement v1 Receipts:** Exact 4-field `https://in-toto.io/Statement/v1` wrapped in DSSE v1 (`application/vnd.in-toto+json`) with Ed25519 PAE signatures and transparent isolation metadata.
- **Layer B — Pluggable Authoring Dialects:**
  - `declarative/v1` — Git-native YAML DAG with deterministic `code` checks and transitive-dependent `send_back`.
  - `skill-wrap/v1` — Zero-rewrite wrapper over unmodified `SKILL.md` bundles.
  - `exec/v1` / `oci-exec/v1` — Any opaque process or container executing behind the Layer A Host MCP & Egress proxies.

## Repository Layout

- `SPEC.md` — Normative Core v1 specification.
- `schemas/factory-core-v1.schema.json` — Strict JSON Schema Draft 2020-12.
- `conformance/run-conformance.mjs` — Executable zero-dependency conformance verifier.
- `reference-js/` — Zero-dependency Node.js (>=22) reference runtime, CLI, MCP bridge, and live local MCP trial kit (`reference-js/trial-kit/EXTERNAL-TRIAL-GUIDE.md`).
- `GOVERNANCE.md` — Neutral multi-vendor stewardship & RFC process.
- `SECURITY.md` — Threat model, OWASP AST10 defenses, and disclosure policy.

## Quick Verification

```sh
node ./conformance/run-conformance.mjs
```

## License

Dual-licensed under Apache-2.0 (`LICENSE-APACHE`) and MIT (`LICENSE-MIT`).
