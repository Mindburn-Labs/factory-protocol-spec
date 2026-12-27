# Factory Protocol (`factory-protocol/v1`)

Describe a factory in `factory.yaml`, preview the changes it proposes
and verify the signed receipt after a run.

[Try it on a local changelog](reference-js/trial-kit/EXTERNAL-TRIAL-GUIDE.md).
The worker reads `CHANGES.md`. You see the proposed release note before
approving the file write.

## How it works

The host checks the manifest, resolves tools and applies the rules for each
call. Approval binds the proposed write to a specific target and payload.
The [draft specification](SPEC.md) defines the contract for runtimes.
The [Node.js implementation](reference-js/README.md) runs declarative
workflows, wrapped skills and standalone programs.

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
