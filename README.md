# Factory Protocol (`factory-protocol/v1`)

Factory Protocol is an open, vendor-neutral contract for portable AI factories above MCP tools and Agent Skills.

[Try it on a local changelog](reference-js/trial-kit/EXTERNAL-TRIAL-GUIDE.md).
Preview a release note from `CHANGES.md`, approve the file write and verify
the signed receipt offline.

## How it works

- A [JSON Schema](schemas/factory-core-v1.schema.json) defines the manifest. A [SHA-256 digest](reference-js/src/bundle.mjs#L117-L118) identifies the bundle.
- A factory cannot lower a tool’s [effect class](reference-js/src/check.mjs#L311-L315) from the one its source declares.
- [`plan`](reference-js/src/proxy.mjs#L221-L262) previews tool writes without sending them. Run artifacts stay in the output directory.
- [Approval](reference-js/src/proxy.mjs#L58-L70) binds the source, tool, effect, target and exact payload.
- The [egress proxy](reference-js/src/proxy.mjs#L98-L150) blocks requests to undeclared hosts.
- [Signed receipts](reference-js/src/dsse.mjs#L4-L59) wrap an in-toto v1 statement in DSSE v1 with an Ed25519 signature.
- [Write a factory](reference-js/src/engine.mjs#L436-L477) in `declarative/v1`, `skill-wrap/v1` or `exec/v1`.
- The [MCP bridge](reference-js/src/mcp-server.mjs#L175-L221) lets an agent list and call factory tools.

## Check an implementation

Read the [draft specification](SPEC.md) and try the [Node.js runtime](reference-js/README.md).
Run the [conformance suite](conformance/run-conformance.mjs) from the repository root.

```sh
node ./conformance/run-conformance.mjs
```

See [governance](GOVERNANCE.md) and [security guidance](SECURITY.md).

## License

Dual-licensed under Apache-2.0 (`LICENSE-APACHE`) and MIT (`LICENSE-MIT`).
