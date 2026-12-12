# Security Policy & Threat Model

Factory Protocol Core v1 treats every factory manifest, prompt, skill document, external web page, and downstream MCP server response as untrusted input.

## Mandatory Conformance Defenses

1. **Static Supply-Chain Hygiene (OWASP AST10):** Rejects host secret paths (`~/.aws`, `~/.ssh`, `.env`, API keys), credential-store harvesting commands, obfuscated shell pipes, invisible Unicode Tag smuggling (`U+E0000..U+E007F`), bidirectional overrides, and undeclared external URLs.
2. **Split-Privilege MCP Policy Proxy:** Enforces `read < write < external < irreversible` strictly on the host side; authors may never downgrade a tool's effect class; downstream MCP tool definitions are pinned by SHA-256 and re-checked before dispatch (anti-rug-pull).
3. **Zero-Exfiltration & Anti-SSRF Egress Proxy:** Enforces HTTPS-only, rejects embedded userinfo, caps redirects, resolves DNS before connection (anti-DNS-rebinding), and blocks localhost, RFC 1918, CGNAT `100.64.0.0/10`, link-local/cloud metadata (`169.254.169.254`), and IPv4-mapped IPv6 (`[::ffff:a9fe:a9fe]`, `[::ffff:127.0.0.1]`).
4. **TOCTOU-Safe Approvals:** Approval digests bind `{ source, tool, effect, target, payload }` and are recomputed and policy-checked live at dispatch time.
5. **Honest Isolation Disclosure:** Receipts record actual isolation guarantees (including `kernel_network_isolated: true | false`) without overclaiming sandbox strength.
6. **Cryptographic Receipts:** Strict 4-field `https://in-toto.io/Statement/v1` wrapped in DSSE v1 (`application/vnd.in-toto+json`) signed with Ed25519 PAE.
