# Factory Protocol — Core v1 Specification (Draft)

> **Provisional neutral identifier:** `factory-protocol/v1` (vendor-neutral; zero `mindburn.*` or host-bound strings; final public domain/name reserved for owner selection before public release — explicitly avoids collision with Warp's `open-factory-spec`, industrial `OpenFactory`, and `openworkprotocol.org`).
>
> **Design goal:** Small enough to read in 15 minutes and implement a conforming Core runtime in one weekend (~400 LOC), while encoding the non-negotiable security, determinism, Shadow Mode, and provenance guarantees missing from `SKILL.md` and proprietary workflow tools.

---

## 1. Architecture Overview: Two Decoupled Layers (The OCI Pattern)

**Factory Protocol** separates **what every runtime enforces at the boundary** (Layer A) from **how a factory's internal steps are authored** (Layer B):

- **Layer A — Universal Operational Contract (Mandatory Core):** Four small boundary contracts (`Manifest & Resolution`, `Split-Privilege Effects & Egress`, `Run Lifecycle & Authority`, `Forensic Receipt`). Any internal engine — declarative YAML, wrapped `SKILL.md`, Python/LangGraph, TypeScript/Temporal, Warp OFS, or a coding harness — conforms to Layer A by declaring a `factory.yaml` manifest and running behind a conforming Host's **Scoped MCP Policy Proxy** and **Egress Proxy**.
- **Layer B — Declarative Authoring Dialect (`declarative/v1`, Reference Profile):** A minimal, Git-native YAML/Markdown syntax (single-file or folder with identical SHA-256 identity) for the 80% forkable workflow case, supporting both `agent` and deterministic `code`/`schema` steps.

**Strict Non-Overlap With AAIF / Open Standards:**
- Tool calls & external resources use **MCP** (`tools/call`, `resources/read`) with **2026-07-28** stateless `_meta["io.modelcontextprotocol/protocolVersion"]` validation (`UnsupportedProtocolVersionError`), **CIMD (Client ID Metadata Documents)** for OAuth client identity, and **Official MCP Registry `server.json`** for discovery (`registry.modelcontextprotocol.io`).
- Async execution handles map 1-to-1 to **`io.modelcontextprotocol/tasks` (SEP-2663)** (`working`, `input_required`, `completed`, with terminal results embedded directly in `tasks/get` — no deprecated `tasks/result`).
- Human approvals map 1-to-1 to **MCP Elicitation / MRTR (SEP-2322)** (`mode: "form"` with `requestedSchema`, strictly forbidding raw secrets in form elicitation, bound to originating principal + approval digest).
- Rich review surfaces map to **`io.modelcontextprotocol/ui` (SEP-1865 MCP Apps)**: capability `mimeTypes: ["text/html;profile=mcp-app"]`, tool `_meta.ui.visibility`, zero-trust `_meta.ui.csp`, and `window.postMessage` JSON-RPC bridge.
- Production subprocess/container isolation targets **OpenSandbox (AAIF)** / OCI `--network=none` (with Node 22 `--permission` FS/process isolation as the zero-Docker local tier), and receipts MUST declare the exact `isolation.level` actually enforced (zero security theater).
- Receipts are strict 4-field **in-toto Statement v1** objects wrapped inside a **DSSE v1 Envelope** (`payloadType: "application/vnd.in-toto+json"`, Base64 `payload`, `signatures` over **DSSEv1 PAE** with Ed25519).
- All published schemas strictly use **JSON Schema Draft 2020-12**.

---

## 2. The 3 Anchoring Validation Tasks (Spec Acceptance Suite)

Core v1 is sized and tested directly against three concrete, cross-domain real-world jobs — never designed in a vacuum:

| # | Reference Factory | Dialect / Layer Tested | Real User Pain Validated | Core Primitives Exercised |
|---|---|---|---|---|
| **1** | `skill-release-audit` (+ poisoned *ToxicSkills* test fixture) | Layer A: `skill-wrap/v1` wrapping an unmodified `SKILL.md` | Safely running third-party `SKILL.md` bundles without leaking `.aws`/SSH/env secrets or firing unapproved writes | Static OWASP AST10 `check`; RFC 0032 `reads:` egress block; RFC 0017 staged `write` via Host MCP Proxy; Stage-and-Exit approval |
| **2** | `issue-to-verified-pr` | Layer B: `declarative/v1` (Software / Maintainer) | Turning an issue into a tested fix + draft PR without agents bypassing tests or pushing broken code | Deterministic test/schema gate *before* LLM review; bounded `send_back`; Shadow Mode `plan` diff; hash-bound approval; `receipt.json` |
| **3** | `invoice-triage-and-followup` | Layer B: `declarative/v1` (SMB / Business Ops) | Extracting invoice/quote data, catching LLM arithmetic hallucinations deterministically, staging CRM update + vendor email | Cross-domain non-SDLC job; deterministic math validator; honest `flagged`/`refused` states; multi-class effects (`write` + `external`) reviewed as a batch via CLI or MCP Apps |

---

## 3. Layer A — The 4 Mandatory Core Contracts

### Contract 1: Manifest, Identity & Pre-Flight Resolution

Every Factory package MUST include a `factory.yaml` (either standalone single-file or folder root). Its **canonical identity** is `sha256:<hex>` computed over normalized UTF-8 paths and byte contents of all declared factory files (LF line endings, sorted lexicographically, excluding secrets and run state).

**Required Manifest Fields (JSON Schema 2020-12):**

```yaml
spec: factory-protocol/v1
dialect: declarative/v1        # or: skill-wrap/v1 | oci-exec/v1 | ofs/v1 | custom
name: invoice-triage-and-followup
version: "1.0.0"
license: Apache-2.0            # valid SPDX identifier
description: Extract invoice line items, verify arithmetic deterministically, stage CRM & email actions.

origin:                        # optional (from RFC 0095): immutable fork lineage
  name: invoice-triage
  version: "0.9.0"
  digest: "sha256:..."
  url: "https://..."

requires:
  extensions: []               # reverse-DNS negotiated extensions (e.g. org.factoryprotocol/envelopes)
  capabilities: [llm.text]     # model/compute capability classes
  reads:                       # RFC 0032: outbound read allowlist; [] = zero network reads allowed
    - "api.exchangerates.example"
  tools:                       # RFC 0017: explicit MCP tools & effect classes
    - source: crm
      tool: crm.record_invoice
      effect: write            # read | write | external | irreversible
      digest: "sha256:..."     # optional pinned tool schema digest
    - source: mail
      tool: mail.send_followup
      effect: external

inputs:                        # JSON Schema 2020-12 properties
  type: object
  required: [invoice_text]
  properties:
    invoice_text: { type: string }

outputs:                       # JSON Schema 2020-12 properties
  type: object
  required: [summary, line_items, discrepancy_found]
  properties:
    summary: { type: string }
    line_items: { type: array }
    discrepancy_found: { type: boolean }
```

**Normative Resolution Rules (from RFC 0066):**
1. **Validity is runner-independent:** A Host MUST separate `valid` (schema + static integrity) from `runnable` (whether *this* Host supports all `requires.extensions`, `capabilities`, `tools`, and `reads`).
2. **Pre-flight zero-cost resolution (`check`):** Before spending any tokens or executing code, the Host MUST resolve the manifest against its runner profile and return either `runnable: true` or a structured list of exact missing capabilities, ungranted scopes, or static security findings.
3. **Static OWASP AST10 Hygiene:** `check` MUST scan all bundle files and flag: invisible Unicode smuggling (`U+E0000..U+E007F` Tag block, bidi overrides, zero-width sequences), undeclared URLs/hosts (RFC 0032), sensitive secret paths & macOS Keychain / credential-store stealers (`.aws`, `.ssh`, `Library/Keychains`, `security find-generic-password`), obfuscated shell pipes (`base64 -d | sh`, `curl | bash`), ClickFix social-engineering text, path traversal (`..` / absolute paths), and effect-class downgrades.

---

### Contract 2: Split-Privilege Effects, Egress Control & Shadow Mode

Untrusted factory logic (prompts, `SKILL.md` prose, or wrapped scripts) MUST NEVER receive raw host credentials or direct unrestricted network write access.

1. **Effect Classes (from RFC 0017):** Every external tool call MUST declare one of four ordered classes:
   - `read` — side-effect-free inspection.
   - `write` — reversible or internal state mutation (draft PR, CRM draft, internal record).
   - `external` — visible communication or action affecting third parties (sending email, posting publicly).
   - `irreversible` — destructive or financial mutation (delete data, charge payment, deploy production).
   - **Non-Downgrade Rule:** A factory author MUST NEVER assign an effect class weaker than the tool source's own declaration.
2. **Zero-Exfiltration & Anti-SSRF Egress Rule (from RFC 0032):**
   - Outbound reads MUST strictly use `https:` (blocking `file:`, `data:`, `http:`), reject URLs with embedded credentials/userinfo (`https://trusted@evil`), enforce a redirect cap (max 5 hops), verify DNS resolutions pre-connect against DNS rebinding, and **always hard-block loopback, RFC1918 private, CGNAT (`100.64.0.0/10`), cloud-metadata (`169.254.169.254`), and IPv4-mapped IPv6 (`[::ffff:a9fe:a9fe]`, `[::ffff:7f00:1]`) addresses** even if `requires.reads` contains `"any"`.
   - Permitted hosts are strictly limited to: (a) URLs explicitly supplied in inputs declared as `format: "uri"`, (b) hosts explicitly declared in `requires.reads`, or (c) exact links returned by already-permitted reads.
   - Model-composed URLs outside those rules MUST be blocked, counted, and logged in the receipt; fetched text is isolated in an untrusted data block.
3. **Host MCP Policy Proxy (Wire Binding for Layer A):**
   - Inside the sandbox, the factory calls external tools ONLY through the Host's scoped MCP Policy Proxy.
   - Any call with class `write`, `external`, or `irreversible` is intercepted by the Host and converted into a typed **`EffectIntent`**:
     ```json
     {
       "intent_id": "eff_01",
       "idempotency_key": "sha256:...",
       "source": "mail",
       "tool": "mail.send_followup",
       "effect": "external",
       "target": "billing@vendor.example",
       "payload": { "subject": "Discrepancy on INV-402", "body": "..." },
       "payload_sha256": "sha256:...",
       "rationale": "Line item sum (1450.00) != stated total (1600.00)"
     }
     ```
4. **Native Shadow Mode (`mode: plan`):**
   - Every conforming Host MUST support `plan` mode.
   - **Level 1 (Universal — Terminal-Write Staging):** Runs all `read`, deterministic, and reasoning steps live; intercepts every `write`/`external`/`irreversible` call as an `EffectIntent` diff + cost estimate and dispatches **zero** external mutations.
   - **Level 2 (Explicit Chained-Write Simulation):** When downstream steps depend on upstream mutations, the Host MUST either run against an explicit staging target / behavioral twin or explicitly mark dependent intents as `unsimulated_dependency` — never fabricate silent success.

---

### Contract 3: Durable Run Lifecycle & Principal-Bound Authority

Run states map 1-to-1 onto **`io.modelcontextprotocol/tasks`** and **MCP Elicitation**:

| Core State | MCP Tasks Equivalent | Meaning |
|---|---|---|
| `pending` | `working` | Resolved and queued; zero effects dispatched |
| `running` | `working` | Executing steps / proxy calls |
| `waiting_input` | `input_required` | Paused awaiting structured user input (`inputRequests`) |
| `waiting_approval` | `input_required` | Paused awaiting hash-bound human decision on staged `EffectIntent`s or `approve` gate |
| `completed` | `completed` | All required checks passed; outputs valid; approved effects reconciled |
| `flagged` | `completed` (meta `flagged: true`) | Finished with one or more failed/unresolved checks (**CLI MUST NOT return clean green pass without explicit flag**) |
| `refused` | `completed` (meta `refused: true`) | Clean abstention due to missing/contradictory inputs or policy refusal |
| `failed` | `failed` | Runtime, tool, schema, or budget ceiling failure |
| `canceled` | `cancelled` | Aborted by user or kill switch |

**Normative Authority Rules:**
1. **TOCTOU-Safe Hash-Bound Human Approval:** The approval digest MUST bind `{ source, tool, effect, target, payload }` (not `payload` alone — defeating tool-swap and effect-downgrade tampering on checkpoints). At dispatch/resume time, the Host MUST re-validate `tool` and `effect` against `requires.tools` + the source registry, **recompute the canonical digest live**, and verify BOTH `live_hash == stored_hash` AND `live_hash == approval_hash`.
2. **DAG `send_back` Isolation:** When a `check` / `code` gate triggers `send_back`, the runtime MUST re-execute **only** `targetStep` and its transitive dependents (never unrelated parallel branches) and mark any `EffectIntent`s emitted by invalidated steps as `superseded: true` so they can never be dispatched.
2. **No Silent Override:** Unattended automation flags (e.g., `--yes`) MUST NEVER record `authority: "human_approve"`. They MUST record `authority: "cli_override"` in the receipt, and Hosts MAY forbid `--yes` on `external`/`irreversible` effects unless an active Operating Envelope grants that class.
3. **Two Wait Modes:**
   - **Stage-and-Exit (Universal):** Sandboxed process finishes computing, saves staged `EffectIntent`s to checkpoint state, and exits (\$0 idle compute). Upon approval, the Host Gatekeeper dispatches approved intents directly with vaulted credentials.
   - **Durable Checkpoint:** Declarative / durable engines serialize step state at `waiting_approval` and resume the exact step upon `tasks/update`.
4. **Hard Budget Ceiling:** Every run accepts `max_cost_usd` and `max_steps`. Crossing either halts cleanly with `failed` (`failure_layer: "policy"`).

---

### Contract 4: Canonical Forensic Receipt (`receipt.json` — Strict DSSE v1 + in-toto Statement v1)

Every terminated run (`completed`, `flagged`, `refused`, `failed`, `canceled`, and `plan`) MUST emit a **DSSE v1 Envelope** (`payloadType: "application/vnd.in-toto+json"`) wrapping a Base64-encoded, strict 4-field **in-toto Statement v1** (`_type`, `subject`, `predicateType`, `predicate` — ZERO extra top-level fields on the Statement!). Signatures sign **DSSEv1 PAE** (`"DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload`) using Ed25519:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64(canonical_in_toto_statement_v1)>",
  "signatures": [{ "keyid": "sha256:...", "sig": "<base64_ed25519_pae_sig>" }]
}
```

Where the decoded Statement contains `predicateType: "https://factoryprotocol.org/receipt/v1"` and `predicate`:

```json
{
  "receipt_version": "1.0",
  "run_id": "run_...",
  "mode": "plan | apply",
  "status": "completed | flagged | refused | failed | canceled",
  "factory": { "name": "...", "version": "1.0.0", "dialect": "...", "digest": "sha256:...", "origin": null },
  "engine": { "implementation": "factory-protocol-core-js", "version": "0.1.0", "digest": "sha256:..." },
  "input_digest": "sha256:...",
  "reads": [{ "url": "...", "allowed_by": "requires.reads | user_input | blocked", "status": 200 }],
  "steps": [{ "id": "...", "kind": "agent | code | check | approve | effect", "attempts": 1, "status": "passed", "verdict": "..." }],
  "effects": [{
    "intent_id": "eff_01",
    "tool": "mail.send_followup",
    "effect": "external",
    "payload_sha256": "sha256:...",
    "superseded": false,
    "authority": "plan_only | human_approve | cli_override | envelope_grant | denied | superseded",
    "principal": "user:ivan",
    "dispatched": false
  }],
  "usage": { "input_tokens": 1240, "output_tokens": 410, "estimated_cost_usd": 0.0042 },
  "failure_layer": null
}
```
`failure_layer` (when non-null) MUST be one of: `input`, `tool_api`, `model`, `policy`, `factory_logic`, `runtime`.

---

## 4. Layer B — Declarative Dialect (`declarative/v1`)

For the 80% readable/forkable case, `dialect: declarative/v1` adds a `steps:` map directly inside `factory.yaml`:

| Step `kind` | Executor | Behavior |
|---|---|---|
| `agent` | LLM or delegated harness | Receives ONLY explicitly mapped `input:` fields (no implicit full-history leakage); produces structured or text output |
| `code` | Deterministic validator / sandboxed script | Zero-LLM deterministic transform, schema validation (`json-schema`), arithmetic check, or test runner |
| `check` | Deterministic rule OR evaluator LLM | Returns `pass`, `fail` (triggers bounded `on_fail: { send_back: <step>, max_rounds: N }`), or `refuse`. Exhausting `max_rounds` marks run `flagged` (or halts if `blocking: true`) |
| `approve` | Human surface (CLI / MCP Elicitation / MCP App / Web) | Pauses run at `waiting_approval`, binds decision to exact `payload_sha256` |
| `effect` | Host MCP Policy Proxy | Emits a typed `EffectIntent` for a declared tool in `requires.tools`; staged in `plan` mode, gated in `apply` mode |

---

## 5. Official Negotiated Extensions Registry (Modular, Opt-In)

Core v1 runtimes need NOT implement these; factories declare them under `requires.extensions`:

| Extension ID (Provisional Namespace) | Consolidates Existing FactoryHub RFC | Capability Added |
|---|---|---|
| `org.factoryprotocol/triggers` | RFC 0085 | Cron schedules, webhooks, external event subscriptions |
| `org.factoryprotocol/ledger` | RFC 0085 + D13 | Cross-run work-item ledger, claims, observations, 90-day raw expiry & full export/erasure |
| `org.factoryprotocol/envelopes` | RFC 0085 | Time/budget/rate-bounded pre-authorized Operating Envelopes, batch editorial/outreach queues, named editor attribution, compensation hooks |
| `org.factoryprotocol/connections` | RFC 0098 | Scoped OAuth/Nango/HELM read-only connector ports separated from analysis steps |
| `org.factoryprotocol/ui` | RFC 0100 + work-surface | Typed presentation sections (`finding`, `diff`, `draft`, `decision`, `spend`, `media`) renderable natively or via **MCP Apps** |
| `org.factoryprotocol/evals` | Factory Design Standard §8 | Declared test fixtures, external holdout scenarios, digital-twin hooks, version-bound attestations |
| `org.factoryprotocol/harnesses` | Harness coordination | Delegating steps to Claude Code, Codex, OpenClaw, or A2A agents inside Layer A boundaries |
| `org.factoryprotocol/composition` | RFC 0020 + RFC 0095 | Hash-pinned sub-factory imports, `SKILL.md` lockfiles, and 3-way `remix` / `update` merges |

---

## 6. Migration Checklist for FactoryHub's Current `portable/spec/`

When porting this Core v1 into `Mindburn-Labs/factoryhub/portable/spec/` (and mirroring to a clean public spec repo):

1. **Remove all vendor strings:** Replace `mindburn.factory.yaml/v1`, `mindburn.flow/v1`, `mindburn.factory.bundle/v1`, `factoryhub.capabilities/v1`, `factoryhub.engine-identity/v1`, `mindburn.*.yaml`, and `https://app.factoryhub.tech/schemas/factory.yaml.json`.
2. **Unify JSON Schema:** Migrate `spec/schema/factory.yaml.json` from `draft-07` to **Draft 2020-12** so all schemas share one validator dialect.
3. **Promote `0017`, `0032`, `0066`, `0095` into Core v1 default-on:** Retire `--experimental-tools` and `--experimental-safe-execution` flags; ship capability resolution (`0066`), egress protection (`0032`), effect classes (`0017`), and `origin` (`0095`) as baseline Core v1 behavior.
4. **Promote `0085`, `0098`, `0100` cleanly as Versioned Extensions:** Move persistent ledgers, operating envelopes, connection reads, and live media views out of ad-hoc RFC drafts into independent negotiated extension specs with separate conformance vectors.
5. **Add `code` deterministic checks, `plan` (Shadow Mode), and `skill-wrap/v1`:** Unlocks the single-player CLI wedge (`check` / `plan` / `apply` / `wrap-skill` / `serve --mcp`) without breaking existing `declarative/v1` readability.
