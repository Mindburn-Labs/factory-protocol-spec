# External Builder Trial Guide (Live MCP Server Validation)

This runbook lets an invited external builder (outside Mindburn Labs) run **Factory Protocol Core v1** end-to-end against a **real downstream MCP server** and record honest product signal before v1.0 is frozen.

## Track 1: Real Local MCP Server (5 Minutes, Zero Cloud Credentials, Zero Cost)

Proves the complete Layer A chain on real files:
`Sandboxed exec/v1 worker (Node --permission)` → `Host HTTP MCP Policy Proxy` → `Shadow Mode (plan)` → `Hash-Bound Human Approval` → `Real Downstream Stdio MCP Server` → `Real File on Disk + Signed Ed25519 DSSE Receipt`.

```sh
# 1. Create a real scratch target directory with notes
mkdir -p /tmp/trial-repo
printf "# Changelog\n- feat: add shadow mode plan\n- fix: reject tampered checkpoint hashes\n" > /tmp/trial-repo/CHANGES.md
printf '{"source_file":"CHANGES.md","version_tag":"v1.5.0"}\n' > /tmp/trial-input.json

# 2. Pre-flight check against the real downstream MCP server (pins tool digests & effect classes)
node ./bin/factory.mjs check ./trial-kit/repo-release-draft \
  --mcp-stdio "fs=node ./trial-kit/real-fs-mcp-server.mjs /tmp/trial-repo"

# 3. Shadow Mode (plan) — reads CHANGES.md via real MCP, previews RELEASE_v1.5.0.md, writes ZERO files!
node ./bin/factory.mjs plan ./trial-kit/repo-release-draft \
  --input-file /tmp/trial-input.json \
  --mcp-stdio "fs=node ./trial-kit/real-fs-mcp-server.mjs /tmp/trial-repo" \
  --sign --out /tmp/trial-runs

# Confirm file was NOT written yet:
ls -la /tmp/trial-repo

# 4. Live Mode (apply) — pauses at waiting_approval (exit code 3) and prints exact resume command
node ./bin/factory.mjs apply ./trial-kit/repo-release-draft \
  --input-file /tmp/trial-input.json \
  --mcp-stdio "fs=node ./trial-kit/real-fs-mcp-server.mjs /tmp/trial-repo" \
  --out /tmp/trial-runs

# 5. Approve exact hash printed above (add --sign to sign the final receipt) -> dispatches fs.write_file to the REAL MCP server -> writes file!
# (Paste the exact `factory resume ... --mcp-stdio "fs=node ./trial-kit/real-fs-mcp-server.mjs /tmp/trial-repo"` command printed in step 4, adding `--sign`)

# 6. Verify real file exists AND verify cryptographic DSSE receipt offline
cat /tmp/trial-repo/RELEASE_v1.5.0.md
node ./bin/factory.mjs verify-receipt /tmp/trial-runs/<run_id>.final.receipt.json \
  --public-key /tmp/trial-runs/<run_id>.final.pub.pem \
  --output-file /tmp/trial-runs/<run_id>.final.output.json
```

## Track 2: Live LLM + Real Third-Party MCP Server (Optional Owner/Builder Key)

Any builder can plug in their own model key (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `GEMINI_API_KEY`) and any real stdio or Streamable HTTP MCP server (such as `@modelcontextprotocol/server-filesystem` or a GitHub MCP server):

```sh
ANTHROPIC_API_KEY=... node ./bin/factory.mjs plan ./examples/invoice-triage-and-followup \
  --provider anthropic --sign --out /tmp/live-trial
```

## Observation Sheet (Capture Per External Builder)

Record every trial verbatim (do not paraphrase away failures):
1. **Builder profile & real recurring job chosen:** (e.g., release notes, PR triage, invoice check, wrapped `SKILL.md`)
2. **Time to first clean `check` + `plan`:** (minutes, exact blockers hit)
3. **Reaction to Shadow Mode (`plan`) & Trust Card:** Did the preview feel clear and reassuring enough to move to `apply`?
4. **Approval UX friction:** Was copying/approving the hash clear (CLI or MCP App), or tedious?
5. **First accepted output:** Did the builder actually accept and use the produced artifact/mutation? (Yes / Edited / Rejected)
6. **Unaided adaptation:** When asked to tweak a step, add a rule, or adapt to new inputs without help, where did they get stuck?
7. **Reuse & sharing verdict:** Would they run this weekly? Would they share their copy or pay for hosted runs / OAuth vault?
