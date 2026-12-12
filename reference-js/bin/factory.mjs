#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { loadFactoryBundle } from '../src/bundle.mjs';
import { checkFactory, DEFAULT_RUNNER_PROFILE } from '../src/check.mjs';
import { generateEd25519KeyPair } from '../src/dsse.mjs';
import { decodeDsseStatement, resumeCheckpoint, runFactory, verifyReceipt } from '../src/engine.mjs';
import { McpDownstreamClient } from '../src/mcp-downstream-client.mjs';
import { exportMcpRegistryServerJson } from '../src/mcp-registry.mjs';
import { createFactoryMcpServer } from '../src/mcp-server.mjs';
import { createModelProvider } from '../src/providers.mjs';
import { wrapSkillFile } from '../src/wrap-skill.mjs';

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        if (flags[key] !== undefined) {
          flags[key] = Array.isArray(flags[key]) ? [...flags[key], next] : [flags[key], next];
        } else {
          flags[key] = next;
        }
        i++;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function usage() {
  console.log(`Factory Protocol Core v1 CLI (reference prototype)

Usage:
  factory check <path> [--mcp-stdio <source=cmd>] [--mcp-http <source=url>] [--json]
  factory plan <path> [--input-file <file.json>] [--mcp-stdio <source=cmd>] [--mcp-http <source=url>] [--provider mock|anthropic|openai|gemini] [--model <id>] [--sign] [--out <dir>] [--json]
  factory apply <path> [--input-file <file.json>] [--mcp-stdio <source=cmd>] [--mcp-http <source=url>] [--provider mock|anthropic|openai|gemini] [--model <id>] [--sign] [--out <dir>] [--approve-all-non-human] [--allow-external-override] [--allow-flagged] [--json]
  factory resume <checkpoint.json> --approve <intent_id:sha256> [--deny <intent_id>] [--principal <id>] [--mcp-stdio <source=cmd>] [--mcp-http <source=url>] [--sign] [--out <dir>] [--json]
  factory verify-receipt <receipt.json> [--output-file <output.json>] [--public-key <pub.pem>]
  factory wrap-skill <SKILL.md> [--out <dir>] [--json]
  factory export-mcp-registry <path> [--namespace io.github.owner]
  factory serve --mcp <path>
`);
}

function splitCommandLine(input) {
  const tokens = [];
  let current = '';
  let quote = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else if (ch === '\\' && quote === '"' && i + 1 < input.length) {
        current += input[++i];
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (quote) throw new Error(`Unterminated quote in --mcp-stdio command: ${input}`);
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function normalizeMultiFlag(val) {
  if (!val || val === true) return [];
  return Array.isArray(val) ? val : [val];
}

async function connectDownstreamMcpClients(flags) {
  const profile = {
    ...DEFAULT_RUNNER_PROFILE,
    dialects: [...DEFAULT_RUNNER_PROFILE.dialects],
    extensions: [...DEFAULT_RUNNER_PROFILE.extensions],
    capabilities: [...DEFAULT_RUNNER_PROFILE.capabilities],
    sources: { ...DEFAULT_RUNNER_PROFILE.sources }
  };
  const toolHandlers = {};
  const clients = [];
  const pinnedSources = {};
  const rawMcpArgs = [];

  const stdioSpecs = normalizeMultiFlag(flags['mcp-stdio']);
  const httpSpecs = normalizeMultiFlag(flags['mcp-http']);

  const closeAll = async () => {
    for (const c of clients) {
      await c.close();
    }
  };

  try {
    for (const spec of stdioSpecs) {
      const eqIdx = spec.indexOf('=');
      if (eqIdx <= 0) {
        throw new Error(`Invalid --mcp-stdio "${spec}". Expected format: <sourceName>=<command arg1 ...>`);
      }
      const sourceName = spec.slice(0, eqIdx).trim();
      const cmdStr = spec.slice(eqIdx + 1).trim();
      const parts = splitCommandLine(cmdStr);
      if (!sourceName || parts.length === 0) {
        throw new Error(`Invalid --mcp-stdio "${spec}". Missing source name or command.`);
      }
      const client = new McpDownstreamClient({
        sourceName,
        transport: 'stdio',
        command: parts[0],
        args: parts.slice(1)
      });
      await client.connect();
      clients.push(client);
      const binding = client.toHostBinding();
      profile.sources[binding.sourceName] = binding.sourceProfile;
      Object.assign(toolHandlers, binding.toolHandlers);
      pinnedSources[binding.sourceName] = binding.sourceProfile;
      rawMcpArgs.push(`--mcp-stdio ${JSON.stringify(spec)}`);
    }

    for (const spec of httpSpecs) {
      const eqIdx = spec.indexOf('=');
      if (eqIdx <= 0) {
        throw new Error(`Invalid --mcp-http "${spec}". Expected format: <sourceName>=<https://url>`);
      }
      const sourceName = spec.slice(0, eqIdx).trim();
      const url = spec.slice(eqIdx + 1).trim();
      if (!sourceName || !/^https?:\/\//i.test(url)) {
        throw new Error(`Invalid --mcp-http "${spec}". Expected http(s) URL.`);
      }
      const client = new McpDownstreamClient({
        sourceName,
        transport: 'http',
        url
      });
      await client.connect();
      clients.push(client);
      const binding = client.toHostBinding();
      profile.sources[binding.sourceName] = binding.sourceProfile;
      Object.assign(toolHandlers, binding.toolHandlers);
      pinnedSources[binding.sourceName] = binding.sourceProfile;
      rawMcpArgs.push(`--mcp-http ${JSON.stringify(spec)}`);
    }

    return { profile, toolHandlers, clients, pinnedSources, rawMcpArgs, closeAll };
  } catch (err) {
    await closeAll();
    throw err;
  }
}

function loadInputJson(factoryDir, inputFile) {
  if (inputFile) {
    return JSON.parse(fs.readFileSync(path.resolve(inputFile), 'utf8'));
  }
  const sample = path.join(factoryDir, 'sample-input.json');
  if (fs.existsSync(sample)) {
    return JSON.parse(fs.readFileSync(sample, 'utf8'));
  }
  return {};
}

function printTerraformStylePlan(res, receiptPath, rawMcpArgs = []) {
  const { statement } = decodeDsseStatement(res.receipt);
  const pred = statement.predicate;
  console.log(`Run ID:    ${res.runId} (${res.mode.toUpperCase()})`);
  console.log(`Status:    ${res.status}${res.failureLayer ? ` (failure_layer: ${res.failureLayer})` : ''}`);
  if (pred.isolation) {
    console.log(`Isolation: ${pred.isolation.level} (kernel_network_isolated=${pred.isolation.kernel_network_isolated})`);
  }
  console.log(`Cost:      \$${pred.usage.estimated_cost_usd.toFixed(4)} (${pred.usage.input_tokens} in / ${pred.usage.output_tokens} out)`);
  console.log(`Reads:     ${res.reads.length} (${res.reads.filter((r) => r.allowed_by === 'blocked').length} blocked)`);

  if (res.stagedIntents.length > 0) {
    console.log(`\nPlanned External Effects (${res.stagedIntents.length}):`);
    for (const e of res.stagedIntents) {
      const symbol = e.dispatched ? '✓' : '+';
      console.log(`  ${symbol} ${e.intent_id} ${e.tool} [${e.effect.toUpperCase()}] -> ${e.target}`);
      if (e.rationale) console.log(`      rationale: ${e.rationale}`);
      console.log(`      approval_hash: ${e.payload_sha256}`);
      console.log(`      authority: ${e.authority} | dispatched: ${e.dispatched}`);
      const preview = JSON.stringify(e.payload, null, 2)
        .split('\n')
        .slice(0, 14)
        .map((line) => `      | ${line}`)
        .join('\n');
      console.log(preview);
    }
  }

  if (res.status === 'waiting_approval' && res.checkpointPath) {
    const approveArgs = res.stagedIntents
      .filter((e) => !e.dispatched)
      .map((e) => `--approve ${e.intent_id}:${e.payload_sha256}`)
      .join(' ');
    const mcpSuffix = rawMcpArgs.length > 0 ? ` ${rawMcpArgs.join(' ')}` : '';
    console.log(`\nNext step (review payload above, then approve exact hashes):`);
    console.log(`  factory resume ${res.checkpointPath} ${approveArgs} --principal user:<your-id>${mcpSuffix}`);
  }
  console.log(`\nReceipt:   ${receiptPath}`);
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0];

  if (!cmd || flags.help) {
    usage();
    process.exit(0);
  }

  if (cmd === 'check') {
    const target = positional[1];
    if (!target) throw new Error('Usage: factory check <path>');
    const bundle = loadFactoryBundle(target);
    const mcp = await connectDownstreamMcpClients(flags);
    let exitCode = 1;
    try {
      const report = checkFactory(bundle, mcp.profile);
      const hasPinned = Object.keys(mcp.pinnedSources).length > 0;
      if (flags.json) {
        console.log(JSON.stringify(hasPinned ? { ...report, pinnedMcpSources: mcp.pinnedSources } : report, null, 2));
      } else {
        console.log(`Factory:  ${report.factory.name} v${report.factory.version} (${report.factory.dialect})`);
        console.log(`Digest:   ${report.digest}`);
        console.log(`Valid:    ${report.valid} | Runnable here: ${report.runnable} | Static safe: ${report.safe}`);
        console.log(`Reads:    ${report.declaredReads.length ? report.declaredReads.join(', ') : '(none — zero egress)'}`);
        console.log(`Effects:  ${report.declaredEffects.length ? report.declaredEffects.map((e) => `${e.tool}[${e.effect}]`).join(', ') : '(none — read-only)'}`);
        for (const [src, tools] of Object.entries(mcp.pinnedSources)) {
          for (const [toolName, meta] of Object.entries(tools)) {
            console.log(`  MCP PIN:  ${src}:${toolName} [${meta.effect}] ${meta.digest}`);
          }
        }
        for (const e of report.errors) console.log(`  ERROR:    ${e}`);
        for (const m of report.missingCapabilities) console.log(`  MISSING:  [${m.kind}] ${m.id} — ${m.reason}`);
        for (const s of report.securityFindings) console.log(`  SECURITY: [${s.severity.toUpperCase()} ${s.rule}] ${s.file}: ${s.message} (${s.match})`);
        for (const w of report.warnings) console.log(`  WARN:     ${w}`);
      }
      exitCode = report.valid && report.safe ? 0 : 1;
    } finally {
      await mcp.closeAll();
    }
    process.exit(exitCode);
  }

  if (cmd === 'plan' || cmd === 'apply') {
    const target = positional[1];
    if (!target) throw new Error(`Usage: factory ${cmd} <path>`);
    const bundle = loadFactoryBundle(target);
    const inputs = loadInputJson(bundle.rootDir, flags['input-file']);
    const outDir = flags.out ? path.resolve(flags.out) : path.join(process.cwd(), '.factory-runs');
    const provider = typeof flags.provider === 'string' ? flags.provider : 'mock';
    const modelProvider = createModelProvider({ provider, model: typeof flags.model === 'string' ? flags.model : null });
    const signingKey = flags.sign ? generateEd25519KeyPair() : null;
    const mcp = await connectDownstreamMcpClients(flags);
    let exitCode = 0;

    try {
      const res = await runFactory(bundle, {
        mode: cmd,
        inputs,
        profile: mcp.profile,
        modelProvider,
        mockToolHandlers: mcp.toolHandlers,
        signingKey,
        allowNonHumanOverride: Boolean(flags['approve-all-non-human']),
        allowNonHumanExternal: Boolean(flags['allow-external-override']),
        checkpointDir: outDir
      });

      fs.mkdirSync(outDir, { recursive: true });
      const receiptPath = path.join(outDir, `${res.runId}.receipt.json`);
      const outputPath = path.join(outDir, `${res.runId}.output.json`);
      fs.writeFileSync(receiptPath, JSON.stringify(res.receipt, null, 2), 'utf8');
      fs.writeFileSync(outputPath, JSON.stringify(res.outputs, null, 2), 'utf8');
      let pubKeyPath = null;
      if (signingKey) {
        pubKeyPath = path.join(outDir, `${res.runId}.pub.pem`);
        fs.writeFileSync(pubKeyPath, signingKey.publicPem, 'utf8');
      }

      if (flags.json) {
        console.log(JSON.stringify({ ...res, receiptPath, outputPath, pubKeyPath }, null, 2));
      } else {
        printTerraformStylePlan(res, receiptPath, mcp.rawMcpArgs);
        if (pubKeyPath) console.log(`PubKey:    ${pubKeyPath}`);
      }

      if (res.status === 'waiting_approval') exitCode = 3;
      else if (res.status === 'flagged' && !flags['allow-flagged']) exitCode = 2;
      else if (res.status === 'failed' || res.status === 'refused') exitCode = 1;
      else exitCode = 0;
    } finally {
      await mcp.closeAll();
    }
    process.exit(exitCode);
  }

  if (cmd === 'resume') {
    const cpFile = positional[1];
    if (!cpFile) throw new Error('Usage: factory resume <checkpoint.json> --approve <intent_id:sha256>');
    const checkpoint = JSON.parse(fs.readFileSync(path.resolve(cpFile), 'utf8'));
    const bundle = loadFactoryBundle(checkpoint.factory_path);
    const principal = typeof flags.principal === 'string' ? flags.principal : 'user:cli-human';
    const signingKey = flags.sign ? generateEd25519KeyPair() : null;

    const approvals = [].concat(flags.approve || []).map((entry) => {
      const idx = entry.indexOf(':');
      if (idx < 0) throw new Error(`--approve requires <intent_id:sha256:...>, got "${entry}"`);
      return {
        intent_id: entry.slice(0, idx),
        payload_sha256: entry.slice(idx + 1),
        decision: 'approve',
        authority: 'human_approve',
        principal
      };
    });
    const denials = [].concat(flags.deny || []).map((id) => ({
      intent_id: id,
      decision: 'deny',
      principal
    }));

    const mcp = await connectDownstreamMcpClients(flags);
    let exitCode = 1;
    try {
      const res = await resumeCheckpoint(checkpoint, bundle, {
        decisions: [...approvals, ...denials],
        profile: mcp.profile,
        mockToolHandlers: mcp.toolHandlers,
        signingKey
      });
      const outDir = flags.out ? path.resolve(flags.out) : path.dirname(path.resolve(cpFile));
      fs.mkdirSync(outDir, { recursive: true });
      const receiptPath = path.join(outDir, `${res.runId}.final.receipt.json`);
      const outputPath = path.join(outDir, `${res.runId}.final.output.json`);
      fs.writeFileSync(receiptPath, JSON.stringify(res.receipt, null, 2), 'utf8');
      fs.writeFileSync(outputPath, JSON.stringify(res.outputs, null, 2), 'utf8');
      let pubKeyPath = null;
      if (signingKey) {
        pubKeyPath = path.join(outDir, `${res.runId}.final.pub.pem`);
        fs.writeFileSync(pubKeyPath, signingKey.publicPem, 'utf8');
      }

      if (flags.json) {
        console.log(JSON.stringify({ ...res, receiptPath, outputPath, pubKeyPath }, null, 2));
      } else {
        console.log(`Resumed:  ${res.runId} -> ${res.status}`);
        for (const e of res.stagedIntents) {
          console.log(`  - ${e.intent_id} ${e.tool} [${e.effect}] authority=${e.authority} principal=${e.principal} dispatched=${e.dispatched}`);
        }
        console.log(`Receipt:  ${receiptPath}`);
        if (pubKeyPath) console.log(`PubKey:   ${pubKeyPath}`);
      }
      exitCode = res.status === 'completed' ? 0 : res.status === 'waiting_approval' ? 3 : 1;
    } finally {
      await mcp.closeAll();
    }
    process.exit(exitCode);
  }

  if (cmd === 'verify-receipt') {
    const rFile = positional[1];
    if (!rFile) throw new Error('Usage: factory verify-receipt <receipt.json>');
    const receipt = JSON.parse(fs.readFileSync(path.resolve(rFile), 'utf8'));
    const expectedOutput = flags['output-file']
      ? JSON.parse(fs.readFileSync(path.resolve(flags['output-file']), 'utf8'))
      : undefined;
    const publicKeyPem = flags['public-key']
      ? fs.readFileSync(path.resolve(flags['public-key']), 'utf8')
      : null;
    const verification = verifyReceipt(receipt, { expectedOutput, publicKeyPem, requireSignature: Boolean(publicKeyPem) });
    console.log(JSON.stringify(verification, null, 2));
    process.exit(verification.valid ? 0 : 1);
  }

  if (cmd === 'wrap-skill') {
    const skillPath = positional[1];
    if (!skillPath) throw new Error('Usage: factory wrap-skill <SKILL.md> [--out <dir>]');
    const result = wrapSkillFile(skillPath, { outDir: flags.out });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.check.valid && result.check.safe ? 0 : 1);
  }

  if (cmd === 'export-mcp-registry') {
    const target = positional[1];
    if (!target) throw new Error('Usage: factory export-mcp-registry <path> [--namespace io.github.owner]');
    const bundle = loadFactoryBundle(target);
    const serverJson = exportMcpRegistryServerJson(bundle, {
      namespace: typeof flags.namespace === 'string' ? flags.namespace : 'io.github.example'
    });
    console.log(JSON.stringify(serverJson, null, 2));
    process.exit(0);
  }

  if (cmd === 'serve') {
    if (!flags.mcp) throw new Error('Usage: factory serve --mcp <path>');
    const server = createFactoryMcpServer(flags.mcp);
    server.startStdio();
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
