#!/usr/bin/env node
/**
 * Factory Protocol Core v1 Conformance Runner (zero external dependencies).
 * Verifies:
 *  1. Schema neutrality & Draft 2020-12 invariants (zero vendor-locked identifiers)
 *  2. Full 23-case Layer A + Layer B + Security + DSSE + Real Downstream MCP reference suite
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const schemaPath = path.join(ROOT, 'schemas', 'factory-core-v1.schema.json');
const refSchemaPath = path.join(ROOT, 'reference-js', 'schema', 'factory-core-v1.schema.json');

const schemaText = fs.readFileSync(schemaPath, 'utf8');
const refSchemaText = fs.readFileSync(refSchemaPath, 'utf8');
assert.equal(schemaText, refSchemaText, 'Root schema and reference-js schema must stay byte-identical');

const schema = JSON.parse(schemaText);
assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
assert.equal(schema.properties.spec.const, 'factory-protocol/v1');

// Neutrality check: zero vendor lock-in in spec, schema, neutral docs, or trial runbook
for (const rel of [
  'README.md',
  'SPEC.md',
  'GOVERNANCE.md',
  'SECURITY.md',
  'schemas/factory-core-v1.schema.json',
  'reference-js/trial-kit/EXTERNAL-TRIAL-GUIDE.md'
]) {
  const txt = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  assert.doesNotMatch(txt, /mindburn|factoryhub|app\.factoryhub\.tech|\bwarp\b/i, `Vendor string leaked into ${rel}`);
}

const suite = spawnSync(process.execPath, ['--test', 'test/*.test.mjs'], {
  cwd: path.join(ROOT, 'reference-js'),
  stdio: 'inherit'
});
process.exit(suite.status ?? 1);
