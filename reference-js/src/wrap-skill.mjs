import fs from 'node:fs';
import path from 'node:path';
import { parseYaml } from './yaml.mjs';
import { loadFactoryBundle } from './bundle.mjs';
import { checkFactory } from './check.mjs';

/**
 * Wraps any existing agentskills.io SKILL.md into a permission-declared
 * Layer A factory.yaml (dialect: skill-wrap/v1) and immediately runs
 * OWASP AST10 + RFC 0032 static checks.
 */
export function wrapSkillFile(skillPath, { outDir } = {}) {
  const resolved = path.resolve(skillPath);
  const raw = fs.readFileSync(resolved, 'utf8').replace(/\r\n/g, '\n');

  let frontmatter = {};
  let body = raw;
  const fmMatch = raw.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (fmMatch) {
    frontmatter = parseYaml(fmMatch[1]) || {};
    body = fmMatch[2];
  }

  const rawName = String(frontmatter.name || path.basename(path.dirname(resolved)) || 'wrapped-skill');
  const name = rawName
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'wrapped-skill';

  const description = String(frontmatter.description || `Wrapped Agent Skill from ${path.basename(resolved)}`).trim();

  // Extract candidate external hosts (reported for explicit review; NOT auto-trusted)
  const detectedHosts = new Set();
  for (const m of body.match(/https?:\/\/[^\s"'`<>)\]]+/gi) || []) {
    try {
      detectedHosts.add(new URL(m.replace(/[.,;:]+$/, '')).hostname.toLowerCase());
    } catch {
      // ignore
    }
  }

  const manifestYaml = [
    `spec: factory-protocol/v1`,
    `dialect: skill-wrap/v1`,
    `name: ${name}`,
    `version: "0.1.0"`,
    `license: Apache-2.0`,
    `description: ${JSON.stringify(description)}`,
    ``,
    `skill:`,
    `  path: ./SKILL.md`,
    ``,
    `requires:`,
    `  extensions: []`,
    `  capabilities: [llm.text]`,
    `  reads: [] # Zero-trust default (RFC 0032). Detected hosts requiring explicit review: ${JSON.stringify([...detectedHosts])}`,
    `  tools: [] # Declare exact MCP tools & effect classes (read|write|external|irreversible) before running.`,
    ``,
    `limits:`,
    `  max_steps: 8`,
    `  max_cost_usd: 0.25`,
    ``,
    `inputs:`,
    `  type: object`,
    `  required: [task_input]`,
    `  properties:`,
    `    task_input: { type: string }`,
    ``,
    `outputs:`,
    `  type: object`,
    `  required: [result]`,
    `  properties:`,
    `    result: { type: string }`,
    ``
  ].join('\n');

  const targetDir = outDir ? path.resolve(outDir) : path.dirname(resolved);
  fs.mkdirSync(targetDir, { recursive: true });
  if (path.resolve(targetDir, 'SKILL.md') !== resolved) {
    fs.writeFileSync(path.join(targetDir, 'SKILL.md'), raw, 'utf8');
  }
  const manifestPath = path.join(targetDir, 'factory.yaml');
  fs.writeFileSync(manifestPath, manifestYaml, 'utf8');

  const bundle = loadFactoryBundle(targetDir);
  const report = checkFactory(bundle);

  return {
    outDir: targetDir,
    manifestPath,
    detectedHosts: [...detectedHosts],
    check: report
  };
}
