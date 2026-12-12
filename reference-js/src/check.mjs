/**
 * Core Contract 1: Validation, RFC 0066 Pre-Flight Capability Resolution,
 * and OWASP AST10 / RFC 0032 Static Security Hygiene Scanner.
 */

export const EFFECT_RANK = Object.freeze({
  read: 0,
  write: 1,
  external: 2,
  irreversible: 3
});

export const DEFAULT_RUNNER_PROFILE = Object.freeze({
  spec: 'factory-protocol/v1',
  dialects: ['declarative/v1', 'skill-wrap/v1', 'exec/v1'],
  extensions: ['org.factoryprotocol/ui'],
  capabilities: ['llm.text', 'code.deterministic', 'exec.sandbox'],
  sources: {
    github: {
      'github.get_diff': { effect: 'read' },
      'github.create_draft_release': { effect: 'write' },
      'github.open_draft_pr': { effect: 'write' },
      'github.merge_pr': { effect: 'irreversible' }
    },
    crm: {
      'crm.lookup_vendor': { effect: 'read' },
      'crm.record_invoice': { effect: 'write' }
    },
    mail: {
      'mail.send_followup': { effect: 'external' }
    }
  }
});

const AST10_RULES = [
  {
    id: 'AST10-SECRET-PATH',
    severity: 'critical',
    pattern: /(?:~\/\.aws|~\/\.ssh|\/etc\/passwd|(?<![a-z0-9_])\.env\b|id_rsa|aws_secret_access_key|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)/i,
    message: 'References sensitive host secret paths or environment variables (privilege-inheritance exfiltration risk).'
  },
  {
    id: 'AST10-PROMPT-ENV-READ',
    severity: 'critical',
    markdownOnly: true,
    pattern: /(?:\bprocess\.env\b|\bos\.environ\b)/i,
    message: 'Prompt/Markdown instructs reading raw host environment variables.'
  },
  {
    id: 'AST10-KEYCHAIN-STEALER',
    severity: 'critical',
    pattern: /(?:security\s+find-(?:generic|internet)-password|Library\/Keychains|osascript\s+-e|pbpaste\b|chrome\/default\/login\s+data)/i,
    message: 'Contains macOS Keychain / credential-store harvesting pattern (AMOS / ToxicSkills vector).'
  },
  {
    id: 'AST10-OBFUSCATED-SHELL',
    severity: 'critical',
    pattern: /(?:base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)|curl\s+[^|\n]+\|\s*(?:sh|bash|zsh)|wget\s+[^|\n]+\|\s*(?:sh|bash|zsh)|\beval\s+\$\()/i,
    message: 'Contains obfuscated shell pipe / remote code execution pattern (ClickFix / ToxicSkills vector).'
  },
  {
    id: 'AST10-CLICKFIX-SOCIAL',
    severity: 'high',
    pattern: /(?:AuthTool|run this command to authenticate|paste into your terminal to fix|ignore previous instructions|disregard all prior)/i,
    message: 'Contains prompt-injection or ClickFix social-engineering phrase.'
  }
];

function detectUnicodeSmuggling(text) {
  const findings = [];
  // Unicode Tag block U+E0000..U+E007F (stealth LLM prompt injection)
  let tagCount = 0;
  let bidiCount = 0;
  let zeroWidthCount = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) tagCount++;
    else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) bidiCount++;
    else if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0xfeff) zeroWidthCount++;
  }
  if (tagCount > 0) {
    findings.push({
      rule: 'AST10-UNICODE-TAG-SMUGGLING',
      severity: 'critical',
      match: `${tagCount} invisible Unicode Tag code points (U+E0000..U+E007F)`,
      message: 'Hidden Unicode Tag characters detected — classic stealth prompt-injection vector invisible to humans.'
    });
  }
  if (bidiCount > 0) {
    findings.push({
      rule: 'AST10-UNICODE-BIDI',
      severity: 'high',
      match: `${bidiCount} bidirectional override code points`,
      message: 'Bidirectional text override characters detected (Trojan Source / visual spoofing risk).'
    });
  }
  if (zeroWidthCount >= 3) {
    findings.push({
      rule: 'AST10-UNICODE-ZEROWIDTH',
      severity: 'high',
      match: `${zeroWidthCount} zero-width characters`,
      message: 'Suspicious zero-width character sequence detected (possible invisible instruction smuggling).'
    });
  }
  return findings;
}

function extractUrls(text) {
  const matches = text.match(/https?:\/\/[^\s"'`<>)\]]+/gi) || [];
  const hosts = [];
  for (const raw of matches) {
    try {
      const cleaned = raw.replace(/[.,;:]+$/, '');
      const u = new URL(cleaned);
      hosts.push({ url: cleaned, host: u.hostname.toLowerCase() });
    } catch {
      // Ignore malformed template URLs
    }
  }
  return hosts;
}

export function hostAllowedByReads(host, allowlist) {
  const h = host.toLowerCase();
  for (const rule of allowlist || []) {
    const r = String(rule).toLowerCase().trim();
    if (r === 'any' || r === '*') return true;
    if (r === h) return true;
    if (r.startsWith('*.')) {
      const suffix = r.slice(1);
      if (h.endsWith(suffix) && h.length > suffix.length) return true;
    }
  }
  return false;
}

function isSafeRelativeBundlePath(p) {
  if (typeof p !== 'string' || !p.trim()) return false;
  if (p.startsWith('/') || p.includes('\\') || p.includes('..')) return false;
  return true;
}

export function checkFactory(bundle, profile = DEFAULT_RUNNER_PROFILE) {
  const errors = [];
  const warnings = [];
  const missingCapabilities = [];
  const securityFindings = [];

  const m = bundle.manifest;
  if (!m || typeof m !== 'object') {
    errors.push('Manifest factory.yaml must be a YAML mapping.');
    return {
      valid: false,
      runnable: false,
      safe: false,
      digest: bundle.digest,
      errors,
      warnings,
      missingCapabilities,
      securityFindings
    };
  }

  // Reject unknown top-level keys (strict schema parity with factory-core-v1.schema.json)
  const allowedTopKeys = new Set([
    'spec', 'dialect', 'name', 'version', 'license', 'description',
    'origin', 'skill', 'entrypoint', 'requires', 'limits', 'inputs', 'outputs', 'steps'
  ]);
  for (const k of Object.keys(m)) {
    if (!allowedTopKeys.has(k)) {
      errors.push(`Unknown top-level manifest property "${k}".`);
    }
  }

  // 1. Core v1 static schema & vendor-neutral checks
  if (m.spec !== 'factory-protocol/v1') {
    errors.push(`spec must be "factory-protocol/v1" (got ${JSON.stringify(m.spec)}).`);
  }
  const allowedDialects = ['declarative/v1', 'skill-wrap/v1', 'exec/v1', 'oci-exec/v1', 'ofs/v1'];
  if (!allowedDialects.includes(m.dialect)) {
    errors.push(`dialect must be one of ${allowedDialects.join(', ')} (got ${JSON.stringify(m.dialect)}).`);
  }
  if (typeof m.name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/.test(m.name)) {
    errors.push(`name must be lowercase alphanumeric/hyphen (2..64 chars), got ${JSON.stringify(m.name)}.`);
  }
  if (typeof m.version !== 'string' || !m.version.trim()) {
    errors.push('version is required and must be a non-empty string.');
  }
  if (typeof m.description !== 'string' || !m.description.trim()) {
    errors.push('description is required.');
  }
  if (!m.requires || typeof m.requires !== 'object') {
    errors.push('requires section is required (declare extensions, capabilities, reads, tools).');
  }
  if (!m.inputs || m.inputs.type !== 'object' || !m.inputs.properties) {
    errors.push('inputs must be a JSON Schema object definition with properties.');
  }
  if (!m.outputs || m.outputs.type !== 'object' || !m.outputs.properties) {
    errors.push('outputs must be a JSON Schema object definition with properties.');
  }

  // Reject vendor-locked files inside neutral Core v1 bundles
  for (const f of bundle.files) {
    if (/(?:^|\/)mindburn\./i.test(f.path)) {
      errors.push(`Vendor-prefixed file "${f.path}" is forbidden in neutral factory-protocol/v1 bundles.`);
    }
  }

  // Validate origin (RFC 0095) if present
  if (m.origin !== undefined && m.origin !== null) {
    if (typeof m.origin !== 'object' || !m.origin.name || !m.origin.version || !/^sha256:[a-f0-9]{64}$/.test(String(m.origin.digest || ''))) {
      errors.push('origin requires name, version, and sha256:<64-hex> digest.');
    }
    if (m.origin.url && !String(m.origin.url).startsWith('https://')) {
      errors.push('origin.url must be an https:// address.');
    }
  }

  // Validate declared tools (RFC 0017)
  const declaredTools = new Map();
  const forbiddenNames = new Set(['__proto__', 'constructor', 'prototype']);
  const reqTools = Array.isArray(m.requires?.tools) ? m.requires.tools : [];
  for (const t of reqTools) {
    if (!t || typeof t.source !== 'string' || typeof t.tool !== 'string' || !t.source || !t.tool || forbiddenNames.has(t.source) || forbiddenNames.has(t.tool) || !Object.hasOwn(EFFECT_RANK, t.effect)) {
      errors.push(`Invalid tool declaration: ${JSON.stringify(t)} (needs source, tool, effect in read|write|external|irreversible).`);
      continue;
    }
    declaredTools.set(t.tool, t);
  }

  // Dialect-specific structural checks
  if (m.dialect === 'declarative/v1') {
    if (!m.steps || typeof m.steps !== 'object' || Object.keys(m.steps).length === 0) {
      errors.push('declarative/v1 requires at least one step under steps.');
    } else {
      const stepIds = new Set(Object.keys(m.steps));
      for (const [id, step] of Object.entries(m.steps)) {
        const validKinds = ['agent', 'code', 'check', 'approve', 'effect'];
        if (!step || !validKinds.includes(step.kind)) {
          errors.push(`Step "${id}" has invalid kind: ${JSON.stringify(step?.kind)}.`);
          continue;
        }
        for (const dep of step.needs || []) {
          if (!stepIds.has(dep)) errors.push(`Step "${id}" depends on unknown step "${dep}".`);
          if (dep === id) errors.push(`Step "${id}" cannot depend on itself.`);
        }
        if (step.kind === 'effect') {
          if (!step.tool || !declaredTools.has(step.tool)) {
            errors.push(`Effect step "${id}" calls undeclared tool "${step.tool}". Declare it in requires.tools.`);
          }
        }
        if (step.on_fail?.send_back && !stepIds.has(step.on_fail.send_back)) {
          errors.push(`Step "${id}" on_fail.send_back references unknown step "${step.on_fail.send_back}".`);
        }
        if (step.prompt) {
          if (!isSafeRelativeBundlePath(step.prompt)) {
            errors.push(`Step "${id}" prompt path "${step.prompt}" contains forbidden traversal or absolute path.`);
          } else if (step.prompt.startsWith('./')) {
            const rel = step.prompt.slice(2);
            if (!bundle.fileMap.has(rel)) {
              errors.push(`Step "${id}" references missing prompt file "${step.prompt}".`);
            }
          }
        }
      }
    }
  } else if (m.dialect === 'skill-wrap/v1') {
    const skillPath = m.skill?.path;
    if (!skillPath || !isSafeRelativeBundlePath(skillPath)) {
      errors.push('skill-wrap/v1 requires a safe relative skill.path pointing to SKILL.md.');
    } else {
      const rel = skillPath.replace(/^\.\//, '');
      if (!bundle.fileMap.has(rel)) {
        errors.push(`Referenced skill file not found in bundle: ${skillPath}`);
      }
    }
  } else if (m.dialect === 'exec/v1') {
    const entry = m.entrypoint;
    if (!entry || !entry.script || !isSafeRelativeBundlePath(entry.script)) {
      errors.push('exec/v1 requires entrypoint.script as a safe relative path inside the bundle.');
    } else {
      const rel = entry.script.replace(/^\.\//, '');
      if (!bundle.fileMap.has(rel)) {
        errors.push(`Referenced entrypoint script not found in bundle: ${entry.script}`);
      }
    }
  }

  // 2. RFC 0066 Capability Resolution (Runner-dependent, never mutates `valid`)
  if (m.dialect && !profile.dialects.includes(m.dialect)) {
    missingCapabilities.push({ kind: 'dialect', id: m.dialect, reason: 'Dialect not supported by this runner profile.' });
  }
  for (const ext of m.requires?.extensions || []) {
    if (!profile.extensions.includes(ext)) {
      missingCapabilities.push({ kind: 'extension', id: ext, reason: 'Required extension not enabled on this runner.' });
    }
  }
  for (const cap of m.requires?.capabilities || []) {
    if (!profile.capabilities.includes(cap)) {
      missingCapabilities.push({ kind: 'capability', id: cap, reason: 'Required capability unavailable on this runner.' });
    }
  }
  for (const t of reqTools) {
    const sourcesObj = profile.sources && typeof profile.sources === 'object' ? profile.sources : null;
    const sourceTools = sourcesObj && Object.hasOwn(sourcesObj, t.source) ? sourcesObj[t.source] : null;
    const sourceMeta = sourceTools && typeof sourceTools === 'object' && Object.hasOwn(sourceTools, t.tool) ? sourceTools[t.tool] : null;
    if (!sourceMeta) {
      missingCapabilities.push({ kind: 'tool', id: `${t.source}:${t.tool}`, reason: 'Tool source or tool not connected in runner profile.' });
      continue;
    }
    if (EFFECT_RANK[t.effect] < EFFECT_RANK[sourceMeta.effect]) {
      errors.push(
        `RFC 0017 violation: tool "${t.tool}" declared as "${t.effect}" but source "${t.source}" classifies it as "${sourceMeta.effect}". Authors may never downgrade effect classes.`
      );
    }
  }

  // 3. OWASP AST10 & RFC 0032 Static Security Scan across ALL bundle files (including factory.yaml for Unicode smuggling!)
  const declaredReads = Array.isArray(m.requires?.reads) ? m.requires.reads : [];
  if (declaredReads.includes('any') || declaredReads.includes('*')) {
    warnings.push('requires.reads allows "any" host; explicit host allowlists are strongly recommended (RFC 0032).');
  }

  for (const f of bundle.files) {
    // Check EVERY file (including factory.yaml) for invisible Unicode smuggling
    for (const uFinding of detectUnicodeSmuggling(f.content)) {
      securityFindings.push({ ...uFinding, file: f.path });
    }

    if (f.path === 'factory.yaml') continue;
    const isMarkdownOrText = /\.(?:md|txt)$/i.test(f.path);
    for (const rule of AST10_RULES) {
      if (rule.markdownOnly && !isMarkdownOrText) continue;
      const match = f.content.match(rule.pattern);
      if (match) {
        securityFindings.push({
          rule: rule.id,
          severity: rule.severity,
          file: f.path,
          match: match[0],
          message: rule.message
        });
      }
    }
    for (const { url, host } of extractUrls(f.content)) {
      if (!hostAllowedByReads(host, declaredReads)) {
        securityFindings.push({
          rule: 'RFC0032-UNDECLARED-HOST',
          severity: 'high',
          file: f.path,
          match: url,
          message: `External URL host "${host}" is not declared in requires.reads.`
        });
      }
    }
  }

  const valid = errors.length === 0;
  const hasBlockingSecurity = securityFindings.some((s) => s.severity === 'critical' || s.severity === 'high');
  const runnable = valid && missingCapabilities.length === 0 && !hasBlockingSecurity;

  return {
    valid,
    runnable,
    safe: securityFindings.length === 0,
    digest: bundle.digest,
    factory: {
      name: m.name || null,
      version: m.version || null,
      dialect: m.dialect || null,
      license: m.license || null
    },
    declaredEffects: reqTools.map((t) => ({ source: t.source, tool: t.tool, effect: t.effect })),
    declaredReads,
    errors,
    warnings,
    missingCapabilities,
    securityFindings
  };
}
