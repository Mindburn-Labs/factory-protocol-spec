import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml } from './yaml.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_ROOT = path.resolve(__dirname, '..');

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sha256Prefixed(input) {
  return `sha256:${sha256Hex(input)}`;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeEngineIdentity() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ENGINE_ROOT, 'package.json'), 'utf8'));
  const srcDir = path.join(ENGINE_ROOT, 'src');
  const entries = fs.readdirSync(srcDir).filter((f) => f.endsWith('.mjs')).sort();
  const pairs = entries.map((name) => {
    const content = fs.readFileSync(path.join(srcDir, name), 'utf8').replace(/\r\n/g, '\n');
    return [`src/${name}`, sha256Hex(content)];
  });
  return {
    implementation: 'factory-protocol-core-js',
    version: pkg.version,
    digest: sha256Prefixed(canonicalJson(pairs))
  };
}

const MAX_BUNDLE_FILES = 200;
const MAX_BUNDLE_BYTES = 5 * 1024 * 1024; // 5 MiB

function isLikelyBinary(buf) {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function collectFiles(rootDir, rel = '', acc = [], stats = { bytes: 0 }) {
  const full = path.join(rootDir, rel);
  for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const childRel = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isSymbolicLink()) {
      throw new Error(`Symbolic links are forbidden inside a factory bundle: ${childRel}`);
    }
    if (entry.isDirectory()) {
      collectFiles(rootDir, childRel, acc, stats);
    } else if (entry.isFile()) {
      if (acc.length >= MAX_BUNDLE_FILES) {
        throw new Error(`Factory bundle exceeds max file limit (${MAX_BUNDLE_FILES}).`);
      }
      const rawBuf = fs.readFileSync(path.join(rootDir, childRel));
      stats.bytes += rawBuf.length;
      if (stats.bytes > MAX_BUNDLE_BYTES) {
        throw new Error(`Factory bundle exceeds max size limit (${MAX_BUNDLE_BYTES} bytes).`);
      }
      if (isLikelyBinary(rawBuf)) {
        acc.push({ path: childRel, binary: true, content: '', bytes: rawBuf });
      } else {
        const text = rawBuf.toString('utf8').replace(/\r\n/g, '\n');
        acc.push({ path: childRel, binary: false, content: text, bytes: Buffer.from(text, 'utf8') });
      }
    }
  }
  return acc;
}

/**
 * Loads either a single factory.yaml file or a factory directory,
 * returning normalized files, parsed manifest, and canonical SHA-256 bundle digest.
 */
export function loadFactoryBundle(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);

  let rootDir;
  let manifestRel;
  let files;

  if (stat.isFile()) {
    rootDir = path.dirname(resolved);
    manifestRel = path.basename(resolved);
    const content = fs.readFileSync(resolved, 'utf8').replace(/\r\n/g, '\n');
    files = [{ path: 'factory.yaml', binary: false, content, bytes: Buffer.from(content, 'utf8') }];
  } else if (stat.isDirectory()) {
    rootDir = resolved;
    manifestRel = 'factory.yaml';
    if (!fs.existsSync(path.join(rootDir, manifestRel))) {
      throw new Error(`Missing factory.yaml in directory: ${rootDir}`);
    }
    files = collectFiles(rootDir).sort((a, b) => a.path.localeCompare(b.path));
  } else {
    throw new Error(`Unsupported factory path: ${resolved}`);
  }

  const manifestFile = files.find((f) => f.path === 'factory.yaml');
  const manifest = parseYaml(manifestFile.content);

  // Exclude runtime sample inputs from canonical factory identity if marked sample-*.json
  const identityFiles = files
    .filter((f) => !/^sample-.*\.json$/.test(path.basename(f.path)))
    .sort((a, b) => a.path.localeCompare(b.path));

  const digestPairs = identityFiles.map((f) => [f.path, sha256Hex(f.bytes)]);
  const digest = sha256Prefixed(canonicalJson(digestPairs));

  const fileMap = new Map(files.map((f) => [f.path, f.content]));

  return {
    rootDir,
    manifestPath: path.join(rootDir, manifestRel),
    manifest,
    files: identityFiles,
    fileMap,
    digest
  };
}
