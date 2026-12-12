/**
 * Zero-dependency YAML 1.2 subset parser enforcing Factory Protocol Core v1 rules:
 * - No duplicate keys, no anchors/aliases/tags
 * - Bounded inline nesting depth (max 32)
 * - Supports block maps, block lists, inline maps/lists, quoted scalars,
 *   numbers/booleans/null, comments, and literal/folded block scalars (| and >).
 */

const MAX_INLINE_DEPTH = 32;

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function splitTopLevel(str, delimiter) {
  const parts = [];
  let cur = '';
  let depthBrace = 0;
  let depthBracket = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '{') depthBrace++;
      else if (ch === '}') depthBrace--;
      else if (ch === '[') depthBracket++;
      else if (ch === ']') depthBracket--;
      else if (ch === delimiter && depthBrace === 0 && depthBracket === 0) {
        parts.push(cur);
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim().length > 0 || parts.length > 0) parts.push(cur);
  return parts;
}

function findKeyColon(str) {
  let inSingle = false;
  let inDouble = false;
  let depthBrace = 0;
  let depthBracket = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '{') depthBrace++;
      else if (ch === '}') depthBrace--;
      else if (ch === '[') depthBracket++;
      else if (ch === ']') depthBracket--;
      else if (ch === ':' && depthBrace === 0 && depthBracket === 0) {
        if (i + 1 === str.length || str[i + 1] === ' ' || str[i + 1] === '\t') {
          return i;
        }
      }
    }
  }
  return -1;
}

function parseScalar(raw, lineNo, inlineDepth = 0) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^[&*!]/.test(s)) {
    throw new SyntaxError(`YAML anchors, aliases, and tags are forbidden (line ${lineNo})`);
  }
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    if (s.startsWith('"')) {
      return JSON.parse(s);
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    if (inlineDepth + 1 > MAX_INLINE_DEPTH) {
      throw new SyntaxError(`Inline nesting exceeds max depth ${MAX_INLINE_DEPTH} (line ${lineNo})`);
    }
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',').map((item) => parseScalar(item, lineNo, inlineDepth + 1));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    if (inlineDepth + 1 > MAX_INLINE_DEPTH) {
      throw new SyntaxError(`Inline nesting exceeds max depth ${MAX_INLINE_DEPTH} (line ${lineNo})`);
    }
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const pair of splitTopLevel(inner, ',')) {
      const idx = findKeyColon(pair);
      if (idx < 0) throw new SyntaxError(`Invalid inline map entry "${pair}" (line ${lineNo})`);
      const k = parseKey(pair.slice(0, idx), lineNo);
      if (Object.prototype.hasOwnProperty.call(obj, k)) {
        throw new SyntaxError(`Duplicate key "${k}" (line ${lineNo})`);
      }
      obj[k] = parseScalar(pair.slice(idx + 1), lineNo, inlineDepth + 1);
    }
    return obj;
  }
  if (/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(s)) {
    return Number(s);
  }
  return s;
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function parseKey(raw, lineNo) {
  const s = raw.trim();
  const key =
    (s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))
      ? String(parseScalar(s, lineNo))
      : s;
  if (FORBIDDEN_KEYS.has(key)) {
    throw new SyntaxError(`Forbidden prototype-pollution key "${key}" (line ${lineNo})`);
  }
  return key;
}

export function parseYaml(text) {
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawLines = normalized.split('\n');
  const lines = [];
  let docStarts = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i].replace(/\t/g, '  ');
    const trimmed = raw.trim();
    if (trimmed === '---') {
      docStarts++;
      if (docStarts > 1) throw new SyntaxError(`Multiple YAML documents are forbidden (line ${i + 1})`);
      continue;
    }
    if (trimmed === '...') break;
    const indent = raw.length - raw.trimStart().length;
    lines.push({ indent, raw, text: stripComment(raw).trimStart(), lineNo: i + 1 });
  }

  let pos = 0;

  function skipEmpty() {
    while (pos < lines.length && lines[pos].text === '') pos++;
  }

  function parseBlockScalar(parentIndent, style) {
    const mode = style[0]; // | or >
    const chomp = style.slice(1); // '', '-', '+'
    const blockLines = [];
    let baseIndent = null;
    while (pos < lines.length) {
      const cur = lines[pos];
      if (cur.raw.trim() === '') {
        blockLines.push('');
        pos++;
        continue;
      }
      if (cur.indent <= parentIndent) break;
      if (baseIndent === null) baseIndent = cur.indent;
      blockLines.push(cur.raw.slice(Math.min(baseIndent, cur.raw.length)));
      pos++;
    }
    let trailing = 0;
    while (blockLines.length > 0 && blockLines[blockLines.length - 1] === '') {
      blockLines.pop();
      trailing++;
    }
    let out = mode === '|' ? blockLines.join('\n') : blockLines.join(' ').replace(/ +/g, ' ');
    if (chomp === '+') out += '\n'.repeat(trailing + 1);
    else if (chomp !== '-') out += '\n';
    return out;
  }

  function parseNode(minIndent) {
    skipEmpty();
    if (pos >= lines.length || lines[pos].indent < minIndent) return null;
    const baseIndent = lines[pos].indent;
    if (lines[pos].text === '-' || lines[pos].text.startsWith('- ')) {
      return parseList(baseIndent);
    }
    return parseMap(baseIndent);
  }

  function parseList(baseIndent) {
    const arr = [];
    while (pos < lines.length) {
      skipEmpty();
      if (pos >= lines.length || lines[pos].indent !== baseIndent) break;
      const line = lines[pos];
      if (!(line.text === '-' || line.text.startsWith('- '))) break;
      const rest = line.text === '-' ? '' : line.text.slice(2);
      pos++;
      if (rest === '') {
        arr.push(parseNode(baseIndent + 1));
        continue;
      }
      if (/^[|>][-+]?$/.test(rest.trim())) {
        arr.push(parseBlockScalar(baseIndent, rest.trim()));
        continue;
      }
      const colonIdx = findKeyColon(rest);
      if (colonIdx > 0 && !rest.startsWith('"') && !rest.startsWith("'") && !rest.startsWith('{') && !rest.startsWith('[')) {
        const itemIndent = baseIndent + 2;
        const obj = {};
        const key = parseKey(rest.slice(0, colonIdx), line.lineNo);
        const valRaw = rest.slice(colonIdx + 1).trim();
        if (valRaw === '') {
          obj[key] = parseNode(itemIndent + 1);
        } else if (/^[|>][-+]?$/.test(valRaw)) {
          obj[key] = parseBlockScalar(itemIndent, valRaw);
        } else {
          obj[key] = parseScalar(valRaw, line.lineNo);
        }
        // Read sibling keys aligned under itemIndent
        while (pos < lines.length) {
          skipEmpty();
          if (pos >= lines.length || lines[pos].indent < itemIndent) break;
          if (lines[pos].indent > itemIndent) break;
          const sub = lines[pos];
          const subColon = findKeyColon(sub.text);
          if (subColon < 0) break;
          const sk = parseKey(sub.text.slice(0, subColon), sub.lineNo);
          if (Object.prototype.hasOwnProperty.call(obj, sk)) {
            throw new SyntaxError(`Duplicate key "${sk}" (line ${sub.lineNo})`);
          }
          const sv = sub.text.slice(subColon + 1).trim();
          pos++;
          if (sv === '') obj[sk] = parseNode(itemIndent + 1);
          else if (/^[|>][-+]?$/.test(sv)) obj[sk] = parseBlockScalar(itemIndent, sv);
          else obj[sk] = parseScalar(sv, sub.lineNo);
        }
        arr.push(obj);
      } else {
        arr.push(parseScalar(rest, line.lineNo));
      }
    }
    return arr;
  }

  function parseMap(baseIndent) {
    const obj = {};
    while (pos < lines.length) {
      skipEmpty();
      if (pos >= lines.length || lines[pos].indent !== baseIndent) break;
      const line = lines[pos];
      const colonIdx = findKeyColon(line.text);
      if (colonIdx < 0) {
        throw new SyntaxError(`Expected mapping key: value at line ${line.lineNo}: "${line.text}"`);
      }
      const key = parseKey(line.text.slice(0, colonIdx), line.lineNo);
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new SyntaxError(`Duplicate key "${key}" (line ${line.lineNo})`);
      }
      const valRaw = line.text.slice(colonIdx + 1).trim();
      pos++;
      if (valRaw === '') {
        skipEmpty();
        if (pos < lines.length && lines[pos].indent >= baseIndent && (lines[pos].indent > baseIndent || lines[pos].text.startsWith('- '))) {
          obj[key] = parseNode(lines[pos].indent);
        } else {
          obj[key] = null;
        }
      } else if (/^[|>][-+]?$/.test(valRaw)) {
        obj[key] = parseBlockScalar(baseIndent, valRaw);
      } else {
        obj[key] = parseScalar(valRaw, line.lineNo);
      }
    }
    return obj;
  }

  const result = parseNode(0);
  skipEmpty();
  if (pos < lines.length) {
    throw new SyntaxError(`Unexpected trailing content at line ${lines[pos].lineNo}: "${lines[pos].text}"`);
  }
  return result;
}
