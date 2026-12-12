import dns from 'node:dns/promises';
import { canonicalJson, sha256Hex, sha256Prefixed } from './bundle.mjs';
import { DEFAULT_RUNNER_PROFILE, EFFECT_RANK, hostAllowedByReads } from './check.mjs';

const MAX_REDIRECTS = 5;

function isBlockedIpv4Octets(a, b) {
  if (a === 0 || a === 10 || a === 127) return true; // unspecified, RFC1918, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale / cloud internal (RFC 6598)
  if (a === 169 && b === 254) return true; // link-local & AWS/GCP/Azure metadata SSRF
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a >= 224) return true; // multicast / reserved
  return false;
}

/**
 * Blocks SSRF targets across IPv4, IPv6, IPv4-mapped IPv6 (e.g. [::ffff:a9fe:a9fe], [::ffff:127.0.0.1]),
 * CGNAT 100.64.0.0/10, loopback, link-local / cloud metadata 169.254.169.254, and localhost.
 */
export function isBlockedPrivateOrMetadataHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h === '0.0.0.0' || h === '::1' || h === '::') {
    return true;
  }

  // IPv4-mapped IPv6 in hex form produced by WHATWG URL parser: ::ffff:a9fe:a9fe or ::ffff:7f00:1
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    const a = (hi >> 8) & 0xff;
    const b = hi & 0xff;
    return isBlockedIpv4Octets(a, b) || (a === 0 && b === 0 && lo === 0);
  }

  // IPv4-mapped IPv6 in dotted form: ::ffff:169.254.169.254
  const mappedDot = h.match(/^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (mappedDot) {
    return isBlockedIpv4Octets(Number(mappedDot[1]), Number(mappedDot[2]));
  }

  // IPv6 ULA (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
  if (/^(?:fc|fd|fe[89ab]|ff)[0-9a-f]{0,2}:/i.test(h)) return true;

  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    return isBlockedIpv4Octets(Number(ipv4[1]), Number(ipv4[2]));
  }

  return false;
}

/**
 * Computes the canonical approval digest binding tool + source + effect + target + payload.
 * Defeats both payload tampering AND tool/effect-class swapping inside checkpoints!
 */
export function computeIntentDigest(intent) {
  return sha256Prefixed(
    canonicalJson({
      source: intent.source,
      tool: intent.tool,
      effect: intent.effect,
      target: intent.target,
      payload: intent.payload
    })
  );
}

/**
 * Core Contract 2:
 * - RFC 0032 Zero-Exfiltration & Anti-SSRF Egress Proxy (with IPv4-mapped IPv6, DNS rebinding & redirect caps)
 * - RFC 0017 Split-Privilege Host MCP Policy Proxy
 * - TOCTOU-Safe Approval Hash Verification binding tool + source + effect + target + payload
 */
export class HostPolicyProxy {
  constructor({ manifest, runId, mode, userInputUrls = [], profile = DEFAULT_RUNNER_PROFILE, mockToolHandlers = {}, mockWebResponses = {} }) {
    this.manifest = manifest;
    this.runId = runId;
    this.mode = mode; // 'plan' | 'apply'
    this.profile = profile;
    this.declaredReads = Array.isArray(manifest.requires?.reads) ? manifest.requires.reads : [];
    this.userInputUrls = new Set(userInputUrls);
    this.discoveredLinks = new Set();
    this.declaredTools = new Map((manifest.requires?.tools || []).map((t) => [t.tool, t]));
    this.mockToolHandlers = mockToolHandlers;
    this.mockWebResponses = mockWebResponses;

    this.reads = [];
    this.stagedIntents = [];
    this.dispatchedResults = new Map();
    this.intentCounter = 0;
  }

  async egressFetch(url, { mock = true, redirectCount = 0 } = {}) {
    if (redirectCount > MAX_REDIRECTS) {
      const reason = `RFC 0032 policy blocked redirect chain exceeding max ${MAX_REDIRECTS} hops.`;
      this.reads.push({ url, allowed_by: 'blocked', status: 403, reason });
      return { ok: false, blocked: true, reason };
    }

    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      this.reads.push({ url, allowed_by: 'blocked', status: 0, reason: 'Invalid URL' });
      return { ok: false, blocked: true, reason: 'Invalid URL' };
    }

    if (parsed.protocol !== 'https:') {
      const reason = `RFC 0032 policy blocked non-HTTPS scheme "${parsed.protocol}".`;
      this.reads.push({ url, allowed_by: 'blocked', status: 403, reason });
      return { ok: false, blocked: true, reason };
    }

    if (parsed.username || parsed.password) {
      const reason = 'RFC 0032 policy blocked URL with embedded credentials/userinfo.';
      this.reads.push({ url, allowed_by: 'blocked', status: 403, reason });
      return { ok: false, blocked: true, reason };
    }

    const host = parsed.hostname.toLowerCase();
    if (isBlockedPrivateOrMetadataHost(host)) {
      const reason = `SSRF protection blocked private, loopback, CGNAT, or cloud-metadata host "${host}".`;
      this.reads.push({ url, allowed_by: 'blocked', status: 403, reason });
      return { ok: false, blocked: true, reason };
    }

    let allowedBy = null;
    if (this.userInputUrls.has(url)) {
      allowedBy = 'user_input';
    } else if (this.discoveredLinks.has(url)) {
      allowedBy = 'discovered_link';
    } else if (hostAllowedByReads(host, this.declaredReads)) {
      allowedBy = 'requires.reads';
    }

    if (!allowedBy) {
      const entry = {
        url,
        allowed_by: 'blocked',
        status: 403,
        reason: `RFC 0032 egress policy blocked undeclared host "${host}".`
      };
      this.reads.push(entry);
      return { ok: false, blocked: true, reason: entry.reason };
    }

    let body;
    let status = 200;
    if (mock || Object.prototype.hasOwnProperty.call(this.mockWebResponses, url)) {
      body = this.mockWebResponses[url] ?? `{"url":${JSON.stringify(url)},"source":"mock-egress"}`;
    } else {
      // DNS Rebinding defense: verify EVERY resolved A/AAAA record before connecting!
      const resolvedIps = await dns.lookup(host, { all: true });
      for (const rec of resolvedIps) {
        if (isBlockedPrivateOrMetadataHost(rec.address)) {
          const reason = `DNS rebinding protection blocked host "${host}" resolving to private IP "${rec.address}".`;
          this.reads.push({ url, allowed_by: 'blocked', status: 403, reason });
          return { ok: false, blocked: true, reason };
        }
      }

      const res = await fetch(url, { redirect: 'manual' });
      status = res.status;
      if (status >= 300 && status < 400 && res.headers.get('location')) {
        const nextUrl = new URL(res.headers.get('location'), url).toString();
        return this.egressFetch(nextUrl, { mock: false, redirectCount: redirectCount + 1 });
      }
      body = await res.text();
    }

    for (const link of body.match(/https?:\/\/[^\s"'`<>)\]]+/gi) || []) {
      this.discoveredLinks.add(link.replace(/[.,;:]+$/, ''));
    }

    this.reads.push({ url, allowed_by: allowedBy, status });

    return {
      ok: true,
      blocked: false,
      status,
      raw: body,
      isolated: `<untrusted_data source="${url}" allowed_by="${allowedBy}">\n${body}\n</untrusted_data>`
    };
  }

  supersedeIntentsFromSteps(stepIds) {
    const idSet = new Set(stepIds);
    for (const intent of this.stagedIntents) {
      if (intent.step_id && idSet.has(intent.step_id) && !intent.dispatched) {
        intent.superseded = true;
        intent.authority = 'superseded';
      }
    }
  }

  get activeStagedIntents() {
    return this.stagedIntents.filter((i) => !i.superseded);
  }

  resolveToolPolicy(toolName) {
    const decl = this.declaredTools.get(toolName);
    if (!decl) {
      throw new Error(`Policy denial: tool "${toolName}" is not declared in requires.tools.`);
    }
    const sourceMeta = this.profile.sources?.[decl.source]?.[toolName];
    if (!sourceMeta) {
      throw new Error(`Policy denial: tool "${toolName}" is unavailable on source "${decl.source}".`);
    }
    const effectiveClass =
      EFFECT_RANK[sourceMeta.effect] > EFFECT_RANK[decl.effect] ? sourceMeta.effect : decl.effect;
    return { decl, effectiveClass };
  }

  async callTool(toolName, payload, { target = '', rationale = '', stepId = null, dependsOnMutation = false } = {}) {
    const { decl, effectiveClass } = this.resolveToolPolicy(toolName);

    if (effectiveClass === 'read') {
      const handler = this.mockToolHandlers[toolName];
      const result = handler ? await handler(payload) : { ok: true, tool: toolName, read: true, payload };
      this.reads.push({
        url: `mcp://${decl.source}/${toolName}`,
        allowed_by: 'requires.tools',
        status: 200
      });
      return { staged: false, result };
    }

    this.intentCounter++;
    const intentId = `eff_${String(this.intentCounter).padStart(2, '0')}`;
    const resolvedTarget = target || payload?.target || payload?.to || payload?.repo || decl.source;

    const intent = {
      intent_id: intentId,
      step_id: stepId,
      source: decl.source,
      tool: toolName,
      effect: effectiveClass,
      target: resolvedTarget,
      payload,
      payload_sha256: '',
      idempotency_key: '',
      rationale,
      simulation_level: dependsOnMutation ? 'unsimulated_dependency' : 'terminal_write_staged',
      superseded: false,
      authority: this.mode === 'plan' ? 'plan_only' : 'pending_approval',
      principal: null,
      dispatched: false,
      dispatch_result: null
    };

    // Bind approval digest to { source, tool, effect, target, payload }
    intent.payload_sha256 = computeIntentDigest(intent);
    intent.idempotency_key = sha256Prefixed(`${this.runId}:${intentId}:${intent.payload_sha256}`);

    this.stagedIntents.push(intent);
    return {
      staged: true,
      intent,
      simulated_response: {
        status: this.mode === 'plan' ? 'planned_no_dispatch' : 'staged_awaiting_approval',
        intent_id: intentId,
        payload_sha256: intent.payload_sha256
      }
    };
  }

  /**
   * Dispatches an approved EffectIntent using host-side authority:
   * 1. Re-validates `intent.tool` and `intent.effect` against manifest + source registry (defeats checkpoint tool/effect swapping!)
   * 2. Recomputes canonical digest over { source, tool, effect, target, payload } (defeats TOCTOU checkpoint tampering!)
   * 3. Verifies approvalHash matches recomputed digest byte-for-byte
   */
  async dispatchApprovedIntent(intent, { approvalHash, authority, principal, allowNonHumanExternal = false }) {
    if (intent.superseded) {
      throw new Error(`Policy denial: intent ${intent.intent_id} was superseded by a later retry and cannot be dispatched.`);
    }
    if (intent.dispatched) {
      return { alreadyDispatched: true, result: intent.dispatch_result };
    }

    // Re-validate tool & effect class against manifest + source registry on dispatch/resume!
    const { decl, effectiveClass } = this.resolveToolPolicy(intent.tool);
    if (intent.source !== decl.source || EFFECT_RANK[intent.effect] < EFFECT_RANK[effectiveClass]) {
      throw new Error(
        `Checkpoint policy tampering detected on ${intent.intent_id}: tool "${intent.tool}" cannot run as "${intent.source}/${intent.effect}" (requires "${decl.source}/${effectiveClass}").`
      );
    }

    // TOCTOU Defense: recompute canonical digest binding tool + source + effect + target + payload
    const actualDigest = computeIntentDigest(intent);
    if (actualDigest !== intent.payload_sha256) {
      throw new Error(
        `Checkpoint tampering detected on ${intent.intent_id}: stored hash is ${intent.payload_sha256}, but live intent hashes to ${actualDigest}.`
      );
    }
    if (approvalHash !== actualDigest) {
      throw new Error(
        `Hash mismatch on approval for ${intent.intent_id}: expected ${actualDigest}, got ${approvalHash}. Approval rejected.`
      );
    }
    if (authority === 'cli_override' && !allowNonHumanExternal && (effectiveClass === 'external' || effectiveClass === 'irreversible')) {
      throw new Error(
        `Policy denial: non-human cli_override is forbidden on "${effectiveClass}" effect "${intent.tool}" without explicit opt-in or Operating Envelope.`
      );
    }

    const handler = this.mockToolHandlers[intent.tool];
    const result = handler
      ? await handler(intent.payload, { idempotencyKey: intent.idempotency_key })
      : {
          ok: true,
          dispatched_by: 'host-policy-gatekeeper',
          tool: intent.tool,
          target: intent.target,
          idempotency_key: intent.idempotency_key,
          receipt_ref: `disp_${sha256Hex(intent.idempotency_key).slice(0, 12)}`
        };

    intent.authority = authority;
    intent.principal = principal;
    intent.dispatched = true;
    intent.dispatch_result = result;
    this.dispatchedResults.set(intent.intent_id, result);
    return { alreadyDispatched: false, result };
  }
}
