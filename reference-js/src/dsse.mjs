import crypto from 'node:crypto';
import { canonicalJson, sha256Hex, sha256Prefixed } from './bundle.mjs';

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const FACTORY_PREDICATE_TYPE = 'https://factoryprotocol.org/receipt/v1';

/**
 * Computes DSSEv1 Pre-Authentication Encoding (PAE) per ITE-5:
 * "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload
 */
export function dssePae(payloadType, payloadBytes) {
  const typeBytes = Buffer.from(payloadType, 'utf8');
  const header = Buffer.from(`DSSEv1 ${typeBytes.length} ${payloadType} ${payloadBytes.length} `, 'utf8');
  return Buffer.concat([header, payloadBytes]);
}

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const keyid = sha256Prefixed(publicPem);
  return { keyid, publicPem, privatePem };
}

/**
 * Builds a strict in-toto Statement v1 (EXACTLY 4 top-level fields:
 * _type, subject, predicateType, predicate) wrapped inside a standard
 * DSSE v1 Envelope (payloadType: "application/vnd.in-toto+json").
 *
 * When `signingKey` ({ keyid, privatePem }) is supplied, signs DSSEv1 PAE with Ed25519.
 */
export function buildDsseReceipt({ outputs, predicate, signingKey = null }) {
  const outputDigest = sha256Hex(canonicalJson(outputs ?? {}));
  const statement = {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [{ name: 'output.json', digest: { sha256: outputDigest } }],
    predicateType: FACTORY_PREDICATE_TYPE,
    predicate
  };

  const payloadJson = canonicalJson(statement);
  const payloadBytes = Buffer.from(payloadJson, 'utf8');
  const payloadBase64 = payloadBytes.toString('base64');

  const signatures = [];
  if (signingKey?.privatePem) {
    const pae = dssePae(DSSE_PAYLOAD_TYPE, payloadBytes);
    const sigBytes = crypto.sign(null, pae, signingKey.privatePem);
    signatures.push({
      keyid: signingKey.keyid || 'ephemeral-ed25519',
      sig: sigBytes.toString('base64')
    });
  }

  return {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: payloadBase64,
    signatures
  };
}

export function decodeDsseStatement(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('DSSE envelope must be a JSON object.');
  }
  const payloadBytes = Buffer.from(String(envelope.payload || ''), 'base64');
  const statement = JSON.parse(payloadBytes.toString('utf8'));
  return { statement, payloadBytes };
}

function nonEmptyTrimmed(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function validSubjectEntry(item) {
  return item !== null
    && typeof item === 'object'
    && !Array.isArray(item)
    && nonEmptyTrimmed(item.name)
    && item.digest !== null
    && typeof item.digest === 'object'
    && !Array.isArray(item.digest)
    && typeof item.digest.sha256 === 'string'
    && /^[a-f0-9]{64}$/.test(item.digest.sha256);
}

/**
 * Verifies a DSSE-wrapped in-toto Statement v1 receipt:
 * 1. Enforces exact DSSE envelope fields & payloadType ("application/vnd.in-toto+json")
 * 2. Enforces STRICT in-toto Statement v1 top-level fields (no extra fields allowed)
 * 3. Validates every subject entry (non-empty name + 64-hex sha256) and predicate identity fields
 * 4. When publicKeyPem is provided (or requireSignature=true), verifies Ed25519 DSSEv1 PAE signature
 * 5. When expectedOutput is provided, verifies subject[0].digest.sha256 matches canonical output
 */
export function verifyDsseReceipt(envelope, { publicKeyPem = null, requireSignature = false, expectedOutput } = {}) {
  const errors = [];
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { valid: false, signed: false, signaturePresent: false, signatureVerified: false, errors: ['Receipt must be a DSSE envelope object.'], statement: null };
  }
  const signaturePresent = Array.isArray(envelope.signatures) && envelope.signatures.length > 0;
  if (envelope.payloadType !== DSSE_PAYLOAD_TYPE) {
    errors.push(`DSSE payloadType must be "${DSSE_PAYLOAD_TYPE}", got ${JSON.stringify(envelope.payloadType)}.`);
  }
  if (typeof envelope.payload !== 'string' || !envelope.payload.length) {
    errors.push('DSSE payload must be a non-empty base64 string.');
  }
  if (!Array.isArray(envelope.signatures)) {
    errors.push('DSSE signatures must be an array.');
  }

  let statement = null;
  let payloadBytes = null;
  if (errors.length === 0) {
    try {
      const decoded = decodeDsseStatement(envelope);
      statement = decoded.statement;
      payloadBytes = decoded.payloadBytes;
    } catch (err) {
      errors.push(`Failed to decode base64 DSSE payload JSON: ${err.message}`);
    }
  }

  if (statement && typeof statement === 'object' && !Array.isArray(statement)) {
    const allowedTopKeys = new Set(['_type', 'subject', 'predicateType', 'predicate']);
    for (const k of Object.keys(statement)) {
      if (!allowedTopKeys.has(k)) {
        errors.push(`Strict in-toto Statement/v1 violation: unexpected top-level field "${k}".`);
      }
    }
    if (statement._type !== IN_TOTO_STATEMENT_TYPE) {
      errors.push(`Statement _type must be "${IN_TOTO_STATEMENT_TYPE}".`);
    }
    if (statement.predicateType !== FACTORY_PREDICATE_TYPE) {
      errors.push(`Statement predicateType must be "${FACTORY_PREDICATE_TYPE}".`);
    }
    if (!Array.isArray(statement.subject) || statement.subject.length === 0) {
      errors.push('Statement subject must be a non-empty array.');
    } else if (!statement.subject.every(validSubjectEntry)) {
      errors.push('Statement subject entries must include non-empty name and valid sha256 digest.');
    }
    const pred = statement.predicate;
    if (!pred || typeof pred !== 'object' || Array.isArray(pred) || !nonEmptyTrimmed(pred.run_id) || !nonEmptyTrimmed(pred.factory?.digest) || !nonEmptyTrimmed(pred.engine?.digest)) {
      errors.push('Predicate missing required run_id, factory.digest, or engine.digest.');
    }
    if (expectedOutput !== undefined) {
      const actualHash = sha256Hex(canonicalJson(expectedOutput));
      const declaredHash = statement.subject?.[0]?.digest?.sha256;
      if (actualHash !== declaredHash) {
        errors.push(`Output digest mismatch: receipt declares ${declaredHash}, actual is ${actualHash}.`);
      }
    }
  } else if (errors.length === 0) {
    errors.push('Statement must be a JSON object.');
  }

  let signatureVerified = false;
  if (requireSignature && !publicKeyPem) {
    errors.push('A public key is required when requireSignature is enabled.');
  }
  if (requireSignature && !signaturePresent) {
    errors.push('Signature required, but DSSE envelope has zero signatures.');
  }
  if (publicKeyPem && payloadBytes) {
    if (!signaturePresent) {
      errors.push('Public key provided for verification, but DSSE envelope is unsigned.');
    } else {
      const pae = dssePae(envelope.payloadType, payloadBytes);
      let anyVerified = false;
      for (const s of envelope.signatures) {
        try {
          const ok = crypto.verify(null, pae, publicKeyPem, Buffer.from(s.sig, 'base64'));
          if (ok) anyVerified = true;
        } catch {
          // try next signature
        }
      }
      if (!anyVerified) {
        errors.push('DSSEv1 Ed25519 PAE signature verification failed (payload or payloadType tampered, or wrong key).');
      } else {
        signatureVerified = true;
      }
    }
  }

  return {
    valid: errors.length === 0,
    signed: signatureVerified,
    signaturePresent,
    signatureVerified,
    errors,
    statement
  };
}
