import crypto from 'node:crypto';

/**
 * Whitepaper v1 ACL delegation token (`Sign_intermediate(...)`).
 *
 * Signed fields are the 11 whitepaper fields below, in the exact order the
 * whitepaper declares them:
 *   version, audience, top, intermediate, subjectLeaf, clientId,
 *   scope, nonce, issuedAt, expiresAt, purpose
 *
 * `canonicalDelegationPayload` serializes exactly these 11 fields with
 * `JSON.stringify` in that declaration order (the natural result of building a
 * `claims` object literal per the whitepaper and calling `JSON.stringify`).
 *
 * For interoperability, `verifyDelegationTokenSignature` accepts signatures
 * over ANY of these deterministic serializations of the exact same 11 signed
 * fields (never `signature`, never unsigned extra fields):
 *   1. Whitepaper field declaration order (canonical / `signDelegationToken`)
 *   2. Lexicographically sorted keys (JCS-style canonical JSON)
 *   3. The key order in which the fields appeared in the received JSON token
 *
 * All authorization decisions on the Broker MUST still read values exclusively
 * from these 11 signed fields.
 */
export const DELEGATION_TOKEN_VERSION = 'otmc-acl-delegation/v1';
export const DELEGATION_TOKEN_PURPOSE = 'publish_delegation';
export const DELEGATION_DEFAULT_ALGORITHM = 'SHA256';

// Allowlisted digest algorithms only (blocks algorithm confusion / `none`).
export const DELEGATION_ALLOWED_ALGORITHMS = new Set(['sha256', 'sha384', 'sha512']);

// Tolerance (seconds) for `issuedAt` slightly ahead of Broker wall clock.
export const DELEGATION_CLOCK_SKEW_SECONDS = 60;

// Whitepaper declaration order (`Sign_intermediate(...)` parameter order).
export const DELEGATION_SIGNED_FIELDS = Object.freeze([
  'version',
  'audience',
  'top',
  'intermediate',
  'subjectLeaf',
  'clientId',
  'scope',
  'nonce',
  'issuedAt',
  'expiresAt',
  'purpose',
]);

const DELEGATION_SORTED_SIGNED_FIELDS = Object.freeze(
  [...DELEGATION_SIGNED_FIELDS].sort(),
);

function pickSignedFields(fields, keys) {
  const payload = {};
  for (const key of keys) {
    payload[key] = fields ? fields[key] : undefined;
  }
  return payload;
}

/** Canonical JSON string signed by the Intermediate private key (whitepaper order). */
export function canonicalDelegationPayload(fields) {
  return JSON.stringify(pickSignedFields(fields, DELEGATION_SIGNED_FIELDS));
}

/** All accepted deterministic byte-string serializations of the 11 signed fields. */
export function delegationSigningPayloads(token) {
  const candidates = [
    canonicalDelegationPayload(token),
    JSON.stringify(pickSignedFields(token, DELEGATION_SORTED_SIGNED_FIELDS)),
    JSON.stringify(pickSignedFields(token, Object.keys(token || {}))),
  ];
  return [...new Set(candidates)].map((s) => Buffer.from(s, 'utf8'));
}

/** Returns canonical OpenSSL digest name (e.g. `SHA256`) or null if disallowed. */
export function normalizeDelegationAlgorithm(algorithm) {
  const raw = String(algorithm || DELEGATION_DEFAULT_ALGORITHM).trim().toLowerCase();
  const compact = raw.replace(/[-_]/g, '');
  if (!DELEGATION_ALLOWED_ALGORITHMS.has(compact)) {
    return null;
  }
  return compact.toUpperCase();
}

/** Sign v1 fields with an Intermediate private key; returns token JSON object. */
export function signDelegationToken(fields, privateKey, algorithm = DELEGATION_DEFAULT_ALGORITHM) {
  const alg = normalizeDelegationAlgorithm(algorithm);
  if (!alg) {
    throw new Error(`Unsupported delegation signature algorithm: ${algorithm}`);
  }
  const data = Buffer.from(canonicalDelegationPayload(fields), 'utf8');
  const signature = crypto.sign(alg, data, privateKey).toString('base64');
  const token = pickSignedFields(fields, DELEGATION_SIGNED_FIELDS);
  token.algorithm = alg;
  token.signature = signature;
  return token;
}

/** Verify v1 token signature against the verified Intermediate public key. */
export function verifyDelegationTokenSignature(token, publicKey, algorithm = token?.algorithm) {
  try {
    if (!token || typeof token !== 'object' || !publicKey) {
      return false;
    }
    if (typeof token.signature !== 'string' || token.signature.length === 0) {
      return false;
    }
    const alg = normalizeDelegationAlgorithm(algorithm);
    if (!alg) {
      return false;
    }
    // Accept standard base64 and base64url signature strings.
    const b64 = token.signature.replace(/-/g, '+').replace(/_/g, '/');
    const signature = Buffer.from(b64, 'base64');
    if (signature.length === 0) {
      return false;
    }
    for (const payload of delegationSigningPayloads(token)) {
      if (crypto.verify(alg, payload, publicKey, signature)) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}
