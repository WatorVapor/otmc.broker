import crypto from 'node:crypto';

/**
 * Whitepaper v1 ACL delegation token (`Sign_intermediate(...)`).
 *
 * Signature input is the UTF-8 bytes of canonical JSON over the 11 signed fields
 * below, serialized with lexicographically sorted keys and no whitespace. Both
 * signer (Intermediate local tool) and verifier (Broker) build this exact byte
 * string from parsed field values, so JSON key order on the wire never matters.
 *
 * Every authorization-relevant input (`scope`, `top`, `intermediate`,
 * `subjectLeaf`, `clientId`, `audience`, `nonce`, `issuedAt`, `expiresAt`,
 * `version`, `purpose`) MUST be read from these signed fields — never from
 * unsigned sibling fields in the transport envelope.
 */
export const DELEGATION_TOKEN_VERSION = 'otmc-acl-delegation/v1';
export const DELEGATION_TOKEN_PURPOSE = 'publish_delegation';
export const DELEGATION_DEFAULT_ALGORITHM = 'SHA256';

// Allowlisted digest algorithms only (blocks algorithm confusion / `none`).
export const DELEGATION_ALLOWED_ALGORITHMS = new Set(['sha256', 'sha384', 'sha512']);

// Tolerance (seconds) for `issuedAt` slightly ahead of Broker wall clock.
export const DELEGATION_CLOCK_SKEW_SECONDS = 60;

export const DELEGATION_SIGNED_FIELDS = Object.freeze([
  'audience',
  'clientId',
  'expiresAt',
  'intermediate',
  'issuedAt',
  'nonce',
  'purpose',
  'scope',
  'subjectLeaf',
  'top',
  'version',
]);

/** Deterministic JSON string signed by the Intermediate private key. */
export function canonicalDelegationPayload(fields) {
  const payload = {};
  for (const key of DELEGATION_SIGNED_FIELDS) {
    payload[key] = fields ? fields[key] : undefined;
  }
  return JSON.stringify(payload);
}

/** Returns canonical OpenSSL digest name (e.g. `SHA256`) or null if disallowed. */
export function normalizeDelegationAlgorithm(algorithm) {
  const raw = String(algorithm || DELEGATION_DEFAULT_ALGORITHM).trim();
  if (!DELEGATION_ALLOWED_ALGORITHMS.has(raw.toLowerCase())) {
    return null;
  }
  return raw.toUpperCase();
}

/** Sign v1 fields with an Intermediate private key; returns token JSON object. */
export function signDelegationToken(fields, privateKey, algorithm = DELEGATION_DEFAULT_ALGORITHM) {
  const alg = normalizeDelegationAlgorithm(algorithm);
  if (!alg) {
    throw new Error(`Unsupported delegation signature algorithm: ${algorithm}`);
  }
  const data = Buffer.from(canonicalDelegationPayload(fields), 'utf8');
  const signature = crypto.sign(alg, data, privateKey).toString('base64');
  const token = { algorithm: alg, signature };
  for (const key of DELEGATION_SIGNED_FIELDS) {
    token[key] = fields[key];
  }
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
    // Canonical base64 check (reject garbage that Buffer.from would silently skip).
    const signature = Buffer.from(token.signature, 'base64');
    if (signature.length === 0) {
      return false;
    }
    const data = Buffer.from(canonicalDelegationPayload(token), 'utf8');
    return crypto.verify(alg, data, publicKey, signature);
  } catch {
    return false;
  }
}
