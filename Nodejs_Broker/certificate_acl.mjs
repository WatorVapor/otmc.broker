// Certificate-embedded Space ACL helpers.
//
// The Space 1st-Level CA certificate (or any certificate in the verified
// chain) may carry an MQTT ACL extension:
//   OID 1.3.6.1.4.1.99999.1.1 = ASN1:UTF8String:<JSON>
//
// JSON schema:
//   {
//     "version": 1,
//     "type": "ceiling",
//     "namespace": "{T}",
//     "pub": ["{T}/{I}/{L}/#"],
//     "sub": ["{T}/#"],
//     // Optional, reserved for Phase 2 delegation (parsed and preserved in
//     // Phase 1, not enforced until AUTH 0x19 re-authentication exists):
//     "delegation": {
//       "allowed": false,
//       "scope": "{T}/{I}/#",
//       "maxTtlSeconds": 300
//     }
//   }
//
// When `delegation` is omitted the normalized policy is
// `{ allowed: false, scope: null, maxTtlSeconds: null }`. When `allowed` is
// true and `scope` is omitted, the scope defaults to `{T}/{I}/#`; an explicit
// scope must stay within `{T}/{I}/#` (an Intermediate cannot delegate Top
// permissions).
//
// `{T}` / `{I}` / `{L}` (and the legacy `{{top}}` / `{{intermediate}}` /
// `{{leaf}}` placeholders used by the dashboard templates) are expanded from
// an explicitly bound Top -> Intermediate -> Leaf identity. The broker builds
// that binding from the verified certificate chain; callers must not infer it
// from an arbitrary slice of hashes.

export const MQTT_ACL_OID = '1.3.6.1.4.1.99999.1.1';

// Used when the Space 1st-Level CA certificate does not carry the ACL extension.
export const DEFAULT_ACL_EXTENSION = Object.freeze({
  version: 1,
  type: 'ceiling',
  namespace: '{T}',
  pub: Object.freeze(['{T}/{I}/{L}/#']),
  sub: Object.freeze(['{T}/#']),
});

// Reserved Phase 2 delegation-policy shape. `scope` is expanded with the
// connection's verified T/I/L binding; it must not exceed `{T}/{I}/#`.
export const DEFAULT_DELEGATION_POLICY = Object.freeze({
  allowed: false,
  scope: null,
  maxTtlSeconds: null,
});

const PLACEHOLDERS = [
  ['{{intermediate}}', 'I'],
  ['{{top}}', 'T'],
  ['{{leaf}}', 'L'],
  ['{T}', 'T'],
  ['{I}', 'I'],
  ['{L}', 'L'],
];

// A Space ID is a single MQTT topic level. It must not contain separators,
// wildcards, NUL, whitespace, or placeholder delimiters.
const SPACE_ID_PATTERN = /^[^/+#\0{}\s]+$/;

function assertSpaceId(value, role) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`invalid ${role} hash in T/I/L binding`);
  }
  if (!SPACE_ID_PATTERN.test(value)) {
    throw new Error(`invalid ${role} hash in T/I/L binding: ${value}`);
  }
  return value;
}

/**
 * Normalize an explicit Space identity binding.
 *
 * Accepted inputs:
 *   - `{ T, I, L }` (or `{ top, intermediate, leaf }`) from a verified chain;
 *   - a root-first hash array with at least one certificate above the Space
 *     Top (so the last three entries are T/I/L).
 *
 * The returned object always has the explicit `T`, `I`, `L` fields.
 */
export function resolveSpaceIdentity(input) {
  let T;
  let I;
  let L;
  if (Array.isArray(input)) {
    if (input.length < 4) {
      throw new Error('certificate chain does not provide T/I/L role binding');
    }
    T = input[input.length - 3];
    I = input[input.length - 2];
    L = input[input.length - 1];
  } else if (input && typeof input === 'object') {
    if (input.verified === false) {
      throw new Error('certificate chain T/I/L binding is not verified');
    }
    T = input.T ?? input.top ?? input.topHash;
    I = input.I ?? input.intermediate ?? input.intermediateHash;
    L = input.L ?? input.leaf ?? input.leafHash;
    if (
      input.namespace !== undefined &&
      input.namespace !== null &&
      input.namespace !== T
    ) {
      throw new Error('Space namespace does not match Top hash in T/I/L binding');
    }
  } else {
    throw new Error('certificate chain does not provide T/I/L role binding');
  }

  T = assertSpaceId(T, 'Top');
  I = assertSpaceId(I, 'Intermediate');
  L = assertSpaceId(L, 'Leaf');

  if (new Set([T, I, L]).size !== 3) {
    throw new Error('T/I/L role hashes must be distinct');
  }
  return { T, I, L };
}

// ---------------------------------------------------------------------------
// Minimal DER reader (certificates are small; only what we need for extensions)
// ---------------------------------------------------------------------------

function readTLV(buf, offset) {
  if (offset >= buf.length) throw new Error('DER: truncated tag');
  const start = offset;
  const tag = buf[offset++];
  if (offset >= buf.length) throw new Error('DER: truncated length');
  let len = buf[offset++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('DER: unsupported length');
    len = 0;
    for (let i = 0; i < n; i++) {
      if (offset >= buf.length) throw new Error('DER: truncated long length');
      len = (len << 8) | buf[offset++];
    }
  }
  const valueStart = offset;
  const valueEnd = offset + len;
  if (valueEnd > buf.length) throw new Error('DER: value exceeds buffer');
  return { tag, len, valueStart, valueEnd, rawStart: start, rawEnd: valueEnd };
}

function decodeOid(buf, tlv) {
  const bytes = buf.subarray(tlv.valueStart, tlv.valueEnd);
  if (bytes.length === 0) return '';
  const parts = [];
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 7) | (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      parts.push(value);
      value = 0;
    }
  }
  if (parts.length === 0) return '';
  const first = parts[0];
  const a = first < 40 ? 0 : first < 80 ? 1 : 2;
  parts[0] = a;
  parts.splice(1, 0, first - a * 40);
  return parts.join('.');
}

function decodeDerString(tag, bytes) {
  if (tag === 0x1e) {
    let out = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  return Buffer.from(bytes).toString('utf8');
}

function certificateDer(cert) {
  if (!cert) return null;
  if (Buffer.isBuffer(cert.raw)) return cert.raw;
  if (cert.raw instanceof Uint8Array) return Buffer.from(cert.raw);
  if (Buffer.isBuffer(cert)) return cert;
  let text = '';
  try {
    text = typeof cert === 'string' ? cert : cert.toString?.() ?? '';
  } catch {
    text = '';
  }
  const match = String(text).match(
    /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/
  );
  if (!match) return null;
  return Buffer.from(match[1].replace(/\s+/g, ''), 'base64');
}

/**
 * Extract the raw extension value (contents of the outer ExtnValue OCTET STRING)
 * from a DER certificate. Returns null when the OID is not present.
 */
export function extractExtensionDerFromCertificate(cert, targetOid) {
  const buf = certificateDer(cert);
  if (!buf) return null;

  const certTlv = readTLV(buf, 0);
  if (certTlv.tag !== 0x30) throw new Error('X.509: certificate is not a SEQUENCE');
  const tbs = readTLV(buf, certTlv.valueStart);
  if (tbs.tag !== 0x30) throw new Error('X.509: TBSCertificate is not a SEQUENCE');

  let offset = tbs.valueStart;
  // Optional version [0] EXPLICIT
  if (offset < tbs.valueEnd && buf[offset] === 0xa0) {
    offset = readTLV(buf, offset).rawEnd;
  }
  // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
  for (let i = 0; i < 6; i++) {
    if (offset >= tbs.valueEnd) return null;
    offset = readTLV(buf, offset).rawEnd;
  }

  while (offset < tbs.valueEnd) {
    const field = readTLV(buf, offset);
    if (field.tag === 0xa3) {
      const seq = readTLV(buf, field.valueStart);
      if (seq.tag !== 0x30) throw new Error('X.509: extensions is not a SEQUENCE');
      let extOffset = seq.valueStart;
      while (extOffset < seq.valueEnd) {
        const extTlv = readTLV(buf, extOffset);
        if (extTlv.tag === 0x30) {
          let p = extTlv.valueStart;
          const oidTlv = readTLV(buf, p);
          if (oidTlv.tag === 0x06) {
            const oid = decodeOid(buf, oidTlv);
            p = oidTlv.rawEnd;
            if (p < extTlv.valueEnd && buf[p] === 0x01) {
              p = readTLV(buf, p).rawEnd; // critical BOOLEAN
            }
            if (p < extTlv.valueEnd) {
              const valueTlv = readTLV(buf, p);
              if (oid === targetOid && valueTlv.tag === 0x04) {
                return buf.subarray(valueTlv.valueStart, valueTlv.valueEnd);
              }
            }
          }
        }
        extOffset = extTlv.rawEnd;
      }
      return null;
    }
    offset = field.rawEnd;
  }
  return null;
}

/**
 * Extract the MQTT ACL JSON text from one certificate, or null if absent.
 * Throws when the extension exists but is not a valid UTF8/IA5/BMP string.
 */
export function extractAclJsonFromCertificate(cert) {
  const extensionDer = extractExtensionDerFromCertificate(cert, MQTT_ACL_OID);
  if (extensionDer === null) return null;
  const inner = readTLV(extensionDer, 0);
  if (inner.tag !== 0x0c && inner.tag !== 0x16 && inner.tag !== 0x1e) {
    throw new Error('MQTT ACL extension is not a UTF8String');
  }
  return decodeDerString(inner.tag, extensionDer.subarray(inner.valueStart, inner.valueEnd));
}

/**
 * Find the MQTT ACL extension in a verified certificate chain.
 * Scans leaf-first; returns null when no certificate carries the extension.
 */
export function extractAclJsonFromCertificates(certs) {
  if (!Array.isArray(certs)) return null;
  for (let i = certs.length - 1; i >= 0; i--) {
    let json = extractAclJsonFromCertificate(certs[i]);
    if (json !== null) return json;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Schema validation / placeholder expansion
// ---------------------------------------------------------------------------

export function expandPlaceholders(value, hashes) {
  let out = String(value);
  for (const [token, key] of PLACEHOLDERS) {
    out = out.split(token).join(hashes[key]);
  }
  if (out.includes('{') || out.includes('}')) {
    throw new Error(`unresolved placeholder in ACL rule: ${value}`);
  }
  return out;
}

function validateRulePattern(pattern, namespace) {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    throw new Error('ACL rule must be a non-empty string');
  }
  if (pattern.includes('\0')) {
    throw new Error('ACL rule contains NUL');
  }
  if (!(pattern === namespace || pattern.startsWith(`${namespace}/`))) {
    throw new Error(`ACL rule escapes Space namespace ${namespace}: ${pattern}`);
  }
  const levels = pattern.split('/');
  for (let i = 0; i < levels.length; i++) {
    const level = levels[i];
    if (level === '#') {
      if (i !== levels.length - 1) {
        throw new Error(`invalid MQTT wildcard in ACL rule: ${pattern}`);
      }
      continue;
    }
    if (level === '+') continue;
    if (level.includes('#') || level.includes('+')) {
      throw new Error(`invalid MQTT wildcard in ACL rule: ${pattern}`);
    }
  }
  return pattern;
}

function parseRuleArray(value, name, hashes, namespace) {
  if (!Array.isArray(value)) {
    throw new Error(`ACL ${name} must be an array`);
  }
  return value.map((rule) => {
    if (typeof rule !== 'string') {
      throw new Error(`ACL ${name} entries must be strings`);
    }
    return validateRulePattern(expandPlaceholders(rule, hashes), namespace);
  });
}

function parseDelegationPolicy(spec, hashes, namespace) {
  const raw = spec.delegation;
  if (raw === undefined) {
    return { ...DEFAULT_DELEGATION_POLICY };
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('ACL delegation policy must be a JSON object');
  }
  if (typeof raw.allowed !== 'boolean') {
    throw new Error('ACL delegation policy allowed must be a boolean');
  }

  let scope = null;
  if (raw.scope !== undefined && raw.scope !== null) {
    if (typeof raw.scope !== 'string') {
      throw new Error('ACL delegation scope must be a string');
    }
    scope = validateRulePattern(expandPlaceholders(raw.scope, hashes), namespace);
    const maxScope = `${hashes.T}/${hashes.I}/#`;
    if (!filterCovers(maxScope, scope)) {
      throw new Error(`ACL delegation scope exceeds {T}/{I}/#: ${raw.scope}`);
    }
  } else if (raw.allowed) {
    scope = `${hashes.T}/${hashes.I}/#`;
  }

  let maxTtlSeconds = null;
  if (raw.maxTtlSeconds !== undefined && raw.maxTtlSeconds !== null) {
    if (!Number.isInteger(raw.maxTtlSeconds) || raw.maxTtlSeconds <= 0) {
      throw new Error('ACL delegation maxTtlSeconds must be a positive integer');
    }
    maxTtlSeconds = raw.maxTtlSeconds;
  }

  return { allowed: raw.allowed, scope, maxTtlSeconds };
}

/**
 * Parse and validate the MQTT ACL JSON extension against an explicit verified
 * T/I/L binding.
 *
 * Returns:
 *   {
 *     version: 1, type: 'ceiling', namespace: T,
 *     sub: string[], pub: string[]|null,
 *     delegation: { allowed: boolean, scope: string|null, maxTtlSeconds: number|null }
 *   }
 * `sub` defaults to [`${T}/#`] when the extension does not declare it.
 * `pub` is null when the extension does not declare it (no extra narrowing).
 * `delegation` is validated and enforced by Broker AUTH 0x19 delegation refresh.
 */
export function resolveAclExtension(jsonText, spaceIdentity) {
  const hashes = resolveSpaceIdentity(spaceIdentity);

  let spec;
  try {
    spec = JSON.parse(String(jsonText));
  } catch (error) {
    throw new Error(`invalid MQTT ACL JSON: ${error.message}`);
  }
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    throw new Error('MQTT ACL extension must be a JSON object');
  }
  if (spec.version !== 1) {
    throw new Error('unsupported MQTT ACL version');
  }
  if (spec.type !== 'ceiling') {
    throw new Error('unsupported MQTT ACL type');
  }
  if (typeof spec.namespace !== 'string' || spec.namespace.length === 0) {
    throw new Error('MQTT ACL namespace is required');
  }
  const namespace = expandPlaceholders(spec.namespace, hashes);
  if (namespace !== hashes.T) {
    throw new Error('MQTT ACL namespace does not match Space top hash');
  }

  const hasSub = Object.prototype.hasOwnProperty.call(spec, 'sub');
  const sub = hasSub
    ? parseRuleArray(spec.sub, 'sub', hashes, namespace)
    : [`${namespace}/#`];

  const hasPub = Object.prototype.hasOwnProperty.call(spec, 'pub');
  const pub = hasPub
    ? parseRuleArray(spec.pub, 'pub', hashes, namespace)
    : null;

  const delegation = parseDelegationPolicy(spec, hashes, namespace);

  return {
    version: 1,
    type: 'ceiling',
    namespace,
    sub,
    pub,
    delegation,
  };
}

/**
 * Resolve the default ACL used when the Space top-level certificate has no
 * embedded ACL extension.
 */
export function resolveDefaultAclExtension(spaceIdentity) {
  return resolveAclExtension(JSON.stringify(DEFAULT_ACL_EXTENSION), spaceIdentity);
}

// ---------------------------------------------------------------------------
// Space namespace boundary helpers
// ---------------------------------------------------------------------------

function hasValidNamespace(namespace) {
  return typeof namespace === 'string' && SPACE_ID_PATTERN.test(namespace);
}

/** True when a concrete PUBLISH topic is inside the Space `{T}` boundary. */
export function topicInNamespace(topic, namespace) {
  if (!hasValidNamespace(namespace)) return false;
  if (typeof topic !== 'string' || topic.length === 0) return false;
  if (topic.includes('\0') || topic.includes('+') || topic.includes('#')) {
    return false;
  }
  return topic === namespace || topic.startsWith(`${namespace}/`);
}

/** True when a SUBSCRIBE topic filter stays inside the Space `{T}` boundary. */
export function filterInNamespace(filter, namespace) {
  if (!hasValidNamespace(namespace)) return false;
  if (typeof filter !== 'string' || filter.length === 0) return false;
  if (filter.includes('\0')) return false;
  return filter === namespace || filter.startsWith(`${namespace}/`);
}

// ---------------------------------------------------------------------------
// MQTT topic-filter matching / containment / intersection
// ---------------------------------------------------------------------------

/** Does a concrete topic name match an MQTT topic filter? */
export function topicMatchesFilter(topic, filter) {
  if (typeof topic !== 'string' || typeof filter !== 'string') return false;
  const topicLevels = topic.split('/');
  const filterLevels = filter.split('/');
  for (let i = 0; i < filterLevels.length; i++) {
    const level = filterLevels[i];
    if (level === '#') return i === filterLevels.length - 1;
    if (i >= topicLevels.length) return false;
    if (level === '+') continue;
    if (level !== topicLevels[i]) return false;
  }
  return topicLevels.length === filterLevels.length;
}

export function topicMatchesAny(topic, filters) {
  if (!Array.isArray(filters)) return false;
  return filters.some((filter) => topicMatchesFilter(topic, filter));
}

/**
 * True when every topic matched by `requestedFilter` is also matched by
 * `allowedFilter` (i.e. requested is a subset of allowed).
 */
export function filterCovers(allowedFilter, requestedFilter) {
  if (typeof allowedFilter !== 'string' || typeof requestedFilter !== 'string') {
    return false;
  }
  const allowed = allowedFilter.split('/');
  const requested = requestedFilter.split('/');
  for (let i = 0; i < requested.length; i++) {
    const r = requested[i];
    const a = allowed[i];
    if (r === '#') {
      return a === '#';
    }
    if (a === undefined) return false;
    if (a === '#') return true;
    if (a === '+') continue;
    if (r === '+') return false;
    if (a !== r) return false;
  }
  if (allowed.length === requested.length) return true;
  return allowed.length === requested.length + 1 && allowed[requested.length] === '#';
}

export function subscriptionAllowed(requestedFilter, allowedFilters) {
  if (!Array.isArray(allowedFilters)) return false;
  return allowedFilters.some((allowed) => filterCovers(allowed, requestedFilter));
}

/**
 * Intersection of two MQTT topic filters, or null when disjoint.
 */
export function intersectTopicFilters(first, second) {
  if (typeof first !== 'string' || typeof second !== 'string') return null;
  const a = first.split('/');
  const b = second.split('/');
  const out = [];
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const al = a[i];
    const bl = b[i];
    if (al === undefined) {
      if (bl === '#') return out.join('/');
      return null;
    }
    if (bl === undefined) {
      if (al === '#') return out.join('/');
      return null;
    }
    if (al === '#') {
      if (bl === '#') {
        out.push('#');
        return out.join('/');
      }
      return [...out, ...b.slice(i)].join('/');
    }
    if (bl === '#') {
      return [...out, ...a.slice(i)].join('/');
    }
    if (al === '+' && bl === '+') out.push('+');
    else if (al === '+') out.push(bl);
    else if (bl === '+') out.push(al);
    else if (al === bl) out.push(al);
    else return null;
  }
  return out.join('/');
}

export function intersectFilterLists(firstList, secondList) {
  if (!Array.isArray(firstList) || !Array.isArray(secondList)) return [];
  const result = [];
  const seen = new Set();
  for (const first of firstList) {
    for (const second of secondList) {
      const hit = intersectTopicFilters(first, second);
      if (hit && !seen.has(hit)) {
        seen.add(hit);
        result.push(hit);
      }
    }
  }
  return result;
}
