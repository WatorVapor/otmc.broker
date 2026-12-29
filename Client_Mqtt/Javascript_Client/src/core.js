// Shared, platform-neutral helpers for the OTMC MQTT client.
// This file must not import Node.js built-ins or browser-only APIs.

export const BASE58_ALPHABET =
  '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export const DEFAULT_AUTH_METHOD = 'certchain';
export const AUTH_REASON_CODE_SUCCESS = 0x18;
export const DEFAULT_SIGNATURE_ALGORITHM = 'SHA256';

const PEM_CERT_RE =
  /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

/** Split a PEM bundle into individual certificate PEM strings. */
export function splitPemCertificates(pem) {
  if (pem == null) return [];
  return String(pem).match(PEM_CERT_RE) ?? [];
}

/** Decode base64 (standard) into a Uint8Array. */
export function base64ToBytes(base64) {
  const clean = String(base64)
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');

  if (typeof atob === 'function') {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  // Fallback for older runtimes without global atob.
  return new Uint8Array(Buffer.from(clean, 'base64'));
}

/** Decode base64url into a Uint8Array. */
export function base64UrlToBytes(base64url) {
  let b64 = String(base64url).replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  return base64ToBytes(b64);
}

/** Encode bytes as standard base64. */
export function bytesToBase64(bytes) {
  const u8 = toUint8Array(bytes);
  if (typeof btoa === 'function') {
    let binary = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < u8.length; i += CHUNK) {
      binary += String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK));
    }
    return btoa(binary);
  }
  return Buffer.from(u8).toString('base64');
}

/** Encode bytes as base64url without padding. */
export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/** Encode a UTF-8 string as base64url. */
export function stringToBase64Url(value) {
  return bytesToBase64Url(new TextEncoder().encode(String(value)));
}

export function toUint8Array(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return new TextEncoder().encode(String(value));
}

/** Decode a UTF-8 string from string / Buffer / Uint8Array / ArrayBuffer. */
export function bytesToUtf8(value) {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  const u8 = toUint8Array(value);
  return new TextDecoder().decode(u8);
}

/** Convert a PEM certificate or bundle to DER bytes (first PEM block). */
export function pemToDerBytes(pem) {
  const blocks = String(pem).match(
    /-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g
  );
  if (!blocks || blocks.length === 0) {
    throw new Error('pemToDerBytes: invalid PEM input');
  }
  return base64ToBytes(blocks[0]);
}

/** Convert a PEM certificate chain into a leaf-first array of DER bytes. */
export function certChainDerList(certChainPem) {
  const certs = splitPemCertificates(certChainPem);
  if (certs.length === 0) {
    throw new Error('certChainDerList: no certificate found in PEM chain');
  }
  return certs.map((cert) => pemToDerBytes(cert));
}

/**
 * Extract the SubjectPublicKeyInfo (SPKI) DER from an X.509 certificate PEM.
 * Pure JS ASN.1 traversal, works in browsers without Buffer.
 */
export function extractSpkiDer(certPem) {
  const der = pemToDerBytes(certPem);

  function readTLV(b, offset) {
    const start = offset;
    const tag = b[offset++];
    let len = b[offset++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0) throw new Error('extractSpkiDer: indefinite length');
      len = 0;
      for (let i = 0; i < n; i += 1) len = (len << 8) | b[offset++];
    }
    return {
      tag,
      valueStart: offset,
      valueEnd: offset + len,
      rawStart: start,
      rawEnd: offset + len,
    };
  }

  function expect(tlv, tag, name) {
    if (tlv.tag !== tag) {
      throw new Error(
        `extractSpkiDer: ${name} expected tag 0x${tag.toString(16)}, got 0x${tlv.tag.toString(16)}`
      );
    }
    return tlv;
  }

  const cert = expect(readTLV(der, 0), 0x30, 'Certificate');
  const tbs = expect(readTLV(der, cert.valueStart), 0x30, 'TBSCertificate');

  let offset = tbs.valueStart;
  if (der[offset] === 0xa0) offset = readTLV(der, offset).rawEnd; // [0] version
  offset = expect(readTLV(der, offset), 0x02, 'serialNumber').rawEnd;
  offset = expect(readTLV(der, offset), 0x30, 'signatureAlgorithm').rawEnd;
  offset = expect(readTLV(der, offset), 0x30, 'issuer').rawEnd;
  offset = expect(readTLV(der, offset), 0x30, 'validity').rawEnd;
  offset = expect(readTLV(der, offset), 0x30, 'subject').rawEnd;
  const spki = expect(readTLV(der, offset), 0x30, 'subjectPublicKeyInfo');

  return der.slice(spki.rawStart, spki.rawEnd);
}

/** Encode bytes with the Bitcoin base58 alphabet (same as npm bs58). */
export function bytesToBase58(input) {
  const bytes = toUint8Array(input);
  if (bytes.length === 0) return '';

  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;

  const digits = []; // little-endian base58 digits
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j += 1) {
      const value = (digits[j] << 8) + carry;
      digits[j] = value % 58;
      carry = (value / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let out = BASE58_ALPHABET[0].repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += BASE58_ALPHABET[digits[i]];
  }
  return out;
}

/**
 * keyAddress = base58(SHA-256(SPKI DER of leaf certificate)).
 * Uses Web Crypto so it works in browsers and modern Node.js.
 */
const keyAddressCache = new Map();
export async function computeKeyAddressFromCert(certPem) {
  const cacheKey = String(certPem);
  if (keyAddressCache.has(cacheKey)) return keyAddressCache.get(cacheKey);

  const certs = splitPemCertificates(certPem);
  const leafPem = certs.length > 0 ? certs[0] : String(certPem);
  const spki = extractSpkiDer(leafPem);

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('computeKeyAddressFromCert: Web Crypto API is unavailable');
  }
  const digest = new Uint8Array(await subtle.digest('SHA-256', spki));
  const address = bytesToBase58(digest);
  keyAddressCache.set(cacheKey, address);
  return address;
}

/**
 * Web Crypto returns ECDSA signatures as raw IEEE P1363 r||s bytes while
 * Node.js crypto (and the broker) expects ASN.1 DER. Convert raw -> DER.
 */
export function rawEcdsaToDer(raw) {
  const bytes = toUint8Array(raw);
  if (bytes.length === 0) return bytes;

  const half = bytes.length >>> 1;
  const encodeInteger = (part) => {
    let i = 0;
    while (i < part.length - 1 && part[i] === 0) i += 1;
    const value = Array.from(part.subarray(i));
    if (value.length === 0) value.push(0);
    if (value[0] & 0x80) value.unshift(0);
    return value;
  };

  const r = encodeInteger(bytes.subarray(0, half));
  const s = encodeInteger(bytes.subarray(half));

  const contentLength = 2 + r.length + 2 + s.length;
  const lengthBytes = [];
  if (contentLength < 128) {
    lengthBytes.push(contentLength);
  } else {
    let len = contentLength;
    while (len > 0) {
      lengthBytes.unshift(len & 0xff);
      len >>>= 8;
    }
    lengthBytes.unshift(0x80 | lengthBytes.length);
  }

  return new Uint8Array([
    0x30,
    ...lengthBytes,
    0x02,
    r.length,
    ...r,
    0x02,
    s.length,
    ...s,
  ]);
}

/**
 * Convert a string to a binary value accepted by mqtt-packet.
 * In Node.js `Buffer` is used; in browsers a Uint8Array with the
 * `.copy()` shim expected by mqtt-packet is returned.
 */
export function toMqttBinary(value) {
  if (value instanceof Uint8Array) return value;
  if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
    return Buffer.from(String(value), 'utf8');
  }
  const u8 = new TextEncoder().encode(String(value));
  if (typeof u8.copy !== 'function') {
    Object.defineProperty(u8, 'copy', {
      value(target, targetStart = 0) {
        target.set(this, targetStart);
      },
      enumerable: false,
    });
  }
  return u8;
}

/** Extract the broker's challenge string from an MQTT 5 AUTH packet. */
export function extractChallenge(packet) {
  const data = packet?.properties?.authenticationData;
  if (data == null) {
    throw new Error('AUTH packet is missing authenticationData challenge');
  }
  const challenge = bytesToUtf8(data);
  if (!challenge) {
    throw new Error('AUTH packet has an empty challenge');
  }
  return challenge;
}

/** Build the exact JSON object signed by OTMC clients. Key order matters. */
export function buildChallengeMessage(
  challenge,
  timeStamp = new Date().toISOString()
) {
  return {
    challenge: String(challenge),
    timeStamp: String(timeStamp),
  };
}

/**
 * Build the MQTT 5 AUTH response packet for an OTMC certchain challenge.
 * `signatureBase64` must be the DER-encoded ECDSA signature in base64.
 */
export function buildAuthResponse({
  challengeMsg,
  signatureBase64,
  keyAddress,
  certChainPem,
  algorithm = DEFAULT_SIGNATURE_ALGORITHM,
  authMethod = DEFAULT_AUTH_METHOD,
}) {
  if (!challengeMsg || typeof challengeMsg.challenge !== 'string') {
    throw new Error('buildAuthResponse: invalid challengeMsg');
  }
  if (!signatureBase64) {
    throw new Error('buildAuthResponse: missing signature');
  }
  if (!keyAddress) {
    throw new Error('buildAuthResponse: missing keyAddress');
  }

  const payload = {
    type: 'client_auth',
    challenges: [
      {
        data: challengeMsg,
        signature: signatureBase64,
        algorithm,
        keyAddress,
      },
    ],
    cert: String(certChainPem),
  };

  return {
    cmd: 'auth',
    reasonCode: AUTH_REASON_CODE_SUCCESS,
    properties: {
      authenticationMethod: authMethod,
      authenticationData: toMqttBinary(JSON.stringify(payload)),
    },
  };
}

/**
 * Parse the ACL user property returned by the broker in CONNACK.
 * Accepts the raw ACL JSON string, a parsed ACL array, or a CONNACK packet.
 * Returns space prefixes (top/mid/leaf) and chain depth.
 */
export function parseSpaceInfo(aclOrConnack) {
  let input = aclOrConnack;
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    input = input.properties?.userProperties?.acl;
  }

  let parsedAcl = null;
  if (typeof input === 'string') {
    try {
      parsedAcl = JSON.parse(input);
    } catch {
      parsedAcl = null;
    }
  } else if (Array.isArray(input)) {
    parsedAcl = input;
  }

  if (!Array.isArray(parsedAcl)) {
    return {
      topSpace: undefined,
      midSpace: undefined,
      leafSpace: undefined,
      depth: 0,
    };
  }

  const topicAt = (index) => {
    const topic = parsedAcl[index]?.topic;
    if (typeof topic !== 'string') return undefined;
    return topic.replace(/\/\+$/, '').replace(/\/#$/, '');
  };

  return {
    topSpace: topicAt(0),
    midSpace: topicAt(1),
    leafSpace: topicAt(parsedAcl.length - 1),
    depth: parsedAcl.length,
  };
}
