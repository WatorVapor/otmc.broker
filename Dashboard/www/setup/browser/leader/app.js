const { createApp, reactive, ref, computed, watch, onMounted, onBeforeUnmount } = Vue;

const message = (antd && antd.message) || {
  success: (m) => console.log('[success]', m),
  error: (m) => console.error('[error]', m),
  warning: (m) => console.warn('[warning]', m),
  info: (m) => console.info('[info]', m),
};

// MQTT ACL 规则模板：写入 Space 1st-Level CA 证书的扩展 1.3.6.1.4.1.99999.1.1。
// 占位符 {{top}}/{{intermediate}}/{{leaf}} 由 Broker 按证书链的 pubKeyHash 填充。
const MQTT_ACL_OID = '1.3.6.1.4.1.99999.1.1';
const DEFAULT_MQTT_ACL_RULE = {
  version: 1,
  type: 'ceiling',
  namespace: '{{top}}',
  pub: ['{{top}}/{{intermediate}}/{{leaf}}/#'],
  sub: ['{{top}}/#'],
};
const DEFAULT_MQTT_ACL_TEXT = JSON.stringify(DEFAULT_MQTT_ACL_RULE, null, 2);

const textEncoder = new TextEncoder();

function concatBytes(...chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

function derLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const tmp = [];
  let n = len;
  while (n > 0) { tmp.unshift(n & 0xff); n = Math.floor(n / 256); }
  return new Uint8Array([0x80 | tmp.length, ...tmp]);
}

function tlv(tag, content) {
  return concatBytes(new Uint8Array([tag]), derLength(content.length), content);
}

const derSequence = (...items) => tlv(0x30, concatBytes(...items));
const derSet = (...items) => tlv(0x31, concatBytes(...items));

function derInteger(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  let v = bytes.subarray(i);
  if (v[0] & 0x80) v = concatBytes(new Uint8Array([0x00]), v);
  return tlv(0x02, v);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const bytes = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let n = parts[i];
    const buf = [n & 0x7f];
    n = Math.floor(n / 128);
    while (n > 0) { buf.unshift((n & 0x7f) | 0x80); n = Math.floor(n / 128); }
    bytes.push(...buf);
  }
  return tlv(0x06, new Uint8Array(bytes));
}

const derUtf8 = (s) => tlv(0x0c, textEncoder.encode(s));
const derBitString = (bytes) => tlv(0x03, concatBytes(new Uint8Array([0x00]), bytes));
const derBool = (b) => tlv(0x01, new Uint8Array([b ? 0xff : 0x00]));
const derOctetString = (bytes) => tlv(0x04, bytes);
const derBitStringN = (bytes, unusedBits) =>
  tlv(0x03, concatBytes(new Uint8Array([unusedBits]), bytes));

function derX509Extension(oid, critical, valueDer) {
  return derSequence(
    ...(critical
      ? [derOid(oid), derBool(true), derOctetString(valueDer)]
      : [derOid(oid), derOctetString(valueDer)])
  );
}

function ecdsaRawToDer(raw) {
  const half = raw.length / 2;
  return derSequence(
    derInteger(raw.subarray(0, half)),
    derInteger(raw.subarray(half, half * 2))
  );
}

function pemFromDer(der, label) {
  let binary = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < der.length; i += CHUNK) {
    binary += String.fromCharCode.apply(null, der.subarray(i, i + CHUNK));
  }
  const b64 = btoa(binary);
  const lines = (b64.match(/.{1,64}/g) || []).join('\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----`;
}

/* ===== DER / X.509 解析工具 ===== */

function readTLV(buf, offset) {
  const start = offset;
  const tag = buf[offset++];
  let len = buf[offset++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[offset++];
  }
  const valueStart = offset;
  const valueEnd = offset + len;
  return { tag, len, valueStart, valueEnd, rawStart: start, rawEnd: valueEnd };
}

function decodeDerString(tag, bytes) {
  if (tag === 0x1e) {
    let s = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return s;
  }
  return new TextDecoder().decode(bytes);
}

function decodeOid(buf, tlv) {
  const bytes = buf.subarray(tlv.valueStart, tlv.valueEnd);
  const parts = [];
  let v = 0;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 7) | (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
  }
  if (parts.length) {
    const first = parts[0];
    const a = first < 40 ? 0 : first < 80 ? 1 : 2;
    parts[0] = a;
    parts.splice(1, 0, first - a * 40);
  }
  return parts.join('.');
}

const OID_SHORT = {
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L',
  '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU',
  '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'emailAddress',
};

function parseNameAttrs(buf, tlv) {
  const attrs = [];
  let off = tlv.valueStart;
  while (off < tlv.valueEnd) {
    const rdn = readTLV(buf, off);
    let aoff = rdn.valueStart;
    while (aoff < rdn.valueEnd) {
      const atv = readTLV(buf, aoff);
      const oidTlv = readTLV(buf, atv.valueStart);
      const valTlv = readTLV(buf, oidTlv.rawEnd);
      attrs.push({
        oid: decodeOid(buf, oidTlv),
        value: decodeDerString(valTlv.tag, buf.subarray(valTlv.valueStart, valTlv.valueEnd)),
      });
      aoff = atv.rawEnd;
    }
    off = rdn.rawEnd;
  }
  return attrs;
}

function formatNameAttrs(attrs) {
  return attrs
    .map((a) => `${OID_SHORT[a.oid] || a.oid}=${a.value}`)
    .join(', ');
}

function parseDerTime(tag, str) {
  let yyyy, mm, dd, hh, mi, ss;
  if (tag === 0x17) {
    const yy = parseInt(str.slice(0, 2), 10);
    yyyy = String(yy >= 50 ? 1900 + yy : 2000 + yy);
    mm = str.slice(2, 4); dd = str.slice(4, 6);
    hh = str.slice(6, 8); mi = str.slice(8, 10); ss = str.slice(10, 12);
  } else if (tag === 0x18) {
    yyyy = str.slice(0, 4); mm = str.slice(4, 6); dd = str.slice(6, 8);
    hh = str.slice(8, 10); mi = str.slice(10, 12); ss = str.slice(12, 14);
  } else {
    return str;
  }
  return `${yyyy}-${mm}-${dd} ${hh}:${mi}:${ss} UTC`;
}

function parseX509Pem(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);

  const cert = readTLV(buf, 0);
  const tbs  = readTLV(buf, cert.valueStart);

  let off = tbs.valueStart;
  if (buf[off] === 0xa0) off = readTLV(buf, off).rawEnd;

  const serialTlv = readTLV(buf, off);
  const serialBytes = buf.subarray(serialTlv.valueStart, serialTlv.valueEnd);
  const serial = Array.from(serialBytes, (b) => b.toString(16).padStart(2, '0'))
    .join(':').toUpperCase();
  off = serialTlv.rawEnd;

  off = readTLV(buf, off).rawEnd;

  const issuerTlv = readTLV(buf, off);
  const issuerAttrs = parseNameAttrs(buf, issuerTlv);
  off = issuerTlv.rawEnd;

  const validityTlv = readTLV(buf, off);
  const nbTlv = readTLV(buf, validityTlv.valueStart);
  const naTlv = readTLV(buf, nbTlv.rawEnd);
  const notBefore = parseDerTime(nbTlv.tag,
    new TextDecoder().decode(buf.subarray(nbTlv.valueStart, nbTlv.valueEnd)));
  const notAfter  = parseDerTime(naTlv.tag,
    new TextDecoder().decode(buf.subarray(naTlv.valueStart, naTlv.valueEnd)));
  off = validityTlv.rawEnd;

  const subjectTlv = readTLV(buf, off);
  const subjectAttrs = parseNameAttrs(buf, subjectTlv);

  return {
    serial,
    issuer:  formatNameAttrs(issuerAttrs),
    subject: formatNameAttrs(subjectAttrs),
    notBefore,
    notAfter,
  };
}

function toUint8Array(x) {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  return new Uint8Array(x);
}

function fmtUTC(date) {
  return date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

const ATTR_OIDS = {
  C: '2.5.4.6', ST: '2.5.4.8', L: '2.5.4.7',
  O: '2.5.4.10', OU: '2.5.4.11', CN: '2.5.4.3',
};
const OID_ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3';

const OID_BASIC_CONSTRAINTS  = '2.5.29.19';
const OID_KEY_USAGE          = '2.5.29.15';
const OID_EXT_KEY_USAGE      = '2.5.29.37';
const OID_SUBJECT_KEY_ID     = '2.5.29.14';
const OID_AUTHORITY_KEY_ID   = '2.5.29.35';
const OID_CLIENT_AUTH        = '1.3.6.1.5.5.7.3.2';
const OID_EXTENSION_REQUEST  = '1.2.840.113549.1.9.14';

function nameFromAttrs(subjectAttrs) {
  const rdnSeq = subjectAttrs
    .filter((a) => a.value)
    .map((a) => {
      const oid = ATTR_OIDS[a.key];
      if (!oid) throw new Error('不支持的 Subject 属性: ' + a.key);
      return derSet(derSequence(derOid(oid), derUtf8(a.value)));
    });
  return derSequence(...rdnSeq);
}

function derTime(date) {
  const pad = (n, w = 2) => String(n).padStart(w, '0');
  const y = date.getUTCFullYear();
  const body = pad(date.getUTCMonth() + 1) + pad(date.getUTCDate()) +
               pad(date.getUTCHours()) + pad(date.getUTCMinutes()) +
               pad(date.getUTCSeconds()) + 'Z';
  if (y >= 1950 && y <= 2049) {
    return tlv(0x17, textEncoder.encode(pad(y % 100) + body));
  }
  return tlv(0x18, textEncoder.encode(pad(y, 4) + body));
}

/**
 * 为需要携带 MQTT ACL 扩展的证书类型构造 CSR 扩展（PKCS#9 extensionRequest）。
 * 与 edge/leader 的 -addext 扩展集合保持一致，但全部在浏览器内 DER 编码。
 */
async function buildAclCsrExtensions(type, spkiDer, aclJson) {
  const basicConstraints = type.isCa
    ? derSequence(
        derBool(true),
        ...(type.pathLen !== null ? [derInteger(new Uint8Array([type.pathLen]))] : [])
      )
    : derSequence();
  const keyUsage = type.isCa
    ? derBitStringN(new Uint8Array([0x06]), 1)
    : derBitStringN(new Uint8Array([0x80]), 7);
  const ski = new Uint8Array(
    await crypto.subtle.digest('SHA-1', extractBitStringContent(spkiDer))
  );

  const extensions = [
    derX509Extension(OID_BASIC_CONSTRAINTS, true, basicConstraints),
    derX509Extension(OID_KEY_USAGE, true, keyUsage),
  ];
  if (!type.isCa) {
    extensions.push(
      derX509Extension(OID_EXT_KEY_USAGE, false, derSequence(derOid(OID_CLIENT_AUTH)))
    );
  }
  extensions.push(
    derX509Extension(OID_SUBJECT_KEY_ID, false, derOctetString(ski)),
    derX509Extension(MQTT_ACL_OID, false, derUtf8(aclJson))
  );
  return extensions;
}

async function buildCsrPem(subjectAttrs, publicKeySpki, privateKey, extraExtensions = []) {
  const spki = toUint8Array(publicKeySpki);
  const subject = nameFromAttrs(subjectAttrs);
  const attributes = extraExtensions && extraExtensions.length
    ? tlv(0xa0, derSequence(
        derOid(OID_EXTENSION_REQUEST),
        derSet(derSequence(...extraExtensions))
      ))
    : tlv(0xa0, new Uint8Array(0));

  const cri = derSequence(
    derInteger(new Uint8Array([0x00])),
    subject,
    spki,
    attributes
  );

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, privateKey, cri)
  );
  const sigDer = ecdsaRawToDer(rawSig);

  const csrDer = derSequence(
    cri,
    derSequence(derOid(OID_ECDSA_WITH_SHA384)),
    derBitString(sigDer)
  );

  return pemFromDer(csrDer, 'CERTIFICATE REQUEST');
}

/* =========================================================================
 * 【修复】新增两个辅助函数：
 *   - extractBitStringContent：从 SPKI 里取 subjectPublicKey BIT STRING 的内容
 *   - extractSkidFromCertPem：从一张证书 PEM 里直接读出它自己声明的 SKID
 *
 * 它们解决之前 SKI/AKI 与远端签发证书算法不一致的问题：
 * 之前用的是 SHA-1(完整 SPKI)，远端/OpenSSL 用的是 SHA-1(BIT STRING 内容)。
 * ========================================================================= */

function extractBitStringContent(spkiDer) {
  const buf = toUint8Array(spkiDer);
  const spki = readTLV(buf, 0);
  if (spki.tag !== 0x30) throw new Error('SPKI 不是 SEQUENCE');
  const alg = readTLV(buf, spki.valueStart);
  if (alg.tag !== 0x30) throw new Error('SPKI AlgorithmIdentifier 异常');
  const bitStr = readTLV(buf, alg.rawEnd);
  if (bitStr.tag !== 0x03) throw new Error('SPKI 缺少 BIT STRING');
  return buf.slice(bitStr.valueStart + 1, bitStr.valueEnd); // 跳过 unusedBits
}

function extractSkidFromCertPem(certPem) {
  const b64 = String(certPem)
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const bin = atob(b64);
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);

  const OID_SKID = [0x06, 0x03, 0x55, 0x1D, 0x0E]; // 2.5.29.14
  outer:
  for (let i = 0; i < der.length - OID_SKID.length - 6; i++) {
    for (let j = 0; j < OID_SKID.length; j++) {
      if (der[i + j] !== OID_SKID[j]) continue outer;
    }
    let p = i + OID_SKID.length;
    if (der[p] === 0x01 && der[p + 1] === 0x01) p += 3; // critical BOOLEAN
    if (der[p] !== 0x04) continue;
    p++;
    let len1 = der[p++];
    if (len1 & 0x80) {
      const n = len1 & 0x7f;
      len1 = 0;
      for (let k = 0; k < n; k++) len1 = (len1 << 8) | der[p++];
    }
    if (der[p] !== 0x04) continue;
    p++;
    let len2 = der[p++];
    if (len2 & 0x80) {
      const n = len2 & 0x7f;
      len2 = 0;
      for (let k = 0; k < n; k++) len2 = (len2 << 8) | der[p++];
    }
    return der.slice(p, p + len2);
  }
  return null;
}

/**
 * 签发自签名或上级签发的 X.509 v3 证书。
 *
 * issuerCertPem 是新增的可选参数。传入后会：
 *   1) 直接从上级证书里提取它声明的 SKID 作为 AKID，不再自己重算；
 *   2) 如果上级证书压根没有 SKID 扩展，则本证书也不输出 AKID 扩展。
 * 这样能保证「下级.AKID == 上级.SKID」严格成立。
 */
async function issueCertificate({
  subjectAttrs,
  subjectDer: subjectDerOverride,
  subjectSpki,
  issuerAttrs,
  issuerSpki,
  issuerCertPem,
  issuerPrivateKey,
  isCa,
  pathLen,
  mqttAcl,
}) {
  const subjectDer = subjectDerOverride
    ? toUint8Array(subjectDerOverride)
    : nameFromAttrs(subjectAttrs);
  const issuerDer = nameFromAttrs(issuerAttrs);
  const spkiDer = toUint8Array(subjectSpki);

  const serial = new Uint8Array(16);
  crypto.getRandomValues(serial);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 0x01;

  const nowMs = Date.now();
  const notBefore = new Date(nowMs - 60 * 1000);
  const notAfter = new Date(nowMs + 36500 * 86400 * 1000);

  const sigAlg = derSequence(derOid(OID_ECDSA_WITH_SHA384));

  // 【修复】SKI：RFC 5280 §4.2.1.2 标准 —— SHA-1(subjectPublicKey BIT STRING)
  const ski = new Uint8Array(
    await crypto.subtle.digest('SHA-1', extractBitStringContent(spkiDer))
  );

  // 【修复】AKI：直接从 issuer 证书里提取它声明的 SKID
  let aki = null;
  if (issuerCertPem) {
    try {
      aki = extractSkidFromCertPem(issuerCertPem);
    } catch (e) {
      console.warn('从 issuer 证书提取 SKID 失败，将不输出 AKID 扩展', e);
      aki = null;
    }
  }

  const ext = (oid, critical, value) => derSequence(
    ...(critical
      ? [derOid(oid), derBool(true), derOctetString(value)]
      : [derOid(oid), derOctetString(value)])
  );

  const exts = [];

  exts.push(ext(
    OID_BASIC_CONSTRAINTS,
    true,
    isCa
      ? derSequence(derBool(true), derInteger(new Uint8Array([pathLen])))
      : derSequence()
  ));

  exts.push(ext(
    OID_KEY_USAGE,
    true,
    isCa
      ? derBitStringN(new Uint8Array([0x06]), 1)
      : derBitStringN(new Uint8Array([0x80]), 7)
  ));

  if (!isCa) {
    exts.push(ext(OID_EXT_KEY_USAGE, false, derSequence(derOid(OID_CLIENT_AUTH))));
  }

  exts.push(ext(OID_SUBJECT_KEY_ID, false, derOctetString(ski)));

  if (aki) {
    exts.push(ext(OID_AUTHORITY_KEY_ID, false, derSequence(tlv(0x80, aki))));
  }

  if (mqttAcl) {
    exts.push(ext(MQTT_ACL_OID, false, derUtf8(mqttAcl)));
  }

  const tbs = derSequence(
    tlv(0xa0, derInteger(new Uint8Array([0x02]))),
    derInteger(serial),
    sigAlg,
    issuerDer,
    derSequence(derTime(notBefore), derTime(notAfter)),
    subjectDer,
    spkiDer,
    tlv(0xa3, derSequence(...exts))
  );

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, issuerPrivateKey, tbs)
  );

  const certDer = derSequence(tbs, sigAlg, derBitString(ecdsaRawToDer(rawSig)));

  return {
    pem: pemFromDer(certDer, 'CERTIFICATE'),
    serial: Array.from(serial, (b) => b.toString(16).padStart(2, '0'))
      .join(':').toUpperCase(),
    notBefore: fmtUTC(notBefore),
    notAfter: fmtUTC(notAfter),
  };
}

/* ===== 外部 CSR 解析与验签 ===== */

const OID_EC_PUBLIC_KEY  = '1.2.840.10045.2.1';
const OID_RSA_PUBLIC_KEY = '1.2.840.113549.1.1.1';
const OID_ED25519        = '1.3.101.112';

const CURVE_OID_TO_NAME = {
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
};
const CURVE_HALF_LEN = { 'P-256': 32, 'P-384': 48, 'P-521': 66 };

const ECDSA_SIG_OID_TO_HASH = {
  '1.2.840.10045.4.3.2': 'SHA-256',
  '1.2.840.10045.4.3.3': 'SHA-384',
  '1.2.840.10045.4.3.4': 'SHA-512',
};
const RSA_SIG_OID_TO_HASH = {
  '1.2.840.113549.1.1.11': 'SHA-256',
  '1.2.840.113549.1.1.12': 'SHA-384',
  '1.2.840.113549.1.1.13': 'SHA-512',
};

function pemToDerBytes(pem) {
  const b64 = String(pem)
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  if (!b64) throw new Error('PEM 内容为空');
  let bin;
  try { bin = atob(b64); }
  catch (e) { throw new Error('PEM Base64 解码失败'); }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function extractCertExtensionValue(certPem, targetOid) {
  const buf = pemToDerBytes(certPem);
  const cert = readTLV(buf, 0);
  if (cert.tag !== 0x30) return null;
  const tbs = readTLV(buf, cert.valueStart);
  if (tbs.tag !== 0x30) return null;

  let off = tbs.valueStart;
  if (buf[off] === 0xa0) off = readTLV(buf, off).rawEnd;
  // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
  for (let i = 0; i < 6; i++) {
    if (off >= tbs.valueEnd) return null;
    off = readTLV(buf, off).rawEnd;
  }

  while (off < tbs.valueEnd) {
    const field = readTLV(buf, off);
    if (field.tag === 0xa3) {
      const seq = readTLV(buf, field.valueStart);
      if (seq.tag !== 0x30) return null;
      let eoff = seq.valueStart;
      while (eoff < seq.valueEnd) {
        const extTlv = readTLV(buf, eoff);
        if (extTlv.tag !== 0x30) { eoff = extTlv.rawEnd; continue; }
        let p = extTlv.valueStart;
        const oidTlv = readTLV(buf, p);
        if (oidTlv.tag !== 0x06) { eoff = extTlv.rawEnd; continue; }
        const oid = decodeOid(buf, oidTlv);
        p = oidTlv.rawEnd;
        if (p < extTlv.valueEnd && buf[p] === 0x01) {
          p = readTLV(buf, p).rawEnd; // critical BOOLEAN
        }
        if (p < extTlv.valueEnd) {
          const valTlv = readTLV(buf, p);
          if (oid === targetOid && valTlv.tag === 0x04) {
            return buf.slice(valTlv.valueStart, valTlv.valueEnd);
          }
        }
        eoff = extTlv.rawEnd;
      }
      return null;
    }
    off = field.rawEnd;
  }
  return null;
}

function extractMqttAclFromCertPem(certPem) {
  const value = extractCertExtensionValue(certPem, MQTT_ACL_OID);
  if (!value) return null;
  const buf = toUint8Array(value);
  const inner = readTLV(buf, 0);
  if (inner.tag !== 0x0c && inner.tag !== 0x16 && inner.tag !== 0x1e) {
    throw new Error('MQTT ACL 扩展不是 UTF8String');
  }
  return decodeDerString(inner.tag, buf.subarray(inner.valueStart, inner.valueEnd));
}

function certAclState(certPem, hasAcl) {
  if (!hasAcl || !certPem) return { certAclText: '', certAclMissing: false };
  try {
    const acl = extractMqttAclFromCertPem(certPem);
    return { certAclText: acl || '', certAclMissing: acl === null };
  } catch (e) {
    console.warn('解析证书 MQTT ACL 扩展失败', e);
    return { certAclText: '', certAclMissing: true };
  }
}

function parseSpkiAlgorithm(spkiDer) {
  const buf = toUint8Array(spkiDer);
  const top = readTLV(buf, 0);
  if (top.tag !== 0x30) throw new Error('SPKI 结构异常：缺少外层 SEQUENCE');
  const alg = readTLV(buf, top.valueStart);
  if (alg.tag !== 0x30) throw new Error('SPKI 结构异常：缺少 AlgorithmIdentifier');
  const oidTlv = readTLV(buf, alg.valueStart);
  if (oidTlv.tag !== 0x06) throw new Error('SPKI 结构异常：缺少算法 OID');

  let paramsOid = null;
  if (oidTlv.rawEnd < alg.valueEnd) {
    const p = readTLV(buf, oidTlv.rawEnd);
    if (p.tag === 0x06) paramsOid = decodeOid(buf, p);
  }
  return { oid: decodeOid(buf, oidTlv), paramsOid };
}

function describePublicKey(spkiDer) {
  try {
    const alg = parseSpkiAlgorithm(spkiDer);
    if (alg.oid === OID_EC_PUBLIC_KEY) {
      const curve = CURVE_OID_TO_NAME[alg.paramsOid] || alg.paramsOid || '未知曲线';
      return 'ECDSA / ' + curve;
    }
    if (alg.oid === OID_RSA_PUBLIC_KEY) return 'RSA';
    if (alg.oid === OID_ED25519) return 'Ed25519';
    return 'OID ' + alg.oid;
  } catch (e) {
    return '未知';
  }
}

function parseCsrPem(pem) {
  const buf = pemToDerBytes(pem);
  if (buf.length < 16) throw new Error('数据过短，不是有效的 CSR');

  const top = readTLV(buf, 0);
  if (top.tag !== 0x30) throw new Error('不是合法的 PKCS#10 结构（缺少外层 SEQUENCE）');

  const cri = readTLV(buf, top.valueStart);
  if (cri.tag !== 0x30) throw new Error('CSR 结构异常：缺少 CertificationRequestInfo');

  let off = cri.valueStart;

  const versionTlv = readTLV(buf, off);
  if (versionTlv.tag !== 0x02) throw new Error('CSR 结构异常：版本字段不是 INTEGER');
  off = versionTlv.rawEnd;

  const subjectTlv = readTLV(buf, off);
  if (subjectTlv.tag !== 0x30) throw new Error('CSR 结构异常：Subject 字段不是 SEQUENCE');
  off = subjectTlv.rawEnd;

  const spkiTlv = readTLV(buf, off);
  if (spkiTlv.tag !== 0x30) throw new Error('CSR 结构异常：公钥字段不是 SEQUENCE');

  const sigAlgTlv = readTLV(buf, cri.rawEnd);
  if (sigAlgTlv.tag !== 0x30) throw new Error('CSR 结构异常：缺少签名算法');

  const sigAlgOidTlv = readTLV(buf, sigAlgTlv.valueStart);
  if (sigAlgOidTlv.tag !== 0x06) throw new Error('CSR 结构异常：缺少签名算法 OID');

  const sigBitsTlv = readTLV(buf, sigAlgTlv.rawEnd);
  if (sigBitsTlv.tag !== 0x03) throw new Error('CSR 结构异常：缺少签名 BIT STRING');
  if (sigBitsTlv.valueEnd - sigBitsTlv.valueStart < 2) throw new Error('CSR 签名为空');

  const subjectAttrs = parseNameAttrs(buf, subjectTlv);
  const subjectString = formatNameAttrs(subjectAttrs);
  const cnAttr = subjectAttrs.find((a) => a.oid === '2.5.4.3');
  const spkiDer = buf.slice(spkiTlv.rawStart, spkiTlv.rawEnd);

  return {
    subjectAttrs,
    subjectString,
    cn: cnAttr ? cnAttr.value : '',
    subjectDer: buf.slice(subjectTlv.rawStart, subjectTlv.rawEnd),
    spkiDer,
    criDer: buf.slice(cri.rawStart, cri.rawEnd),
    sigAlgOid: decodeOid(buf, sigAlgOidTlv),
    signature: buf.slice(sigBitsTlv.valueStart + 1, sigBitsTlv.valueEnd),
    keyAlgLabel: describePublicKey(spkiDer),
  };
}

function intToFixedBytes(bytes, len) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  const v = bytes.subarray(i);
  if (v.length > len) throw new Error('签名整数超出曲线长度');
  const out = new Uint8Array(len);
  out.set(v, len - v.length);
  return out;
}

function ecdsaDerToRaw(der, halfLen) {
  const buf = toUint8Array(der);
  const seq = readTLV(buf, 0);
  if (seq.tag !== 0x30) throw new Error('ECDSA 签名不是 SEQUENCE');
  const rTlv = readTLV(buf, seq.valueStart);
  if (rTlv.tag !== 0x02) throw new Error('ECDSA 签名 r 不是 INTEGER');
  const sTlv = readTLV(buf, rTlv.rawEnd);
  if (sTlv.tag !== 0x02) throw new Error('ECDSA 签名 s 不是 INTEGER');

  const out = new Uint8Array(halfLen * 2);
  out.set(intToFixedBytes(buf.subarray(rTlv.valueStart, rTlv.valueEnd), halfLen), 0);
  out.set(intToFixedBytes(buf.subarray(sTlv.valueStart, sTlv.valueEnd), halfLen), halfLen);
  return out;
}

async function verifyCsrSignature(info) {
  const alg = parseSpkiAlgorithm(info.spkiDer);
  const subtle = crypto.subtle;

  if (alg.oid === OID_EC_PUBLIC_KEY) {
    const curve = CURVE_OID_TO_NAME[alg.paramsOid];
    const hash = ECDSA_SIG_OID_TO_HASH[info.sigAlgOid];
    if (!curve) throw new Error('不支持的 EC 曲线 OID：' + alg.paramsOid);
    if (!hash) throw new Error('不支持的 ECDSA 签名算法 OID：' + info.sigAlgOid);

    const key = await subtle.importKey(
      'spki', toUint8Array(info.spkiDer),
      { name: 'ECDSA', namedCurve: curve }, false, ['verify']
    );
    const raw = ecdsaDerToRaw(info.signature, CURVE_HALF_LEN[curve]);
    return await subtle.verify(
      { name: 'ECDSA', hash }, key, raw, toUint8Array(info.criDer)
    );
  }

  if (alg.oid === OID_RSA_PUBLIC_KEY) {
    const hash = RSA_SIG_OID_TO_HASH[info.sigAlgOid];
    if (!hash) throw new Error('不支持的 RSA 签名算法 OID：' + info.sigAlgOid);

    const key = await subtle.importKey(
      'spki', toUint8Array(info.spkiDer),
      { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']
    );
    return await subtle.verify(
      'RSASSA-PKCS1-v1_5', key,
      toUint8Array(info.signature), toUint8Array(info.criDer)
    );
  }

  throw new Error('暂不支持校验该公钥算法：' + alg.oid);
}

/* ===== 工作量证明（防止恶意注册） ===== */
// 服务端签发接口要求请求携带 pow: { challenge, nonce }，
// 其中 SHA-256("<challenge>:<nonce>") 必须具有至少 difficulty 个前导零位。
const OTMC_POW_CHALLENGE_ENDPOINT = '/api/v1/space/pow/challenge';
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function sha256Compress(state, block, w) {
  for (let i = 0; i < 16; i++) {
    const o = i * 4;
    w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15];
    const y = w[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }

  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const temp2 = (S0 + maj) >>> 0;
    h = g; g = f; f = e; e = (d + temp1) >>> 0;
    d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
  }

  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
  state[5] = (state[5] + f) >>> 0;
  state[6] = (state[6] + g) >>> 0;
  state[7] = (state[7] + h) >>> 0;
}

function messageLeadingZeroBits(state) {
  let bits = 0;
  for (let i = 0; i < 8; i++) {
    if (state[i] === 0) {
      bits += 32;
      continue;
    }
    bits += Math.clz32(state[i]);
    break;
  }
  return bits;
}

// 挑战固定为 64 个十六进制字符（恰好 64 字节），因此第一块 SHA-256 输入
// 永远只包含 challenge，可以在循环外预先压缩；循环内只需重算第二块。
function solvePow(challenge, difficulty) {
  if (typeof challenge !== 'string' || !/^[0-9a-f]{64}$/.test(challenge)) {
    throw new Error('无效的工作量证明 challenge');
  }
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 64) {
    throw new Error('无效的工作量证明 difficulty');
  }

  const block = new Uint8Array(128);
  block.set(textEncoder.encode(challenge), 0);
  const w = new Uint32Array(64);

  const prefixState = new Uint32Array(SHA256_IV);
  sha256Compress(prefixState, block.subarray(0, 64), w);
  const state = new Uint32Array(8);
  const view = new DataView(block.buffer);
  block[64] = 0x3a; // ':'

  for (let nonce = 0; nonce < 0x100000000; nonce++) {
    const nonceText = String(nonce);
    let p = 65;
    for (let i = 0; i < nonceText.length; i++) block[p++] = nonceText.charCodeAt(i);

    block.fill(0, p, 128);
    block[p] = 0x80;
    view.setUint32(120, 0);
    view.setUint32(124, p * 8);

    state.set(prefixState);
    sha256Compress(state, block.subarray(64, 128), w);
    if (messageLeadingZeroBits(state) >= difficulty) return nonceText;
  }
  throw new Error('工作量证明 nonce 搜索超出范围');
}

async function fetchPowChallenge() {
  const resp = await fetch(OTMC_POW_CHALLENGE_ENDPOINT, {
    method: 'GET',
    credentials: 'include',
    cache: 'no-store',
  });
  if (resp.redirected) {
    throw new Error(`获取工作量证明挑战被意外重定向至 ${resp.url}，请检查 Cloudflare 的 Redirect Rules 或 Page Rules`);
  }
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    throw new Error(`获取工作量证明挑战失败：HTTP ${resp.status} ${text}`);
  }
  const data = await resp.json();
  if (
    data?.algorithm !== 'sha256' ||
    typeof data?.challenge !== 'string' || !/^[0-9a-f]{64}$/.test(data.challenge) ||
    !Number.isInteger(data?.difficulty) || data.difficulty < 1 || data.difficulty > 64
  ) {
    throw new Error('工作量证明挑战响应格式无效');
  }
  return data;
}

/* ===== 远端签发 ===== */
const OTMC_SIGN_ENDPOINT = '/api/v1/space/sign/client/space-1st-level';
const USE_MOCK_SIGN_SERVER = false;

const MOCK_CERT_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'MOCKCERTIFICATEFROMOTMCSERVERREPLACEWITHREALRESPONSEMOCKCERTIFICATE',
  'FROMOTMCSERVERREPLACEWITHREALRESPONSEMOCKCERTIFICATEFROMOTMCSERVER',
  '-----END CERTIFICATE-----',
].join('\n');

async function requestRemoteSignature(csrPem, type) {
  const payload = {
    csr: csrPem,
    profile: 'space-1st-level',
    keyUsage: ['keyCertSign', 'cRLSign'],
    basicConstraints: { cA: true, pathLen: type.pathLen },
    requestedDays: 36500,
    client: 'otmc-browser-leader',
  };

  if (USE_MOCK_SIGN_SERVER) {
    console.info('[mock] POST', OTMC_SIGN_ENDPOINT, payload);
    await new Promise((r) => setTimeout(r, 900));
    const nowMs = Date.now();
    return {
      pem: MOCK_CERT_PEM,
      serial: '00:MOCK:00:00:00:01',
      issuer: 'CN=OTMC Client Broker Intermediate CA（远端 · mock）',
      notBefore: fmtUTC(new Date(nowMs - 60 * 1000)),
      notAfter: fmtUTC(new Date(nowMs + 36500 * 86400 * 1000)),
      isMock: true,
    };
  }

  const powChallenge = await fetchPowChallenge();
  const powNonce = solvePow(powChallenge.challenge, powChallenge.difficulty);
  payload.pow = { challenge: powChallenge.challenge, nonce: powNonce };

  const resp = await fetch(OTMC_SIGN_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify(payload),
  });
  if (resp.redirected) {
    throw new Error(`请求被意外重定向至 ${resp.url}，请检查 Cloudflare 的 Redirect Rules 或 Page Rules`);
  }

  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    throw new Error(`远端签发失败：HTTP ${resp.status} ${text}`);
  }

  const data = await resp.json();
  console.log('requestRemoteSignature:: data:=<', data, '>');
  const pem = data.certificate || data.certPem || data.crt;
  if (!pem) throw new Error('远端响应缺少 certificate 字段');

  return {
    pem,
    serial: data.serial || '',
    issuer: data.issuer || '',
    notBefore: data.notBefore || '',
    notAfter: data.notAfter || '',
    isMock: false,
  };
}

const CERT_TYPES = {
  'space-top': {
    label: '空间1级证书Space 1st-Level CA',
    hint: '由 Client Broker Intermediate CA（client-broker-inter）签发，自身 CA:TRUE、pathlen:2，含 MQTT ACL 扩展 1.3.6.1.4.1.99999.1.1，用于签发 Space 2nd-Level CA。对应脚本第 3 节。',
    recordKey: 'client-space-top',
    filePrefix: 'client-space-top',
    subjectDefaults: {
      C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
      CN: 'OTMC-Client_Intermediate_4_Space_1st_level_Cert',
    },
    isCa: true,
    pathLen: 2,
    remote: true,
    hasAcl: true,
    caName: 'client-broker-inter',
    caLabel: 'Client Broker Intermediate CA',
    extDescription: 'basicConstraints=critical,CA:TRUE,pathlen:2、keyUsage=critical,keyCertSign,cRLSign、subjectKeyIdentifier=hash、1.3.6.1.4.1.99999.1.1（MQTT ACL）',
    extFile: [
      '[ v3_req ]',
      'authorityKeyIdentifier = keyid,issuer',
      'basicConstraints = critical, CA:TRUE, pathlen:2',
      'keyUsage = critical, keyCertSign, cRLSign',
      'subjectKeyIdentifier = hash',
    ].join('\n'),
  },
  'space-inter': {
    label: '空间2级证书Space 2nd-Level CA',
    hint: '由 Space 1st-Level CA（client-space-top）签发，自身 CA:TRUE、pathlen:0，用于签发 Client Leaf 终端证书。对应脚本第 4 节。',
    recordKey: 'client-space-inter',
    filePrefix: 'client-space-inter',
    subjectDefaults: {
      C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
      CN: 'OTMC-Client_Intermediate_4_Space_2nd_level_Cert',
    },
    isCa: true,
    pathLen: 0,
    remote: false,
    hasAcl: false,
    caName: 'client-space-top',
    caLabel: 'Space 1st-Level CA',
    extDescription: 'basicConstraints=critical,CA:TRUE,pathlen:0、keyUsage=critical,keyCertSign,cRLSign',
    extFile: [
      '[ v3_req ]',
      'authorityKeyIdentifier = keyid,issuer',
      'basicConstraints = critical, CA:TRUE, pathlen:0',
      'keyUsage = critical, keyCertSign, cRLSign',
      'subjectKeyIdentifier = hash',
    ].join('\n'),
  },
  'client-leaf': {
    label: '空间叶子证书Client Leaf',
    hint: '由 Space 2nd-Level CA（client-space-inter）签发，用于 MQTT mTLS 客户端身份。',
    recordKey: 'client-space-leaf',
    filePrefix: 'client-space-leaf',
    subjectDefaults: {
      C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
      CN: 'OTMC-Client_Leaf_4_Space_3rd_level_Cert',
    },
    isCa: false,
    pathLen: null,
    remote: false,
    hasAcl: false,
    caName: 'client-space-inter',
    caLabel: 'Space 2nd-Level CA',
    extDescription: 'basicConstraints=CA:FALSE、keyUsage=critical,digitalSignature、extendedKeyUsage=clientAuth',
    extFile: [
      '[ v3_req ]',
      'basicConstraints = CA:FALSE',
      'keyUsage = critical, digitalSignature',
      'extendedKeyUsage = clientAuth',
      'subjectKeyIdentifier = hash',
      'authorityKeyIdentifier = keyid,issuer',
    ].join('\n'),
  },
};

const DB_NAME = 'omtc-mtls-keystore';
const DB_VERSION = 1;

const STORE_NAMES = [
  'browser_leader_cert_and_keys',
  'browser_follower_cert_and_keys',
];

const STORE_NAME = 'browser_leader_cert_and_keys';

let dbPromise = null;

function ensureAllStores(db) {
  STORE_NAMES.forEach((name) => {
    if (!db.objectStoreNames.contains(name)) db.createObjectStore(name);
  });
}

function hasAllStores(db) {
  return STORE_NAMES.every((n) => db.objectStoreNames.contains(n));
}

function openRaw(name, version) {
  return new Promise((resolve, reject) => {
    let req;
    try {
      req = (version == null) ? indexedDB.open(name) : indexedDB.open(name, version);
    } catch (e) { return reject(e); }

    req.onupgradeneeded = () => ensureAllStores(req.result);
    req.onblocked = () => {
      const err = new Error('IndexedDB 升级被其他标签页阻塞，请关闭本站其他标签页后刷新重试');
      err.name = 'BlockedError';
      reject(err);
    };
    req.onerror = () => reject(req.error || new Error('IndexedDB 打开失败'));
    req.onsuccess = () => resolve(req.result);
  });
}

async function openWithRepair() {
  let db;
  try {
    db = await openRaw(DB_NAME, DB_VERSION);
  } catch (e) {
    if (e && e.name === 'VersionError') {
      db = await openRaw(DB_NAME);
    } else { throw e; }
  }
  if (hasAllStores(db)) return db;
  const nextVersion = db.version + 1;
  db.close();
  const db2 = await openRaw(DB_NAME, nextVersion);
  if (!hasAllStores(db2)) {
    db2.close();
    throw new Error('IndexedDB 补建 object store 失败');
  }
  return db2;
}

function openDB() {
  if (dbPromise) return dbPromise;
  dbPromise = openWithRepair().then((db) => {
    db.onversionchange = () => { db.close(); dbPromise = null; };
    return db;
  });
  dbPromise.catch(() => { dbPromise = null; });
  return dbPromise;
}

async function dbGet(key) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function dbPut(key, value) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error || new Error('写入事务被中止'));
  });
}

async function dbDelete(key) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error || new Error('删除事务被中止'));
  });
}

const app = createApp({
  template: '#app-template',
  setup() {
    const mqMobile = window.matchMedia('(max-width: 768px)');
    const isMobile = ref(mqMobile.matches);

    const collapsed = ref(false);
    const drawerOpen = ref(false);
    const selectedKeys = ref(['setup']);

    const toggleMenu = () => {
      if (isMobile.value) drawerOpen.value = !drawerOpen.value;
      else collapsed.value = !collapsed.value;
    };

    const onMediaChange = (e) => {
      isMobile.value = e.matches;
      if (!e.matches) drawerOpen.value = false;
    };

    onMounted(() => {
      if (mqMobile.addEventListener) mqMobile.addEventListener('change', onMediaChange);
      else if (mqMobile.addListener) mqMobile.addListener(onMediaChange);
    });

    onBeforeUnmount(() => {
      if (mqMobile.removeEventListener) mqMobile.removeEventListener('change', onMediaChange);
      else if (mqMobile.removeListener) mqMobile.removeListener(onMediaChange);
    });

    const subjectFields = [
      { key: 'C',  label: 'C (Country)',          placeholder: 'JP' },
      { key: 'ST', label: 'ST (State / Province)', placeholder: 'Tokyo' },
      { key: 'L',  label: 'L (Locality)',          placeholder: '(可选)' },
      { key: 'O',  label: 'O (Organization)',      placeholder: 'Client' },
      { key: 'OU', label: 'OU (Org Unit)',         placeholder: '(可选)' },
      { key: 'CN', label: 'CN (Common Name)',      placeholder: '' },
    ];

    const typeOptions = Object.entries(CERT_TYPES).map(([value, t]) => ({
      label: t.label,
      value,
    }));

    const currentTypeKey = ref('client-leaf');
    const currentType = computed(() => CERT_TYPES[currentTypeKey.value]);

    const form = reactive({ ...CERT_TYPES['client-leaf'].subjectDefaults });

    const result = reactive({
      csrPem: '',
      publicKeyPem: '',
      subject: '',
      createdAt: '',
      certPem: '',
      certSerial: '',
      certIssuer: '',
      certNotBefore: '',
      certNotAfter: '',
      certIsMock: false,
      certAclText: '',
      certAclMissing: false,
    });

    const loading = ref(false);
    const signing = ref(false);
    const hasStored = ref(false);
    const cryptoOk = ref(true);
    const indexedDbOk = ref(true);
    const dbError = ref('');

    const hasResult = computed(() => !!(result.csrPem || result.publicKeyPem));

    /* ===== MQTT ACL 规则编辑（仅 Space 1st-Level CA） ===== */
    const aclText = ref(DEFAULT_MQTT_ACL_TEXT);
    const aclError = ref('');
    const aclJson = ref(JSON.stringify(DEFAULT_MQTT_ACL_RULE));

    watch(aclText, (val) => {
      const trimmed = (val || '').trim();
      if (!trimmed) {
        aclError.value = 'MQTT ACL 不能为空';
        return;
      }
      try {
        const parsed = JSON.parse(trimmed);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('顶层必须是 JSON 对象');
        }
        aclError.value = '';
        aclJson.value = JSON.stringify(parsed);
      } catch (e) {
        aclError.value = `MQTT ACL JSON 解析失败：${e.message}（继续使用上一次有效规则）`;
      }
    });

    const resetAcl = () => {
      aclText.value = DEFAULT_MQTT_ACL_TEXT;
    };

    const aclExtLine = computed(() =>
      `${MQTT_ACL_OID} = ASN1:UTF8String:${aclJson.value}`
    );

    const extFileText = computed(() => {
      const t = currentType.value;
      if (!t.hasAcl) return t.extFile;
      return `${t.extFile}\n# MQTT ACL 规则模板（占位符由 Broker 填充）\n${aclExtLine.value}`;
    });

    async function buildExtensionsForType(type, spkiDer) {
      if (!type.hasAcl) return [];
      return await buildAclCsrExtensions(type, spkiDer, aclJson.value);
    }

    let aclRefreshTimer = null;

    async function refreshAclCsr() {
      const typeKey = currentTypeKey.value;
      const type = currentType.value;
      if (!type.hasAcl || !result.csrPem) return;
      try {
        const rec = await dbGet(type.recordKey);
        if (!rec || !rec.privateKey) return;
        const extensions = await buildExtensionsForType(
          type,
          toUint8Array(rec.publicKeySpki)
        );
        const csrPem = await buildCsrPem(
          rec.subjectAttrs,
          rec.publicKeySpki,
          rec.privateKey,
          extensions
        );
        if (currentTypeKey.value !== typeKey) return;
        result.csrPem = csrPem;
      } catch (e) {
        console.warn('刷新 CSR MQTT ACL 扩展失败', e);
      }
    }

    watch(aclJson, () => {
      if (!currentType.value.hasAcl || !result.csrPem) return;
      if (aclRefreshTimer) clearTimeout(aclRefreshTimer);
      aclRefreshTimer = setTimeout(() => {
        aclRefreshTimer = null;
        refreshAclCsr();
      }, 300);
    });

    async function ensureAclCsrCurrent() {
      if (aclRefreshTimer) {
        clearTimeout(aclRefreshTimer);
        aclRefreshTimer = null;
      }
      await refreshAclCsr();
      return result.csrPem;
    }

    const extCsrPem = ref('');
    const extCsrInfo = ref(null);
    const extCsrError = ref('');
    const extCsrVerify = ref('');
    const extSigning = ref(false);
    const extCertPem = ref('');
    const extCertChainPem = ref('');
    const extChainWarnings = ref([]);
    const extChainIncludes = reactive({ inter: false, top: false });
    const extCertMeta = reactive({ serial: '', issuer: '', notBefore: '', notAfter: '' });
    let extParseTimer = null;

    const extCertFileName = computed(() => {
      const base = (extCsrInfo.value && extCsrInfo.value.cn) || 'client-space-leaf-ext';
      return String(base).replace(/[^\w.-]+/g, '_') + '.crt';
    });

    const extChainFileName = computed(() => {
      const base = (extCsrInfo.value && extCsrInfo.value.cn) || 'client-space-leaf-ext';
      return String(base).replace(/[^\w.-]+/g, '_') + '-chain.pem';
    });

    function resetExtResult() {
      extCertPem.value = '';
      extCertChainPem.value = '';
      extChainWarnings.value = [];
      extChainIncludes.inter = false;
      extChainIncludes.top = false;
      Object.assign(extCertMeta, { serial: '', issuer: '', notBefore: '', notAfter: '' });
    }

    watch(extCsrPem, () => {
      extCsrInfo.value = null;
      extCsrError.value = '';
      extCsrVerify.value = '';
      resetExtResult();
      if (extParseTimer) { clearTimeout(extParseTimer); extParseTimer = null; }
      const text = (extCsrPem.value || '').trim();
      if (!text) return;
      extParseTimer = setTimeout(() => {
        extParseTimer = null;
        onParseExtCsr(true);
      }, 500);
    });

    async function onParseExtCsr(silent) {
      extCsrInfo.value = null;
      extCsrError.value = '';
      extCsrVerify.value = '';

      const text = (extCsrPem.value || '').trim();
      if (!text) {
        if (!silent) message.warning('请先粘贴其他设备的叶子证书 CSR');
        return;
      }

      let info;
      try {
        info = parseCsrPem(text);
      } catch (e) {
        extCsrError.value = 'CSR 解析失败：' + (e && e.message ? e.message : e);
        if (!silent) message.error(extCsrError.value);
        return;
      }

      extCsrInfo.value = info;

      try {
        const ok = await verifyCsrSignature(info);
        extCsrVerify.value = ok ? 'ok' : 'fail';
        if (!ok && !silent) message.warning('CSR 自签名验证未通过，请确认 CSR 是否被修改');
      } catch (e) {
        extCsrVerify.value = 'unsupported';
        console.warn('CSR 签名验证跳过：', e);
      }

      if (!silent) message.success('CSR 解析成功：' + (info.subjectString || '(空 Subject)'));
    }

    async function onSignExtCsr() {
      const info = extCsrInfo.value;
      if (!info) { message.warning('请先粘贴并解析其他设备的 CSR'); return; }
      if (!cryptoOk.value) { message.error('当前环境不支持 Web Crypto API'); return; }

      extSigning.value = true;
      try {
        const caRecKey = 'client-space-inter';
        const caRec = await dbGet(caRecKey);
        if (!caRec || !caRec.privateKey) {
          throw new Error('本机没有找到 Space 2nd-Level CA 私钥，请先在该页签生成密钥对与 CSR');
        }
        if (!caRec.certPem) {
          throw new Error('本机 Space 2nd-Level CA 尚未签发证书。请先在本页签上方完成「用本机 1 级密钥签发证书」。');
        }

        const cert = await issueCertificate({
          subjectDer: info.subjectDer,
          subjectSpki: info.spkiDer,
          issuerAttrs: caRec.subjectAttrs,
          issuerSpki: toUint8Array(caRec.publicKeySpki),
          issuerCertPem: caRec.certPem,             // ★ 传入上级证书
          issuerPrivateKey: caRec.privateKey,
          isCa: false,
          pathLen: null,
        });

        // ===== 自检：叶子证书的 AKID 必须等于 2nd 的 SKID =====
        try {
          const leafSkid = extractSkidFromCertPem(caRec.certPem);
          const newLeafAkid = (() => {
            const der = pemToDerBytes(cert.pem);
            const OID_AKID = [0x06, 0x03, 0x55, 0x1D, 0x23];
            outer:
            for (let i = 0; i < der.length - OID_AKID.length - 6; i++) {
              for (let j = 0; j < OID_AKID.length; j++) {
                if (der[i + j] !== OID_AKID[j]) continue outer;
              }
              let p = i + OID_AKID.length;
              if (der[p] === 0x01 && der[p + 1] === 0x01) p += 3;
              if (der[p] !== 0x04) continue;
              p++;
              let l1 = der[p++]; if (l1 > 0x80) continue;
              if (der[p] !== 0x30) continue;
              p++;
              let l2 = der[p++]; if (l2 > 0x80) continue;
              if (der[p] !== 0x80) continue;
              p++;
              let l3 = der[p++]; if (l3 > 0x80) continue;
              return der.slice(p, p + l3);
            }
            return null;
          })();
          if (leafSkid && newLeafAkid) {
            const same = leafSkid.length === newLeafAkid.length &&
                         leafSkid.every((b, i) => b === newLeafAkid[i]);
            if (!same) {
              throw new Error(
                '签发自检失败：新叶子证书 AKID 与 2nd CA 的 SKID 不匹配。\n' +
                '  2nd SKID: ' + Array.from(leafSkid).map(b=>b.toString(16).padStart(2,'0')).join('') + '\n' +
                '  leaf AKID:' + Array.from(newLeafAkid).map(b=>b.toString(16).padStart(2,'0')).join('')
              );
            }
          }
        } catch (e) {
          if (e.message.startsWith('签发自检失败')) throw e;
          console.warn('自检时出错（忽略）', e);
        }

        let parsed = {};
        try { parsed = parseX509Pem(cert.pem); }
        catch (e) { console.warn('解析签发证书 PEM 失败', e); }

        extCertPem.value = cert.pem;
        Object.assign(extCertMeta, {
          serial: parsed.serial || cert.serial || '',
          issuer: parsed.issuer || caRec.subject || '',
          notBefore: parsed.notBefore || cert.notBefore || '',
          notAfter: parsed.notAfter || cert.notAfter || '',
        });

        const chainParts = [cert.pem];
        const warnings = [];
        let hasInter = false;
        let hasTop = false;

        try {
          const interRec = await dbGet('client-space-inter');
          if (interRec && interRec.certPem) {
            chainParts.push(interRec.certPem);
            hasInter = true;
          } else {
            warnings.push('缺少 Space 2nd-Level CA 的已签发证书。请先切到「空间2级证书Space 2nd-Level CA」页签，用本机 1 级密钥完成签发。');
          }
        } catch (e) {
          console.warn('读取 2 级 CA 证书失败', e);
          warnings.push('读取 Space 2nd-Level CA 证书失败：' + (e && e.message ? e.message : e));
        }

        try {
          const topRec = await dbGet('client-space-top');
          if (topRec && topRec.certPem) {
            chainParts.push(topRec.certPem);
            hasTop = true;
          } else {
            warnings.push('缺少 Space 1st-Level CA 的已签发证书。请先切到「空间1级证书Space 1st-Level CA」页签，向 OTMC 总服务器获取签发证书。');
          }
        } catch (e) {
          console.warn('读取 1 级 CA 证书失败', e);
          warnings.push('读取 Space 1st-Level CA 证书失败：' + (e && e.message ? e.message : e));
        }

        extCertChainPem.value = chainParts.join('\n');
        extChainWarnings.value = warnings;
        extChainIncludes.inter = hasInter;
        extChainIncludes.top = hasTop;

        if (warnings.length === 0) {
          message.success('已用本机 Space 2nd-Level CA 为该 CSR 签发叶子证书，并组装完整证书链（叶子 → 2 级 CA → 1 级 CA）');
        } else {
          message.warning(`叶子证书已签发，但证书链不完整（缺少 ${warnings.length} 张上级证书）`);
        }
      } catch (e) {
        console.error(e);
        message.error('签发失败：' + (e && e.message ? e.message : e));
      } finally {
        extSigning.value = false;
      }
    }

    function onClearExt() {
      extCsrPem.value = '';
      extCsrInfo.value = null;
      extCsrError.value = '';
      extCsrVerify.value = '';
      resetExtResult();
      if (extParseTimer) { clearTimeout(extParseTimer); extParseTimer = null; }
    }

    const subjectString = computed(() =>
      subjectFields
        .filter((f) => form[f.key])
        .map((f) => `/${f.key}=${form[f.key]}`)
        .join('')
    );

    const signCommand = computed(() => {
      const t = currentType.value;
      const lines = [
        'openssl x509 -req \\',
        `  -in ${t.filePrefix}.csr \\`,
        `  -CA ${t.caName}.crt \\`,
        `  -CAkey ${t.caName}.key \\`,
        '  -CAcreateserial \\',
        '  -sha384 \\',
        '  -days 36500 \\',
      ];
      if (t.hasAcl) lines.push('  -copy_extensions copy \\');
      lines.push(
        `  -out ${t.filePrefix}.crt \\`,
        `  -extfile ${t.filePrefix}.ext \\`,
        '  -extensions v3_req'
      );
      return lines.join('\n');
    });

    const signButtonLabel = computed(() => {
      const k = currentTypeKey.value;
      if (k === 'space-top') return '获取 OTMC 签发证书';
      if (k === 'space-inter') return '用本机 1 级密钥签发证书';
      return '用本机 2 级密钥签发证书';
    });

    function resetResult() {
      Object.assign(result, {
        csrPem: '', publicKeyPem: '', subject: '', createdAt: '',
        certPem: '', certSerial: '', certIssuer: '',
        certNotBefore: '', certNotAfter: '', certIsMock: false,
        certAclText: '', certAclMissing: false,
      });
    }

    function fillFormFromAttrs(attrs) {
      if (!Array.isArray(attrs)) return;
      attrs.forEach((a) => { if (a.key in form) form[a.key] = a.value; });
    }

    async function checkStored() {
      if (!indexedDbOk.value) { hasStored.value = false; return false; }
      try {
        const record = await dbGet(currentType.value.recordKey);
        hasStored.value = !!(record && record.privateKey);
        return hasStored.value;
      } catch (e) {
        hasStored.value = false;
        return false;
      }
    }

    async function loadFromDb(silent) {
      const t = currentType.value;
      loading.value = true;
      try {
        const record = await dbGet(t.recordKey);
        if (!record || !record.privateKey) {
          hasStored.value = false;
          if (!silent) message.warning(`IndexedDB 中没有找到 ${t.label} 的密钥`);
          return false;
        }

        const csrExtensions = await buildExtensionsForType(
          t,
          toUint8Array(record.publicKeySpki)
        );
        const csrPem = await buildCsrPem(
          record.subjectAttrs,
          record.publicKeySpki,
          record.privateKey,
          csrExtensions
        );

        fillFormFromAttrs(record.subjectAttrs);

        let certSerial = record.certSerial || '';
        let certIssuer = record.certIssuer || '';
        let certNotBefore = record.certNotBefore || '';
        let certNotAfter = record.certNotAfter || '';
        if (record.certPem) {
          try {
            const p = parseX509Pem(record.certPem);
            certSerial = p.serial || certSerial;
            certIssuer = p.issuer || certIssuer;
            certNotBefore = p.notBefore || certNotBefore;
            certNotAfter = p.notAfter || certNotAfter;
          } catch (e) {
            console.warn('解析已存证书 PEM 失败（可能为 mock 证书）', e);
          }
        }

        const aclState = certAclState(record.certPem || '', t.hasAcl);

        Object.assign(result, {
          csrPem,
          publicKeyPem: pemFromDer(toUint8Array(record.publicKeySpki), 'PUBLIC KEY'),
          subject: record.subject || '',
          createdAt: record.createdAt || '',
          certPem: record.certPem || '',
          certSerial,
          certIssuer,
          certNotBefore,
          certNotAfter,
          certIsMock: false,
          certAclText: aclState.certAclText,
          certAclMissing: aclState.certAclMissing,
        });

        hasStored.value = true;
        if (!silent) message.success(`已从 IndexedDB 加载 ${t.label} 密钥并重新生成 CSR 签名`);
        return true;
      } catch (e) {
        console.error(e);
        if (!silent) message.error('加载失败：' + (e && e.message ? e.message : e));
        return false;
      } finally {
        loading.value = false;
      }
    }

    async function onTypeChange() {
      const t = currentType.value;
      Object.assign(form, t.subjectDefaults);
      resetResult();
      const stored = await checkStored();
      if (!stored) {
        message.info(`已切换到：${t.label}（IndexedDB 中暂无该类型密钥）`);
        return;
      }
      const ok = await loadFromDb(true);
      if (ok) message.success(`已切换到：${t.label}，并从 IndexedDB 自动加载密钥与 CSR`);
      else message.warning(`已切换到：${t.label}，但自动加载失败，请点击“从 IndexedDB 加载”重试`);
    }

    async function generateKeyPairAndStore() {
      const t = currentType.value;
      const attrs = subjectFields.map((f) => ({
        key: f.key,
        value: (form[f.key] || '').trim(),
      }));

      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-384' },
        false,
        ['sign', 'verify']
      );

      const spki = new Uint8Array(
        await crypto.subtle.exportKey('spki', keyPair.publicKey)
      );

      const createdAt = new Date().toISOString();
      const subject = attrs
        .filter((a) => a.value)
        .map((a) => `/${a.key}=${a.value}`)
        .join('');

      await dbPut(t.recordKey, {
        version: 3,
        type: t.recordKey,
        isCa: t.isCa,
        pathLen: t.pathLen,
        extractable: false,
        algorithm: 'ECDSA P-384 / SHA-384',
        subject,
        subjectAttrs: attrs,
        createdAt,
        publicKeySpki: spki,
        privateKey: keyPair.privateKey,
        // ★ 显式清空旧证书，避免"新密钥 + 旧证书"的错配
        certPem: '',
        certSerial: '',
        certIssuer: '',
        certNotBefore: '',
        certNotAfter: '',
        certIssuedAt: '',
      });

      return { keyPair, spki, attrs, subject, createdAt };
    }

    async function onGenerate() {
      if (!form.C || !form.O || !form.CN) {
        message.warning('请至少填写 C、O、CN');
        return;
      }
      if (!indexedDbOk.value) {
        message.error(dbError.value || 'IndexedDB 不可用，无法安全存储密钥');
        return;
      }

      loading.value = true;
      try {
        const { keyPair, spki, attrs, subject, createdAt } = await generateKeyPairAndStore();

        const csrExtensions = await buildExtensionsForType(currentType.value, spki);
        const csrPem = await buildCsrPem(attrs, spki, keyPair.privateKey, csrExtensions);

        Object.assign(result, {
          csrPem,
          publicKeyPem: pemFromDer(spki, 'PUBLIC KEY'),
          subject,
          createdAt,
          certPem: '', certSerial: '', certIssuer: '',
          certNotBefore: '', certNotAfter: '', certIsMock: false,
          certAclText: '', certAclMissing: false,
        });

        hasStored.value = true;
        message.success(`${currentType.value.label} 非导出密钥已生成并存入 IndexedDB，CSR 已生成`);
      } catch (e) {
        console.error(e);
        message.error('生成失败：' + (e && e.message ? e.message : e));
      } finally {
        loading.value = false;
      }
    }

    async function onLoad() {
      await loadFromDb(false);
    }

    async function onSign() {
      const t = currentType.value;

      if (!result.csrPem) {
        message.warning('请先生成或从 IndexedDB 加载 CSR');
        return;
      }

      signing.value = true;
      try {
        let cert;

        if (t.remote) {
          if (t.hasAcl) await ensureAclCsrCurrent();
          cert = await requestRemoteSignature(result.csrPem, t);
        } else {
          const selfRec = await dbGet(t.recordKey);
          if (!selfRec || !selfRec.publicKeySpki) {
            throw new Error('本机没有找到该类型的公钥记录，请先点击「生成密钥对与 CSR」');
          }

          const parentRec = await dbGet(t.caName);
          if (!parentRec || !parentRec.privateKey) {
            throw new Error(
              `本机没有找到上级 CA（${t.caName}）的私钥。请先切换到「${CERT_TYPES[t.caName] ? CERT_TYPES[t.caName].label : t.caName}」，` +
              `生成并保存其密钥后再回来签发。`
            );
          }
          if (!parentRec.certPem) {
            throw new Error(
              `上级 CA（${t.caName}）尚未签发证书。` +
              (t.caName === 'client-space-top'
                ? '请先切换到「空间1级证书Space 1st-Level CA」页签，点击「获取 OTMC 签发证书」。'
                : '请先切换到上级 CA 页签完成签发。')
            );
          }

          cert = await issueCertificate({
            subjectAttrs: selfRec.subjectAttrs,
            subjectSpki: toUint8Array(selfRec.publicKeySpki),
            issuerAttrs: parentRec.subjectAttrs,
            issuerSpki: toUint8Array(parentRec.publicKeySpki),
            issuerCertPem: parentRec.certPem,     // ★ 传入上级证书，让 AKID 直接从上级 SKID 复制
            issuerPrivateKey: parentRec.privateKey,
            isCa: t.isCa,
            pathLen: t.pathLen,
            mqttAcl: t.hasAcl ? aclJson.value : undefined,
          });

          cert.issuer = parentRec.subject ||
            parentRec.subjectAttrs.filter((a) => a.value).map((a) => `/${a.key}=${a.value}`).join('');

          // ===== 签发后自检：本证书 AKID 必须等于上级 SKID =====
          try {
            const parentSkid = extractSkidFromCertPem(parentRec.certPem);
            if (parentSkid) {
              const der = pemToDerBytes(cert.pem);
              const OID_AKID = [0x06, 0x03, 0x55, 0x1D, 0x23];
              let newAkid = null;
              outer:
              for (let i = 0; i < der.length - OID_AKID.length - 6; i++) {
                for (let j = 0; j < OID_AKID.length; j++) {
                  if (der[i + j] !== OID_AKID[j]) continue outer;
                }
                let p = i + OID_AKID.length;
                if (der[p] === 0x01 && der[p + 1] === 0x01) p += 3;
                if (der[p] !== 0x04) continue;
                p++;
                let l1 = der[p++]; if (l1 > 0x80) continue;
                if (der[p] !== 0x30) continue;
                p++;
                let l2 = der[p++]; if (l2 > 0x80) continue;
                if (der[p] !== 0x80) continue;
                p++;
                let l3 = der[p++]; if (l3 > 0x80) continue;
                newAkid = der.slice(p, p + l3);
                break;
              }
              if (newAkid) {
                const same = parentSkid.length === newAkid.length &&
                             parentSkid.every((b, i) => b === newAkid[i]);
                if (!same) {
                  throw new Error(
                    '签发自检失败：新证书 AKID 与上级 SKID 不匹配。\n' +
                    '  上级 SKID: ' + Array.from(parentSkid).map(b=>b.toString(16).padStart(2,'0')).join('') + '\n' +
                    '  本证书 AKID:' + Array.from(newAkid).map(b=>b.toString(16).padStart(2,'0')).join('')
                  );
                }
              }
            }
          } catch (e) {
            if (e.message.startsWith('签发自检失败')) throw e;
            console.warn('自检时出错（忽略）', e);
          }
        }

        let parsed = {};
        try { parsed = parseX509Pem(cert.pem); }
        catch (e) { console.warn('解析签发证书 PEM 失败（可能为 mock 证书）', e); }
        const finalSerial    = parsed.serial    || cert.serial    || '';
        const finalIssuer    = parsed.issuer    || cert.issuer    || '';
        const finalNotBefore = parsed.notBefore || cert.notBefore || '';
        const finalNotAfter  = parsed.notAfter  || cert.notAfter  || '';

        try {
          const selfRec = await dbGet(t.recordKey);
          if (selfRec) {
            selfRec.certPem = cert.pem;
            selfRec.certSerial = finalSerial;
            selfRec.certIssuer = finalIssuer;
            selfRec.certNotBefore = finalNotBefore;
            selfRec.certNotAfter = finalNotAfter;
            selfRec.certIssuedAt = new Date().toISOString();
            await dbPut(t.recordKey, selfRec);
          }
        } catch (e) {
          console.warn('写回证书失败（不影响本次签发结果）', e);
        }

        const aclState = certAclState(cert.pem, t.hasAcl);

        Object.assign(result, {
          certPem: cert.pem,
          certSerial: finalSerial,
          certIssuer: finalIssuer,
          certNotBefore: finalNotBefore,
          certNotAfter: finalNotAfter,
          certIsMock: !!cert.isMock,
          certAclText: aclState.certAclText,
          certAclMissing: aclState.certAclMissing,
        });

        if (t.hasAcl && aclState.certAclMissing) {
          message.warning(
            `${t.label} 已签发，但证书缺少 MQTT ACL 扩展 ${MQTT_ACL_OID}` +
            `（请确认签发服务端已使用 -copy_extensions copy 复制 CSR 扩展）`
          );
        } else {
          message.success(
            t.remote
              ? `${t.label} 获取 OTMC 签发证书`
              : `${t.label} 已用本机 ${t.caLabel} 密钥完成签发`
          );
        }
      } catch (e) {
        console.error(e);
        message.error('签发失败：' + (e && e.message ? e.message : e));
      } finally {
        signing.value = false;
      }
    }

    async function onClear() {
      const t = currentType.value;
      try {
        await dbDelete(t.recordKey);
        hasStored.value = false;
        resetResult();
        message.success(`已清除 ${t.label} 的 IndexedDB 密钥`);
      } catch (e) {
        console.error(e);
        message.error('清除失败：' + (e && e.message ? e.message : e));
      }
    }

    async function copyText(text) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        message.success('已复制到剪贴板');
      } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); message.success('已复制到剪贴板'); }
        catch (err) { message.error('复制失败，请手动选择文本'); }
        document.body.removeChild(ta);
      }
    }

    function downloadFile(filename, content) {
      if (!content) return;
      const blob = new Blob([content], { type: 'application/x-pem-file' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = filename;
      document.body.appendChild(a); a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    onMounted(async () => {
      cryptoOk.value = !!(window.crypto && window.crypto.subtle);
      try {
        await openDB();
        indexedDbOk.value = true;
        dbError.value = '';
      } catch (e) {
        indexedDbOk.value = false;
        dbError.value = (e && e.message) ? e.message : String(e);
        console.warn('IndexedDB 不可用', e);
      }

      if (!indexedDbOk.value) return;

      const stored = await checkStored();
      if (!stored) return;

      const ok = await loadFromDb(true);
      if (ok) message.success(`已从 IndexedDB 自动加载 ${currentType.value.label} 密钥与 CSR`);
      else message.warning(`检测到 ${currentType.value.label} 已保存的密钥，但自动加载失败，请点击“从 IndexedDB 加载”重试`);
    });

    return {
      isMobile, collapsed, drawerOpen, selectedKeys, toggleMenu,
      subjectFields, form, result, loading, signing, hasStored, cryptoOk, indexedDbOk, dbError,
      hasResult, subjectString,
      typeOptions, currentTypeKey, currentType, signCommand, signButtonLabel,
      aclText, aclError, aclExtLine, resetAcl, extFileText,
      dbName: DB_NAME,
      onTypeChange, onGenerate, onLoad, onSign, onClear,
      extCsrPem, extCsrInfo, extCsrError, extCsrVerify, extSigning,
      extCertPem, extCertChainPem, extChainWarnings, extChainIncludes,
      extCertMeta, extCertFileName, extChainFileName,
      onParseExtCsr, onSignExtCsr, onClearExt,
      copyText, downloadFile,
    };
  },
});

app.use(antd);
app.mount('#app');
