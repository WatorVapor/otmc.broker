import assert from 'node:assert/strict';
import { after, mock, test } from 'node:test';

mock.method(console, 'log', () => {});
mock.method(console, 'error', () => {});

const {
  MQTT_ACL_OID,
  DEFAULT_ACL_EXTENSION,
  DEFAULT_DELEGATION_POLICY,
  extractAclJsonFromCertificate,
  extractAclJsonFromCertificates,
  resolveSpaceIdentity,
  resolveAclExtension,
  resolveDefaultAclExtension,
  topicInNamespace,
  filterInNamespace,
  topicMatchesFilter,
  topicMatchesAny,
  filterCovers,
  subscriptionAllowed,
  intersectTopicFilters,
  intersectFilterLists,
} = await import('../certificate_acl.mjs');

after(() => mock.restoreAll());

// ---------------------------------------------------------------------------
// Tiny DER builder for a certificate carrying an extension.
// The extension parser only cares about the TBSCertificate layout and the
// [3] EXPLICIT Extensions field.
// ---------------------------------------------------------------------------
function derLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
  const body = Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}
function encodeOid(oid) {
  const parts = oid.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    if (part === 0) {
      out.push(0);
      continue;
    }
    const stack = [];
    let n = part;
    while (n > 0) {
      stack.unshift(n & 0x7f);
      n >>= 7;
    }
    for (let i = 0; i < stack.length - 1; i++) stack[i] |= 0x80;
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}
function certWithExtension(json, { oid = MQTT_ACL_OID, valueTag = 0x0c } = {}) {
  const extension = tlv(
    0x30,
    Buffer.concat([
      encodeOid(oid),
      tlv(0x04, tlv(valueTag, Buffer.from(json, 'utf8'))),
    ])
  );
  const extensions = tlv(0xa3, tlv(0x30, extension));
  const tbs = tlv(
    0x30,
    Buffer.concat([
      tlv(0x02, Buffer.from([1])), // serialNumber
      tlv(0x30, Buffer.alloc(0)), // signature
      tlv(0x30, Buffer.alloc(0)), // issuer
      tlv(0x30, Buffer.alloc(0)), // validity
      tlv(0x30, Buffer.alloc(0)), // subject
      tlv(0x30, Buffer.alloc(0)), // subjectPublicKeyInfo
      extensions,
    ])
  );
  return {
    raw: tlv(
      0x30,
      Buffer.concat([
        tbs,
        tlv(0x30, Buffer.alloc(0)),
        tlv(0x03, Buffer.from([0])),
      ])
    ),
  };
}

const HASHES = ['root-hash', 'T-hash', 'I-hash', 'L-hash'];
const T = 'T-hash';
const I = 'I-hash';
const L = 'L-hash';

test('extracts the MQTT ACL extension from a DER certificate', () => {
  const json = JSON.stringify({
    version: 1,
    type: 'ceiling',
    namespace: '{T}',
    pub: ['{T}/{I}/{L}/#'],
    sub: ['{T}/#'],
  });
  const cert = certWithExtension(json);

  assert.equal(extractAclJsonFromCertificate(cert), json);
});

test('returns null when the certificate has no MQTT ACL extension', () => {
  const other = certWithExtension('hello', { oid: '1.2.3.4.5' });
  assert.equal(extractAclJsonFromCertificate(other), null);
  assert.equal(extractAclJsonFromCertificates([certWithExtension('{}', { oid: '1.2.3.4.5' })]), null);
});

test('throws when the extension is not a supported string type', () => {
  const bad = certWithExtension('{}', { valueTag: 0x04 });
  assert.throws(() => extractAclJsonFromCertificate(bad), /UTF8String/);
});

test('finds the extension in a chain, scanning leaf-first', () => {
  const json = '{"version":1,"type":"ceiling","namespace":"{T}","sub":["{T}/#"]}';
  const chain = [
    { raw: certWithExtension('{"unused":true}').raw },
    certWithExtension(json),
  ];
  assert.equal(extractAclJsonFromCertificates(chain), json);
});

test('resolves both {T}/{I}/{L} and legacy {{top}}/{{intermediate}}/{{leaf}} placeholders', () => {
  const modern = resolveAclExtension(
    JSON.stringify({
      version: 1,
      type: 'ceiling',
      namespace: '{T}',
      pub: ['{T}/{I}/{L}/#'],
      sub: ['{T}/{I}/#'],
    }),
    HASHES
  );
  assert.deepEqual(modern, {
    version: 1,
    type: 'ceiling',
    namespace: T,
    pub: [`${T}/${I}/${L}/#`],
    sub: [`${T}/${I}/#`],
    delegation: DEFAULT_DELEGATION_POLICY,
  });

  const legacy = resolveAclExtension(
    JSON.stringify({
      version: 1,
      type: 'ceiling',
      namespace: '{{top}}',
      pub: ['{{top}}/{{intermediate}}/{{leaf}}/#'],
      sub: ['{{top}}/#'],
    }),
    HASHES
  );
  assert.equal(legacy.namespace, T);
  assert.deepEqual(legacy.pub, [`${T}/${I}/${L}/#`]);
  assert.deepEqual(legacy.sub, [`${T}/#`]);
});

test('resolves the default ACL rule when the certificate has no extension', () => {
  assert.deepEqual(DEFAULT_ACL_EXTENSION, {
    version: 1,
    type: 'ceiling',
    namespace: '{T}',
    pub: ['{T}/{I}/{L}/#'],
    sub: ['{T}/#'],
  });
  assert.deepEqual(resolveDefaultAclExtension(HASHES), {
    version: 1,
    type: 'ceiling',
    namespace: T,
    pub: [`${T}/${I}/${L}/#`],
    sub: [`${T}/#`],
    delegation: DEFAULT_DELEGATION_POLICY,
  });
});

test('reserves and validates the Phase 2 delegation policy schema', () => {
  assert.deepEqual(DEFAULT_DELEGATION_POLICY, {
    allowed: false,
    scope: null,
    maxTtlSeconds: null,
  });

  const enabled = resolveAclExtension(
    JSON.stringify({
      version: 1,
      type: 'ceiling',
      namespace: '{T}',
      delegation: { allowed: true, maxTtlSeconds: 300 },
    }),
    HASHES
  );
  assert.deepEqual(enabled.delegation, {
    allowed: true,
    scope: `${T}/${I}/#`,
    maxTtlSeconds: 300,
  });

  const narrowed = resolveAclExtension(
    JSON.stringify({
      version: 1,
      type: 'ceiling',
      namespace: '{T}',
      delegation: { allowed: true, scope: '{T}/{I}/{L}/#', maxTtlSeconds: 60 },
    }),
    HASHES
  );
  assert.deepEqual(narrowed.delegation, {
    allowed: true,
    scope: `${T}/${I}/${L}/#`,
    maxTtlSeconds: 60,
  });

  const invalidDelegations = [
    null,
    [],
    { allowed: 'yes' },
    { allowed: true, scope: '{T}/#' },
    { allowed: true, scope: 'other-space/#' },
    { allowed: true, scope: 42 },
    { allowed: true, maxTtlSeconds: 0 },
    { allowed: true, maxTtlSeconds: -1 },
    { allowed: true, maxTtlSeconds: 1.5 },
    { allowed: true, maxTtlSeconds: '300' },
  ];
  for (const delegation of invalidDelegations) {
    const text = JSON.stringify({
      version: 1,
      type: 'ceiling',
      namespace: '{T}',
      delegation,
    });
    assert.throws(() => resolveAclExtension(text, HASHES), undefined, text);
  }
});

test('defaults sub to {T}/# when absent and pub to null when absent', () => {
  const acl = resolveAclExtension(
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}' }),
    HASHES
  );
  assert.deepEqual(acl.sub, [`${T}/#`]);
  assert.equal(acl.pub, null);

  const empty = resolveAclExtension(
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: [], pub: [] }),
    HASHES
  );
  assert.deepEqual(empty.sub, []);
  assert.deepEqual(empty.pub, []);
});

test('resolves ACL extensions from an explicit T/I/L role binding', () => {
  const acl = resolveAclExtension(
    JSON.stringify({
      version: 1,
      type: 'ceiling',
      namespace: '{T}',
      pub: ['{T}/{I}/{L}/#'],
      sub: ['{T}/{I}/#'],
    }),
    { T, I, L, verified: true }
  );
  assert.equal(acl.namespace, T);
  assert.deepEqual(acl.pub, [`${T}/${I}/${L}/#`]);
  assert.deepEqual(acl.sub, [`${T}/${I}/#`]);
});

test('space identity binding requires explicit distinct T/I/L role hashes', () => {
  assert.deepEqual(resolveSpaceIdentity({ T, I, L }), { T, I, L });
  assert.deepEqual(
    resolveSpaceIdentity({ top: T, intermediate: I, leaf: L }),
    { T, I, L }
  );

  const badInputs = [
    ['T', 'I', 'L'],
    ['root', T, I],
    'not-an-identity',
    null,
    { T, I },
    { T, I, L, namespace: I },
    { T, I, L, verified: false },
    { T: `${T}/x`, I, L },
    { T, I: 'I+#', L },
    { T, I, L: 'L with space' },
    { T: 'same', I: 'same', L },
  ];
  for (const input of badInputs) {
    assert.throws(() => resolveSpaceIdentity(input), undefined, String(input));
  }
});

test('rejects malformed, escaping, and unsupported ACL extensions', () => {
  const cases = [
    '{not-json',
    JSON.stringify([]),
    JSON.stringify({ version: 2, type: 'ceiling', namespace: '{T}' }),
    JSON.stringify({ version: 1, type: 'allow', namespace: '{T}' }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{I}' }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}/x' }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: 'other-space' }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: ['other/#'] }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: [`${T}2/#`] }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', pub: ['#'] }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: [`${T}/#/x`] }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: [`${T}/a+`] }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: ['{unknown}/#'] }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: 'not-array' }),
    JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: [42] }),
  ];
  for (const text of cases) {
    assert.throws(() => resolveAclExtension(text, HASHES), undefined, text);
  }
  assert.throws(
    () => resolveAclExtension(JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}' }), ['T', 'I']),
    /T\/I\/L/
  );
});

test('Space namespace boundary helpers reject prefix confusion and wildcards in PUBLISH topics', () => {
  assert.equal(topicInNamespace(`${T}/a/b`, T), true);
  assert.equal(topicInNamespace(T, T), true);
  assert.equal(topicInNamespace(`${T}2/a`, T), false);
  assert.equal(topicInNamespace(`other/${T}/a`, T), false);
  assert.equal(topicInNamespace(`${T}/+`, T), false);
  assert.equal(topicInNamespace(`${T}/#`, T), false);

  assert.equal(filterInNamespace(`${T}/#`, T), true);
  assert.equal(filterInNamespace(`${T}/${I}/+`, T), true);
  assert.equal(filterInNamespace(`${T}2/#`, T), false);
  assert.equal(filterInNamespace(`+/${T}`, T), false);
  assert.equal(filterInNamespace(`${T}/#`, ''), false);
});

test('MQTT filter matching and containment handle wildcards correctly', () => {
  assert.equal(topicMatchesFilter(`${T}/${I}/a`, `${T}/${I}/#`), true);
  assert.equal(topicMatchesFilter(`${T}/${I}`, `${T}/${I}/#`), true);
  assert.equal(topicMatchesFilter(`${T}/${I}`, `${T}/${I}/+`), false);
  assert.equal(topicMatchesAny(`${T}/${I}/a`, [`${T}/#`, 'other/#']), true);

  assert.equal(subscriptionAllowed(`${T}/${I}/a`, [`${T}/${I}/#`]), true);
  assert.equal(subscriptionAllowed(`${T}/${I}/+`, [`${T}/${I}/#`]), true);
  assert.equal(subscriptionAllowed(`${T}/#`, [`${T}/${I}/#`]), false);
  assert.equal(subscriptionAllowed(`${T}/#`, [`${T}/+`]), false);
  assert.equal(subscriptionAllowed(`${T}`, [`${T}/#`]), true);
  assert.equal(filterCovers(`${T}/+`, `${T}/${I}`), true);
  assert.equal(filterCovers(`${T}/+`, `${T}/${I}/${L}`), false);
});

test('topic filter intersection narrows and detects disjoint filters', () => {
  assert.equal(intersectTopicFilters(`${T}/#`, `${T}/${I}/#`), `${T}/${I}/#`);
  assert.equal(intersectTopicFilters(`${T}/${I}/#`, `${T}/${I}/${L}/#`), `${T}/${I}/${L}/#`);
  assert.equal(intersectTopicFilters(`${T}/+/#`, `${T}/${I}/#`), `${T}/${I}/#`);
  assert.equal(intersectTopicFilters(`${T}/+`, `${T}/${I}`), `${T}/${I}`);
  assert.equal(intersectTopicFilters(`${T}/#`, `${T}`), `${T}`);
  assert.equal(intersectTopicFilters(`${T}/${I}/#`, `other/#`), null);
  assert.deepEqual(
    intersectFilterLists([`${T}/#`, `${T}/${I}/#`], [`${T}/${I}/#`, `${T}/${I}/${L}/#`]),
    [`${T}/${I}/#`, `${T}/${I}/${L}/#`]
  );
});
