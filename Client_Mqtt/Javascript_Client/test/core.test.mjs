import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildAuthResponse,
  buildChallengeMessage,
  bytesToBase58,
  computeKeyAddressFromCert,
  extractChallenge,
  extractSpkiDer,
  bytesToUtf8,
  parseSpaceInfo,
  rawEcdsaToDer,
  splitPemCertificates,
} from '../src/core.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtureCert = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'test-leaf.crt'),
  'utf8'
);

test('bytesToBase58 matches Bitcoin alphabet vectors', () => {
  assert.equal(bytesToBase58(new Uint8Array([])), '');
  assert.equal(bytesToBase58(new Uint8Array([0])), '1');
  assert.equal(bytesToBase58(new Uint8Array([0, 0, 1])), '112');
  assert.equal(
    bytesToBase58(new TextEncoder().encode('Hello World!')),
    '2NEpo7TZRRrLZSi2U'
  );
});

test('extractSpkiDer and computeKeyAddressFromCert match node:crypto', async () => {
  const spki = extractSpkiDer(fixtureCert);
  const expectedDer = new crypto.X509Certificate(fixtureCert).publicKey.export({
    type: 'spki',
    format: 'der',
  });
  assert.deepEqual(Buffer.from(spki), expectedDer);

  const expected = bytesToBase58(
    crypto.createHash('sha256').update(expectedDer).digest()
  );
  assert.equal(await computeKeyAddressFromCert(fixtureCert), expected);
});

test('rawEcdsaToDer converts a Web Crypto raw P-384 signature to DER', () => {
  const der = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
  const raw = new Uint8Array(96);
  raw[47] = 0x01;
  raw[95] = 0x01;
  assert.deepEqual(Buffer.from(rawEcdsaToDer(raw)), Buffer.from(der));
});

test('buildChallengeMessage preserves key order and timestamp', () => {
  const message = buildChallengeMessage('abc', '2026-01-02T03:04:05.000Z');
  assert.equal(
    JSON.stringify(message),
    '{"challenge":"abc","timeStamp":"2026-01-02T03:04:05.000Z"}'
  );
});

test('buildAuthResponse builds an OTMC certchain AUTH packet', () => {
  const challengeMsg = buildChallengeMessage(
    'challenge-1',
    '2026-01-02T03:04:05.000Z'
  );
  const packet = buildAuthResponse({
    challengeMsg,
    signatureBase64: 'c2ln',
    keyAddress: 'key-address',
    certChainPem: fixtureCert,
  });

  assert.equal(packet.cmd, 'auth');
  assert.equal(packet.reasonCode, 0x18);
  assert.equal(packet.properties.authenticationMethod, 'certchain');

  const payload = JSON.parse(bytesToUtf8(packet.properties.authenticationData));
  assert.equal(payload.type, 'client_auth');
  assert.equal(payload.cert, fixtureCert);
  assert.deepEqual(payload.challenges, [
    {
      data: challengeMsg,
      signature: 'c2ln',
      algorithm: 'SHA256',
      keyAddress: 'key-address',
    },
  ]);
});

test('extractChallenge handles Buffer, Uint8Array and string data', () => {
  assert.equal(
    extractChallenge({
      properties: { authenticationData: Buffer.from('challenge') },
    }),
    'challenge'
  );
  assert.equal(
    extractChallenge({
      properties: {
        authenticationData: new TextEncoder().encode('challenge'),
      },
    }),
    'challenge'
  );
  assert.equal(
    extractChallenge({ properties: { authenticationData: 'challenge' } }),
    'challenge'
  );
  assert.throws(
    () => extractChallenge({ properties: {} }),
    /missing authenticationData/
  );
});

test('splitPemCertificates and parseSpaceInfo work as expected', () => {
  assert.equal(splitPemCertificates(`${fixtureCert}\n${fixtureCert}`).length, 2);

  const acl = JSON.stringify([
    { topic: 'top/#', permission: 'read' },
    { topic: 'top/mid/#', permission: 'read' },
    { topic: 'top/mid/leaf/#', permission: 'all' },
  ]);
  assert.deepEqual(parseSpaceInfo(acl), {
    topSpace: 'top',
    midSpace: 'top/mid',
    leafSpace: 'top/mid/leaf',
    depth: 3,
  });

  assert.deepEqual(
    parseSpaceInfo({ properties: { userProperties: { acl } } }),
    parseSpaceInfo(acl)
  );
  assert.deepEqual(parseSpaceInfo('not-json'), {
    topSpace: undefined,
    midSpace: undefined,
    leafSpace: undefined,
    depth: 0,
  });
});
