import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildWebSocketAuthProtocols,
  buildWebSocketAuthToken,
  createBrowserAuth,
  importPrivateKeyPem,
  prepareBrowserCredentials,
} from '../src/browser.js';
import { base64UrlToBytes, bytesToUtf8 } from '../src/core.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtureCert = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'test-leaf.crt'),
  'utf8'
);
const fixtureKey = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'test-leaf.key'),
  'utf8'
);

test('browser auth imports PKCS#8 key and answers the OTMC challenge', async () => {
  const privateKey = await importPrivateKeyPem(fixtureKey, 'P-384');
  const prepared = await prepareBrowserCredentials({
    privateKey,
    certChainPem: fixtureCert,
  });
  assert.equal(typeof prepared.keyAddress, 'string');

  const auth = createBrowserAuth({
    privateKey: prepared.privateKey,
    certChainPem: fixtureCert,
  });

  const mockClient = {};
  auth.installHandleAuth(mockClient);
  assert.equal(typeof mockClient.handleAuth, 'function');

  const packet = await new Promise((resolve, reject) => {
    mockClient.handleAuth(
      {
        properties: {
          authenticationData: new TextEncoder().encode('browser-challenge'),
        },
      },
      (err, response) => {
        if (err) reject(err);
        else resolve(response);
      }
    );
  });

  assert.equal(packet.cmd, 'auth');
  assert.equal(packet.reasonCode, 0x18);
  assert.equal(packet.properties.authenticationMethod, 'certchain');

  const payload = JSON.parse(bytesToUtf8(packet.properties.authenticationData));
  assert.equal(payload.type, 'client_auth');
  assert.equal(payload.cert, fixtureCert);

  const challenge = payload.challenges[0];
  assert.equal(challenge.algorithm, 'SHA256');
  assert.equal(challenge.keyAddress, prepared.keyAddress);
  assert.equal(challenge.data.challenge, 'browser-challenge');

  const cert = new crypto.X509Certificate(fixtureCert);
  const verifier = crypto.createVerify('SHA256');
  verifier.update(Buffer.from(JSON.stringify(challenge.data), 'utf8'));
  verifier.end();
  assert.equal(
    verifier.verify(cert.publicKey, challenge.signature, 'base64'),
    true,
    'broker-compatible DER signature must verify with node:crypto'
  );

  // Second challenge produces a fresh timestamp/signature.
  const second = await auth.signChallenge('browser-challenge');
  assert.notEqual(second.signature, challenge.signature);
});

test('browser auth reports missing challenge data to the callback', async () => {
  const privateKey = await importPrivateKeyPem(fixtureKey, 'P-384');
  const auth = createBrowserAuth({ privateKey, certChainPem: fixtureCert });
  const mockClient = {};
  auth.installHandleAuth(mockClient);

  const error = await new Promise((resolve) => {
    mockClient.handleAuth({ properties: {} }, (err) => resolve(err));
  });
  assert.ok(error instanceof Error);
  assert.match(error.message, /authenticationData/);
});

test('buildWebSocketAuthProtocols creates WebSocket_Gate auth + cert protocols', async () => {
  const privateKey = await importPrivateKeyPem(fixtureKey, 'P-384');
  const clientId = 'otmc_test_client';
  const timestamp = '2026-12-29T00:00:00.000Z';

  const { token, protocols } = await buildWebSocketAuthToken({
    privateKey,
    certChainPem: fixtureCert,
    clientId,
    timestamp,
  });
  const protocols2 = await buildWebSocketAuthProtocols({
    privateKey,
    certChainPem: fixtureCert,
    clientId,
    timestamp,
  });

  assert.equal(protocols2[0], 'mqtt');
  assert.equal(protocols2.length, protocols.length);
  assert.match(protocols2[1], /^auth\./);
  assert.match(protocols2[2], /^cert-leaf\./);
  assert.equal(protocols[0], 'mqtt');
  assert.match(protocols[1], /^auth\./);
  assert.match(protocols[2], /^cert-leaf\./);

  assert.equal(token.alg, 'ECDSA-P384-SHA384');
  assert.equal(token.payload, `${clientId}|${timestamp}`);
  assert.equal(token.cid, clientId);
  assert.equal(token.ts, timestamp);

  const parsed = JSON.parse(
    bytesToUtf8(base64UrlToBytes(protocols[1].slice('auth.'.length)))
  );
  assert.equal(parsed.payload, token.payload);
  assert.equal(parsed.sig, token.sig);

  const cert = new crypto.X509Certificate(fixtureCert);
  const ok = crypto.verify(
    'sha384',
    Buffer.from(token.payload, 'utf8'),
    { key: cert.publicKey, dsaEncoding: 'ieee-p1363' },
    Buffer.from(token.sig, 'base64url')
  );
  assert.equal(ok, true);
});
