import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createNodeAuth, connectOTMC } from '../src/node.js';
import { bytesToUtf8 } from '../src/core.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtureCertPath = path.join(__dirname, 'fixtures', 'test-leaf.crt');
const fixtureKeyPath = path.join(__dirname, 'fixtures', 'test-leaf.key');
const fixtureCert = fs.readFileSync(fixtureCertPath, 'utf8');
const fixtureKey = fs.readFileSync(fixtureKeyPath, 'utf8');

test('createNodeAuth answers the OTMC challenge with a verifiable signature', () => {
  const auth = createNodeAuth({ cert: fixtureCert, key: fixtureKey });
  assert.equal(typeof auth.keyAddress, 'string');
  assert.ok(auth.keyAddress.length > 20);

  let captured = null;
  const mockClient = {};
  auth.installHandleAuth(mockClient);
  assert.equal(typeof mockClient.handleAuth, 'function');

  mockClient.handleAuth(
    { properties: { authenticationData: Buffer.from('server-challenge') } },
    (err, packet) => {
      assert.equal(err, null);
      captured = packet;
    }
  );

  assert.ok(captured);
  assert.equal(captured.cmd, 'auth');
  assert.equal(captured.reasonCode, 0x18);
  assert.equal(captured.properties.authenticationMethod, 'certchain');

  const payload = JSON.parse(bytesToUtf8(captured.properties.authenticationData));
  assert.equal(payload.type, 'client_auth');
  assert.equal(payload.cert, fixtureCert);

  const challenge = payload.challenges[0];
  assert.equal(challenge.algorithm, 'SHA256');
  assert.equal(challenge.keyAddress, auth.keyAddress);
  assert.equal(challenge.data.challenge, 'server-challenge');
  const age = Math.abs(Date.now() - new Date(challenge.data.timeStamp).getTime());
  assert.ok(age < 60_000, `timestamp too old: ${age}ms`);

  const cert = new crypto.X509Certificate(fixtureCert);
  const verifier = crypto.createVerify('SHA256');
  verifier.update(Buffer.from(JSON.stringify(challenge.data), 'utf8'));
  verifier.end();
  assert.equal(
    verifier.verify(cert.publicKey, challenge.signature, 'base64'),
    true
  );
});

test('createNodeAuth accepts file paths and reports missing challenges', () => {
  const auth = createNodeAuth({ cert: fixtureCertPath, key: fixtureKeyPath });
  assert.equal(auth.certChainPem, fixtureCert);

  let capturedError = null;
  const mockClient = {};
  auth.installHandleAuth(mockClient);
  mockClient.handleAuth({ properties: {} }, (err) => {
    capturedError = err;
  });
  assert.ok(capturedError instanceof Error);
  assert.match(capturedError.message, /authenticationData/);
});

test('connectOTMC configures mqtt.js MQTT 5 enhanced auth', async () => {
  const client = connectOTMC({
    url: 'mqtts://127.0.0.1:1',
    cert: fixtureCertPath,
    key: fixtureKeyPath,
    reconnectPeriod: 0,
    connectTimeout: 100,
  });
  client.on('error', () => {});

  assert.equal(typeof client.handleAuth, 'function');
  assert.equal(client.options.protocolVersion, 5);
  assert.equal(client.options.properties.authenticationMethod, 'certchain');
  assert.equal(
    bytesToUtf8(client.options.properties.authenticationData),
    fixtureCert
  );

  await new Promise((resolve) => {
    client.once('close', resolve);
    client.end(true);
  });
});
