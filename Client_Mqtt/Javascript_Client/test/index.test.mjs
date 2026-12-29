import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildWebSocketAuthProtocols,
  connectOTMC,
  createBrowserAuth,
  createNodeAuth,
  importPrivateKeyPem,
  mqtt,
  parseSpaceInfo,
  prepareBrowserCredentials,
} from '../index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtureCertPath = path.join(__dirname, 'fixtures', 'test-leaf.crt');
const fixtureKeyPath = path.join(__dirname, 'fixtures', 'test-leaf.key');
const fixtureCert = fs.readFileSync(fixtureCertPath, 'utf8');
const fixtureKey = fs.readFileSync(fixtureKeyPath, 'utf8');

test('index.js dispatches connectOTMC to the Node.js implementation', async () => {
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
  assert.ok(client.options.cert);
  assert.ok(client.options.key);

  await new Promise((resolve) => {
    client.once('close', resolve);
    client.end(true);
  });
});

test('index.js exposes Node and browser helpers from the same entry', async () => {
  const nodeAuth = createNodeAuth({ cert: fixtureCert, key: fixtureKey });
  assert.equal(typeof nodeAuth.signChallenge, 'function');
  assert.equal(typeof parseSpaceInfo, 'function');
  assert.equal(typeof mqtt.connect, 'function');

  const privateKey = await importPrivateKeyPem(fixtureKey, 'P-384');
  const prepared = await prepareBrowserCredentials({
    privateKey,
    certChainPem: fixtureCert,
  });
  assert.equal(typeof prepared.keyAddress, 'string');

  const browserAuth = createBrowserAuth({
    privateKey,
    certChainPem: fixtureCert,
  });
  assert.equal(typeof browserAuth.signChallenge, 'function');

  const protocols = await buildWebSocketAuthProtocols({
    privateKey,
    certChainPem: fixtureCert,
    clientId: 'otmc_index_test',
  });
  assert.equal(protocols[0], 'mqtt');
});
