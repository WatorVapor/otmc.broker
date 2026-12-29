import fs from 'node:fs';
import crypto from 'node:crypto';
import mqtt from 'mqtt';

import {
  DEFAULT_AUTH_METHOD,
  DEFAULT_SIGNATURE_ALGORITHM,
  buildAuthResponse,
  buildChallengeMessage,
  bytesToBase58,
  extractChallenge,
  extractSpkiDer,
  splitPemCertificates,
} from './core.js';

export {
  buildAuthResponse,
  buildChallengeMessage,
  computeKeyAddressFromCert,
  extractChallenge,
  parseSpaceInfo,
  splitPemCertificates,
} from './core.js';

/**
 * Resolve a value that can be a PEM string, a Buffer/Uint8Array containing PEM,
 * or a filesystem path to such a file.
 */
function resolvePem(value, name) {
  if (value == null) throw new Error(`Missing ${name}`);
  if (value instanceof Uint8Array) {
    const text = Buffer.from(value).toString('utf8');
    if (text.includes('-----BEGIN')) return text;
    throw new Error(`${name}: Uint8Array does not contain PEM data`);
  }
  if (typeof value === 'string') {
    return value.includes('-----BEGIN')
      ? value
      : fs.readFileSync(value, 'utf8');
  }
  throw new Error(`${name}: expected PEM string, Buffer or file path`);
}

function resolveCa(value) {
  if (value == null) return null;
  if (Array.isArray(value)) {
    return value.map((item) => resolvePem(item, 'ca')).join('\n');
  }
  return resolvePem(value, 'ca');
}

function generateClientId() {
  return `otmc_client_${crypto.randomBytes(8).toString('base64url')}`;
}

/**
 * Create a Node.js OTMC challenge signer from a client certificate chain and
 * its private key.
 *
 * @param {object} params
 * @param {string|Buffer|Uint8Array} params.cert  PEM chain (leaf first) or path
 * @param {string|Buffer|Uint8Array} params.key   PEM private key or path
 * @param {string|Buffer|Uint8Array} [params.ca]  optional server CA or path
 */
export function createNodeAuth({ cert, key, ca } = {}) {
  if (cert == null) throw new Error('createNodeAuth: missing cert');
  if (key == null) throw new Error('createNodeAuth: missing key');

  const certChainPem = resolvePem(cert, 'cert');
  const privateKeyPem = resolvePem(key, 'key');
  const caPem = resolveCa(ca);

  const certs = splitPemCertificates(certChainPem);
  if (certs.length === 0) {
    throw new Error('createNodeAuth: cert does not contain any PEM certificate');
  }

  const spkiDer = extractSpkiDer(certs[0]);
  const digest = crypto
    .createHash('sha256')
    .update(Buffer.from(spkiDer))
    .digest();
  const keyAddress = bytesToBase58(digest);

  function signChallenge(challenge, timeStamp = new Date().toISOString()) {
    const challengeMsg = buildChallengeMessage(challenge, timeStamp);
    const signer = crypto.createSign(DEFAULT_SIGNATURE_ALGORITHM);
    signer.update(Buffer.from(JSON.stringify(challengeMsg), 'utf8'));
    signer.end();
    const signatureBase64 = signer.sign(privateKeyPem, 'base64');

    return {
      challengeMsg,
      signature: signatureBase64,
      keyAddress,
      response: buildAuthResponse({
        challengeMsg,
        signatureBase64,
        keyAddress,
        certChainPem,
      }),
    };
  }

  function installHandleAuth(client) {
    if (!client || typeof client !== 'object') {
      throw new Error('installHandleAuth: invalid MQTT client');
    }
    client.handleAuth = (packet, callback) => {
      try {
        const challenge = extractChallenge(packet);
        const result = signChallenge(challenge);
        callback(null, result.response);
      } catch (err) {
        callback(err);
      }
    };
    return client;
  }

  return {
    certChainPem,
    privateKeyPem,
    caPem,
    keyAddress,
    signChallenge,
    installHandleAuth,
  };
}

function normalizeConnectArgs(urlOrOptions, maybeOptions) {
  if (typeof urlOrOptions === 'string') {
    return { url: urlOrOptions, options: { ...(maybeOptions || {}) } };
  }
  if (urlOrOptions && typeof urlOrOptions === 'object') {
    const { url, ...options } = urlOrOptions;
    return { url, options };
  }
  throw new Error('connectOTMC: expected a URL string or options object');
}

/**
 * Connect to an OTMC MQTT broker over mqtts/MQTT 5 in Node.js.
 * Configures client TLS certificates and automatically answers the OTMC
 * `certchain` enhanced-authentication challenge.
 *
 * Usage:
 *   const client = connectOTMC({
 *     url: 'mqtts://mqtt-edge.wator.xyz:8883',
 *     cert: './client_cert/client.space.chain.ca.crt',
 *     key: './client_cert/client-space-leaf.key',
 *     ca: './server_cert/server-root.crt',
 *   });
 */
export function connectOTMC(urlOrOptions, maybeOptions) {
  const { url, options } = normalizeConnectArgs(urlOrOptions, maybeOptions);
  if (!url) throw new Error('connectOTMC: missing broker URL');

  const certInput = options.cert ?? options.certPath;
  const keyInput = options.key ?? options.keyPath;
  const caInput = options.ca ?? options.caPath;

  const auth = createNodeAuth({
    cert: certInput,
    key: keyInput,
    ca: caInput,
  });

  const {
    cert: _cert,
    certPath: _certPath,
    key: _key,
    keyPath: _keyPath,
    ca: _ca,
    caPath: _caPath,
    properties: userProperties,
    clientId,
    ...rest
  } = options;

  const mqttOptions = {
    clean: true,
    ...rest,
    protocolVersion: 5,
    clientId: clientId || generateClientId(),
    cert: Buffer.from(auth.certChainPem, 'utf8'),
    key: Buffer.from(auth.privateKeyPem, 'utf8'),
    properties: {
      ...(userProperties || {}),
      authenticationMethod: DEFAULT_AUTH_METHOD,
      authenticationData: Buffer.from(auth.certChainPem, 'utf8'),
    },
  };

  if (auth.caPem) {
    mqttOptions.ca = Buffer.from(auth.caPem, 'utf8');
  }

  const client = mqtt.connect(url, mqttOptions);
  // Must be installed before the broker's AUTH packet can be processed.
  auth.installHandleAuth(client);

  return client;
}

export { mqtt };
