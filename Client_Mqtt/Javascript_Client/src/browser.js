import mqtt from 'mqtt';

import {
  DEFAULT_AUTH_METHOD,
  buildAuthResponse,
  buildChallengeMessage,
  bytesToBase64,
  bytesToBase64Url,
  certChainDerList,
  computeKeyAddressFromCert,
  extractChallenge,
  pemToDerBytes,
  rawEcdsaToDer,
  splitPemCertificates,
  stringToBase64Url,
  toMqttBinary,
} from './core.js';

export {
  buildAuthResponse,
  buildChallengeMessage,
  bytesToBase58,
  computeKeyAddressFromCert,
  extractChallenge,
  parseSpaceInfo,
  splitPemCertificates,
} from './core.js';

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'Web Crypto API is unavailable (browsers require HTTPS or localhost)'
    );
  }
  return subtle;
}

function generateClientId() {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.getRandomValues) {
    throw new Error('Web Crypto API is unavailable');
  }
  const bytes = new Uint8Array(8);
  cryptoObj.getRandomValues(bytes);
  return `otmc_client_${bytesToBase64Url(bytes)}`;
}

/**
 * Import a PKCS#8 PEM private key as a non-extractable Web Crypto CryptoKey.
 * OTMC client keys are ECDSA P-384; pass namedCurve if using another curve.
 */
export async function importPrivateKeyPem(
  privateKeyPem,
  namedCurve = 'P-384'
) {
  const subtle = getSubtle();
  const der = pemToDerBytes(privateKeyPem);
  return subtle.importKey(
    'pkcs8',
    der,
    { name: 'ECDSA', namedCurve },
    false,
    ['sign']
  );
}

/**
 * Convenience async helper: import PEM private key and pre-compute keyAddress.
 * The returned object can be spread into connectOTMC().
 */
export async function prepareBrowserCredentials({
  privateKey,
  privateKeyPem,
  certChainPem,
  cert,
  namedCurve = 'P-384',
} = {}) {
  const chainPem = certChainPem ?? cert;
  if (!chainPem) {
    throw new Error('prepareBrowserCredentials: missing certChainPem');
  }
  const cryptoKey =
    privateKey ?? (await importPrivateKeyPem(privateKeyPem, namedCurve));
  const keyAddress = await computeKeyAddressFromCert(chainPem);
  return {
    privateKey: cryptoKey,
    certChainPem: chainPem,
    keyAddress,
  };
}

/**
 * Create a browser OTMC challenge signer.
 *
 * @param {object} params
 * @param {CryptoKey} params.privateKey  ECDSA private key (non-extractable is fine)
 * @param {string} [params.certChainPem] leaf-first certificate chain PEM
 * @param {string} [params.cert]         alias for certChainPem
 */
export function createBrowserAuth({ privateKey, certChainPem, cert } = {}) {
  const chainPem = certChainPem ?? cert;
  if (!chainPem) {
    throw new Error('createBrowserAuth: missing certChainPem');
  }
  if (!privateKey || typeof privateKey !== 'object') {
    throw new Error(
      'createBrowserAuth: privateKey must be a Web Crypto CryptoKey ' +
        '(use importPrivateKeyPem() / prepareBrowserCredentials())'
    );
  }
  const certs = splitPemCertificates(chainPem);
  if (certs.length === 0) {
    throw new Error(
      'createBrowserAuth: certChainPem does not contain a PEM certificate'
    );
  }

  let keyAddressPromise = null;
  function getKeyAddress() {
    if (!keyAddressPromise) {
      keyAddressPromise = computeKeyAddressFromCert(certs[0]);
    }
    return keyAddressPromise;
  }

  async function signChallenge(challenge, timeStamp = new Date().toISOString()) {
    const subtle = getSubtle();
    const challengeMsg = buildChallengeMessage(challenge, timeStamp);
    const payloadBytes = new TextEncoder().encode(JSON.stringify(challengeMsg));

    // Same algorithm as the Node.js client and broker: ECDSA over SHA-256.
    const signature = await subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      payloadBytes
    );
    // Web Crypto returns raw r||s; broker/Node crypto verifies DER.
    const signatureBase64 = bytesToBase64(
      rawEcdsaToDer(new Uint8Array(signature))
    );
    const keyAddress = await getKeyAddress();

    return {
      challengeMsg,
      signature: signatureBase64,
      keyAddress,
      response: buildAuthResponse({
        challengeMsg,
        signatureBase64,
        keyAddress,
        certChainPem: chainPem,
      }),
    };
  }

  function installHandleAuth(client) {
    if (!client || typeof client !== 'object') {
      throw new Error('installHandleAuth: invalid MQTT client');
    }
    client.handleAuth = (packet, callback) => {
      (async () => {
        try {
          const challenge = extractChallenge(packet);
          const result = await signChallenge(challenge);
          callback(null, result.response);
        } catch (err) {
          callback(err);
        }
      })();
    };
    return client;
  }

  return {
    certChainPem: chainPem,
    privateKey,
    getKeyAddress,
    signChallenge,
    installHandleAuth,
  };
}

/**
 * Build the Sec-WebSocket-Protocol values required by OTMC WebSocket_Gate:
 *   mqtt
 *   auth.<base64url(JSON token)>
 *   cert-<label>.<base64url(DER)>
 *
 * The token signs `${clientId}|${timestamp}` with ECDSA P-384 / SHA-384.
 * Every reconnect must generate a fresh token because the gate rejects replays.
 */
export async function buildWebSocketAuthToken({
  privateKey,
  certChainPem,
  cert,
  clientId,
  timestamp = new Date().toISOString(),
  certLabels,
} = {}) {
  const chainPem = certChainPem ?? cert;
  if (!chainPem) throw new Error('buildWebSocketAuthToken: missing certChainPem');
  if (!privateKey) throw new Error('buildWebSocketAuthToken: missing privateKey');
  if (!clientId) throw new Error('buildWebSocketAuthToken: missing clientId');

  const subtle = getSubtle();
  const payload = `${clientId}|${timestamp}`;
  const signature = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-384' },
    privateKey,
    new TextEncoder().encode(payload)
  );

  const chainDer = certChainDerList(chainPem);
  const chainBase64Url = chainDer.map((der) => bytesToBase64Url(der));

  const token = {
    v: 1,
    alg: 'ECDSA-P384-SHA384',
    ts: timestamp,
    cid: clientId,
    payload,
    sig: bytesToBase64Url(new Uint8Array(signature)),
    chain: chainBase64Url,
  };

  const tokenBase64Url = stringToBase64Url(JSON.stringify(token));
  const protocols = ['mqtt', `auth.${tokenBase64Url}`];

  const labels = certLabels || defaultCertLabels(chainDer.length);
  chainBase64Url.forEach((b64u, index) => {
    const label = labels[index] || `ca${chainDer.length - index}`;
    protocols.push(`cert-${label}.${b64u}`);
  });

  return { token, tokenBase64Url, protocols, chainDer };
}

export async function buildWebSocketAuthProtocols(options) {
  const { protocols } = await buildWebSocketAuthToken(options);
  return protocols;
}

function defaultCertLabels(count) {
  const labels = ['leaf'];
  for (let index = 1; index < count; index += 1) {
    labels.push(`ca${count - index}`);
  }
  return labels;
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
 * Connect to an OTMC MQTT broker from a browser using mqtt.js (WebSocket).
 * The `certchain` enhanced-authentication challenge is answered via Web Crypto.
 *
 * `privateKey` must be a CryptoKey (use await importPrivateKeyPem() or
 * await prepareBrowserCredentials() first). For OTMC WebSocket_Gate endpoints,
 * also pass createWebsocket with protocols from buildWebSocketAuthProtocols().
 */
export function connectOTMC(urlOrOptions, maybeOptions) {
  const { url, options } = normalizeConnectArgs(urlOrOptions, maybeOptions);
  if (!url) throw new Error('connectOTMC: missing broker URL');

  const certChainPem = options.certChainPem ?? options.cert;
  const auth = createBrowserAuth({
    privateKey: options.privateKey,
    certChainPem,
  });

  const {
    privateKey: _privateKey,
    certChainPem: _certChainPem,
    cert: _cert,
    properties: userProperties,
    clientId,
    ...rest
  } = options;

  const mqttOptions = {
    clean: true,
    ...rest,
    protocolVersion: 5,
    clientId: clientId || generateClientId(),
    properties: {
      ...(userProperties || {}),
      authenticationMethod: DEFAULT_AUTH_METHOD,
      authenticationData: toMqttBinary(certChainPem),
    },
  };

  const client = mqtt.connect(url, mqttOptions);
  // Must be installed before the broker's AUTH packet can be processed.
  auth.installHandleAuth(client);

  return client;
}

export { mqtt };
