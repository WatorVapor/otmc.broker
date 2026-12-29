// Unified ES Module entry point for Node.js and browsers.
//
// Both environments import this same file:
//   import { connectOTMC, parseSpaceInfo } from 'otmc-mqtt-client';
//
// At runtime the Node.js implementation is loaded only in Node.js, so browser
// bundles and native browser ESM never try to resolve Node.js built-ins.

import mqtt from 'mqtt';
import * as browserImpl from './src/browser.js';

const isNode =
  typeof process !== 'undefined' &&
  process.versions != null &&
  typeof process.versions.node === 'string';

let nodeImpl = null;
if (isNode) {
  // Keep the specifier in a variable and ignore bundler static analysis: this
  // branch is dead code in browsers, and ./src/node.js imports node:* modules.
  const nodeEntry = './src/node.js';
  nodeImpl = await import(
    /* webpackIgnore: true */ /* @vite-ignore */ nodeEntry
  );
}

const runtime = nodeImpl ?? browserImpl;

/**
 * Connect to an OTMC MQTT broker. Uses the Node.js mTLS implementation under
 * Node.js and the Web Crypto/WebSocket implementation in browsers.
 */
export function connectOTMC(urlOrOptions, maybeOptions) {
  return runtime.connectOTMC(urlOrOptions, maybeOptions);
}

/**
 * Create a Node.js challenge signer. Throws in browsers; use
 * createBrowserAuth() there instead.
 */
export function createNodeAuth(options) {
  if (!nodeImpl) {
    throw new Error(
      'createNodeAuth() is only available in Node.js; use createBrowserAuth() in browsers'
    );
  }
  return nodeImpl.createNodeAuth(options);
}

export { mqtt };

export {
  buildAuthResponse,
  buildChallengeMessage,
  bytesToBase58,
  computeKeyAddressFromCert,
  extractChallenge,
  parseSpaceInfo,
  splitPemCertificates,
} from './src/core.js';

export {
  buildWebSocketAuthProtocols,
  buildWebSocketAuthToken,
  createBrowserAuth,
  importPrivateKeyPem,
  prepareBrowserCredentials,
} from './src/browser.js';
