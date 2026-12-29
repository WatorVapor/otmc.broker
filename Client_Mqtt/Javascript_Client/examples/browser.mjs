// Browser example (bundled by Vite/Webpack).
// Writes to a build output that includes the browser condition of this package.
import {
  connectOTMC,
  importPrivateKeyPem,
  parseSpaceInfo,
} from '../index.js';

export async function startBrowserClient({ privateKeyPem, certChainPem, url }) {
  const privateKey = await importPrivateKeyPem(privateKeyPem, 'P-384');

  const client = connectOTMC({
    url,
    privateKey,
    certChainPem,
    clientId: `otmc_browser_${Date.now()}`,
  });

  client.on('connect', (connack) => {
    const spaces = parseSpaceInfo(connack);
    console.log('connected, spaces:', spaces);
  });

  client.on('message', (topic, payload) => {
    console.log('message:', topic, new TextDecoder().decode(payload));
  });

  client.on('error', (err) => console.error('mqtt error:', err));

  return client;
}
