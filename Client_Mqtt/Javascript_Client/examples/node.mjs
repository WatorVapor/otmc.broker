// Node.js example:
//   OTMC_URL=mqtts://mqtt-edge.wator.xyz:8883 \
//   OTMC_CERT=./client_cert/client.space.chain.ca.crt \
//   OTMC_KEY=./client_cert/client-space-leaf.key \
//   OTMC_CA=./server_cert/server-root.crt \
//   node examples/node.mjs
import { connectOTMC, parseSpaceInfo } from '../index.js';

const client = connectOTMC({
  url: process.env.OTMC_URL || 'mqtts://mqtt-edge.wator.xyz:8883',
  cert: process.env.OTMC_CERT || './client_cert/client.space.chain.ca.crt',
  key: process.env.OTMC_KEY || './client_cert/client-space-leaf.key',
  ca: process.env.OTMC_CA || './server_cert/server-root.crt',
  clientId: `otmc_example_${Date.now()}`,
});

client.on('connect', (connack) => {
  console.log('connected');
  const { topSpace, midSpace, leafSpace, depth } = parseSpaceInfo(connack);
  console.log({ topSpace, midSpace, leafSpace, depth });

  if (midSpace && leafSpace) {
    const subTopic = `${midSpace}/+/secure/topic`;
    const pubTopic = `${leafSpace}/secure/topic`;
    client.subscribe(subTopic, (err) => {
      if (err) console.error('subscribe failed:', err);
      else console.log('subscribed:', subTopic);
    });
    setTimeout(() => {
      client.publish(pubTopic, `hello from ${client.options.clientId}`);
    }, 1000);
  }
});

client.on('message', (topic, payload) => {
  console.log('message:', topic, payload.toString());
});

client.on('error', (err) => console.error('mqtt error:', err));
