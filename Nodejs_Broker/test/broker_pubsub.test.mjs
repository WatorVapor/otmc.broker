import assert from 'node:assert/strict';
import { after, afterEach, mock, test } from 'node:test';

mock.method(console, 'log', () => {});
mock.method(console, 'error', () => {});

const mqttPacket = (await import('mqtt-packet')).default;
const {
    BrokerPubSub,
    brokerPubSub,
    BROKER_SUBSCRIPTION_CHANNEL,
    BROKER_MESSAGE_CHANNEL,
    deliverToLocalSubscribers,
} = await import('../broker_pubsub.mjs');
const { defaultBrokerState } = await import('../broker_state.mjs');

afterEach(() => {
    brokerPubSub.setTransport(null);
    brokerPubSub.clearRemoteSubscriptions();
    defaultBrokerState.clear();
});
after(() => mock.restoreAll());

let sequence = 0;
function namespace() {
    sequence += 1;
    return `pubsub${sequence}`;
}

function parsePacket(buffer) {
    const parser = mqttPacket.parser({ protocolVersion: 5 });
    let packet;
    parser.on('packet', (parsed) => {
        packet = parsed;
    });
    parser.parse(buffer);
    return packet;
}

function createInMemoryNetwork() {
    const subscribers = new Map();
    const published = [];
    return {
        published,
        createTransport() {
            return {
                async publish(channel, message) {
                    published.push({ channel, message });
                    const listeners = subscribers.get(channel);
                    if (!listeners) return 0;
                    for (const listener of Array.from(listeners)) {
                        listener(message, channel);
                    }
                    return listeners.size;
                },
                async subscribe(channel, listener) {
                    if (!subscribers.has(channel)) subscribers.set(channel, new Set());
                    subscribers.get(channel).add(listener);
                },
            };
        },
    };
}

async function connectedBroker(network, nodeId, options = {}) {
    const bus = new BrokerPubSub({ nodeId, transport: network.createTransport(), ...options });
    await bus.subscribe();
    return bus;
}

test('subscription updates are synchronised to remote brokers and removed again', async () => {
    const network = createInMemoryNetwork();
    const brokerA = await connectedBroker(network, 'broker-a');
    const brokerB = await connectedBroker(network, 'broker-b');

    await brokerA.publishSubscribe('client-a-1', 'space/room/one', 1);

    assert.deepEqual(brokerB.getRemoteTopics('broker-a', 'client-a-1'), ['space/room/one']);
    assert.deepEqual(brokerB.getRemoteSubscribers('space/room/one'), [
        { nodeId: 'broker-a', clientId: 'client-a-1' },
    ]);
    assert.deepEqual(brokerB.getRemoteBrokerIdsForTopic('space/room/one'), ['broker-a']);
    // A broker must not record its own subscription as remote.
    assert.deepEqual(brokerA.getRemoteBrokerIds(), []);

    await brokerA.publishSubscribe('client-a-2', 'space/+/one', 0);
    assert.deepEqual(brokerB.getRemoteBrokerIdsForTopic('space/room/one').sort(), ['broker-a']);
    assert.equal(brokerB.getRemoteSubscribers('space/room/one').length, 2);
    assert.deepEqual(brokerB.getRemoteSubscribers('space/x/one'), [
        { nodeId: 'broker-a', clientId: 'client-a-2' },
    ]);

    await brokerA.publishUnsubscribe('client-a-1', 'space/room/one');
    assert.deepEqual(brokerB.getRemoteTopics('broker-a', 'client-a-1'), []);
    assert.deepEqual(brokerB.getRemoteSubscribers('space/room/one'), [
        { nodeId: 'broker-a', clientId: 'client-a-2' },
    ]);

    await brokerA.publishDisconnect('client-a-2');
    assert.deepEqual(brokerB.getRemoteBrokerIds(), []);
});

test('wildcard remote subscriptions match MQTT topic filters', async () => {
    const network = createInMemoryNetwork();
    const brokerA = await connectedBroker(network, 'broker-a');
    const brokerB = await connectedBroker(network, 'broker-b');

    await brokerA.publishSubscribe('client-a-1', 'devices/+/status', 0);
    await brokerA.publishSubscribe('client-a-1', 'alerts/#', 0);

    assert.deepEqual(brokerB.getRemoteBrokerIdsForTopic('devices/node1/status'), ['broker-a']);
    assert.deepEqual(brokerB.getRemoteBrokerIdsForTopic('devices/node1/other'), []);
    assert.deepEqual(brokerB.getRemoteBrokerIdsForTopic('alerts'), ['broker-a']);
    assert.deepEqual(brokerB.getRemoteBrokerIdsForTopic('alerts/high/disk'), ['broker-a']);
});

test('local delivery rejects a subscriber outside the topic Space namespace', () => {
    const clientId = `${namespace()}-target`;
    const socket = {
        writes: [],
        write(chunk) {
            this.writes.push(Buffer.from(chunk));
            return true;
        },
    };
    const target = {
        socket,
        internal: {
            access: new Map([[clientId, { namespace: 'space-a' }]]),
        },
    };
    defaultBrokerState.collect.addClient(clientId, target);
    defaultBrokerState.topics.addSubscription('space-b/private/x', clientId);

    const delivered = deliverToLocalSubscribers(
        'space-b/private/x',
        Buffer.from('cross-space')
    );

    assert.equal(delivered, 0);
    assert.equal(socket.writes.length, 0);
});

test('publishes cross broker messages to local subscribers exactly once', async () => {
    const network = createInMemoryNetwork();
    const base = namespace();
    const topicName = `${base}/sensor/temp`;

    const socket = {
        writes: [],
        write(chunk) {
            this.writes.push(Buffer.from(chunk));
            return true;
        },
    };
    const clientId = `${base}-client`;
    defaultBrokerState.collect.addClient(clientId, { socket });
    defaultBrokerState.topics.addSubscription(topicName, clientId);

    let localDeliveriesA = 0;
    const brokerA = await connectedBroker(network, 'broker-a', {
        localDeliver: () => {
            localDeliveriesA += 1;
            return 1;
        },
    });
    const brokerB = await connectedBroker(network, 'broker-b');

    await brokerA.publishMessage({
        topic: topicName,
        payload: Buffer.from([0x00, 0xff, 0x41]),
        qos: 1,
        retain: false,
        dup: false,
    });

    // broker-a must ignore its own Pub/Sub echo; broker-b delivers locally.
    assert.equal(localDeliveriesA, 0);
    assert.equal(socket.writes.length, 1);
    const packet = parsePacket(socket.writes[0]);
    assert.equal(packet.cmd, 'publish');
    assert.equal(packet.topic, topicName);
    assert.deepEqual(Array.from(packet.payload), [0x00, 0xff, 0x41]);
    assert.equal(packet.qos, 0);
    assert.deepEqual(brokerB.getRemoteBrokerIds(), []);

    const messageEvent = network.published.find(
        ({ channel }) => channel === BROKER_MESSAGE_CHANNEL
    );
    assert.ok(messageEvent);
    const envelope = JSON.parse(messageEvent.message);
    assert.equal(envelope.nodeId, 'broker-a');
    assert.equal(envelope.payloadEncoding, 'base64');
});


test('publishMessage downgrades QoS and drops retain when forwarding cross-broker', async () => {
    const network = createInMemoryNetwork();
    const broker = await connectedBroker(network, 'broker-a');

    await broker.publishMessage({
        topic: 'space/retain',
        payload: Buffer.from('hello'),
        qos: 2,
        retain: true,
    });

    const event = JSON.parse(
        network.published.find(({ channel }) => channel === BROKER_MESSAGE_CHANNEL).message
    );
    assert.equal(event.qos, 0);
    assert.equal(event.retain, false);
});
