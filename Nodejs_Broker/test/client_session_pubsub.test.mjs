import assert from 'node:assert/strict';
import { after, afterEach, mock, test } from 'node:test';

mock.method(console, 'log', () => {});
mock.method(console, 'error', () => {});

class FakeClientCertificate {}

mock.module('../client_certificate_.mjs', {
    exports: { ClientCertificate: FakeClientCertificate },
});

const { ClientSession } = await import('../client_session.mjs');
const {
    brokerPubSub,
    BROKER_SUBSCRIPTION_CHANNEL,
    BROKER_MESSAGE_CHANNEL,
} = await import('../broker_pubsub.mjs');

afterEach(() => {
    brokerPubSub.setTransport(null);
    brokerPubSub.clearRemoteSubscriptions();
});
after(() => mock.restoreAll());

let sequence = 0;
function namespace() {
    sequence += 1;
    return `sessionpubsub${sequence}`;
}

test('ClientSession publishes subscribe/unsubscribe/publish/disconnect events', async () => {
    const base = namespace();
    const topicName = `${base}/a`;
    const published = [];
    const transport = {
        async publish(channel, message) {
            published.push({ channel, message });
            return 1;
        },
    };
    brokerPubSub.setNodeId('broker-session');
    brokerPubSub.setTransport(transport);

    const socket = {
        clientId: 'session-client',
        writes: [],
        write(chunk) {
            this.writes.push(Buffer.from(chunk));
            return true;
        },
        end() {
            this.ended = true;
        },
    };
    const session = new ClientSession(socket);
    session.internal.acl.addAcl('session-client', [{ topic: `${base}/#`, action: 'all' }]);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 1,
        subscriptions: [{ topic: topicName, qos: 1 }],
    });
    let event = JSON.parse(published.at(-1).message);
    assert.equal(published.at(-1).channel, BROKER_SUBSCRIPTION_CHANNEL);
    assert.deepEqual(event, {
        type: 'subscription',
        action: 'subscribe',
        nodeId: 'broker-session',
        clientId: 'session-client',
        topic: topicName,
        qos: 1,
    });

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('cross-broker'),
        qos: 1,
        messageId: 2,
    });
    event = JSON.parse(published.at(-1).message);
    assert.equal(published.at(-1).channel, BROKER_MESSAGE_CHANNEL);
    assert.equal(event.type, 'message');
    assert.equal(event.nodeId, 'broker-session');
    assert.equal(event.topic, topicName);
    assert.equal(Buffer.from(event.payload, event.payloadEncoding).toString(), 'cross-broker');

    session.handlePacket(socket, {
        cmd: 'unsubscribe',
        messageId: 3,
        unsubscriptions: [topicName],
    });
    event = JSON.parse(published.at(-1).message);
    assert.equal(event.action, 'unsubscribe');
    assert.equal(event.topic, topicName);

    session.internal.topics.addSubscription(topicName, 'session-client');
    session.delete('session-client');
    event = JSON.parse(published.at(-1).message);
    assert.equal(event.action, 'disconnect');
    assert.equal(event.clientId, 'session-client');
});
