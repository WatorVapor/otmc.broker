import assert from 'node:assert/strict';
import { after, mock, test } from 'node:test';

mock.method(console, 'log', () => {});

const { ClientTopic } = await import('../client_topics.mjs');

after(() => mock.restoreAll());

let testSequence = 0;
function namespace() {
    testSequence += 1;
    return `test${testSequence}`;
}

test('addSubscription stores an exact topic and getSubscriptions returns its clients', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a/b`, 'client-1');
    topics.addSubscription(`${base}/a/b`, 'client-2');

    assert.deepEqual(topics.getSubscriptions(`${base}/a/b`), ['client-1', 'client-2']);
});

test('adding the same client twice does not duplicate it', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a`, 'client-1');
    topics.addSubscription(`${base}/a`, 'client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a`), ['client-1']);
});

test('getSubscriptions returns an empty array for an unknown topic', () => {
    assert.deepEqual(new ClientTopic().getSubscriptions(`${namespace()}/unknown`), []);
});

test('a + wildcard matches a single topic level', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a/+`, 'client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a/b`), ['client-1']);
    assert.deepEqual(topics.getSubscriptions(`${base}/a/c`), ['client-1']);
    assert.deepEqual(topics.getSubscriptions(`${base}/b/b`), []);
});

test('a # wildcard matches the parent topic and all descendants', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a/#`, 'client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a`), ['client-1']);
    assert.deepEqual(topics.getSubscriptions(`${base}/a/b`), ['client-1']);
    assert.deepEqual(topics.getSubscriptions(`${base}/a/b/c`), ['client-1']);
});

test('a literal mismatch prevents a wildcard subscription from matching', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a/+/c`, 'client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a/b/c`), ['client-1']);
    assert.deepEqual(topics.getSubscriptions(`${base}/a/b/d`), []);
    assert.deepEqual(topics.getSubscriptions(`${base}/x/b/c`), []);
});

test('an exact subscription and a matching wildcard both receive the message', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a/b`, 'exact-client');
    topics.addSubscription(`${base}/a/#`, 'wildcard-client');

    assert.deepEqual(topics.getSubscriptions(`${base}/a/b`), ['exact-client', 'wildcard-client']);
});

test('overlapping subscriptions deliver to each client only once', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a/#`, 'client-1');
    topics.addSubscription(`${base}/+/b`, 'client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a/b`), ['client-1']);
});

test('a shorter literal subscription does not match deeper topics', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a`, 'client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a/b`), []);
});

test('separate ClientTopic instances keep isolated stores', () => {
    const writer = new ClientTopic();
    const reader = new ClientTopic();
    const base = namespace();

    writer.addSubscription(`${base}/a`, 'client-1');

    assert.deepEqual(reader.getSubscriptions(`${base}/a`), []);
});

test('removeSubscription removes only the given client and prunes empty topics', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a`, 'client-1');
    topics.addSubscription(`${base}/a`, 'client-2');

    assert.equal(topics.removeSubscription(`${base}/a`, 'client-1'), true);
    assert.deepEqual(topics.getSubscriptions(`${base}/a`), ['client-2']);

    assert.equal(topics.removeSubscription(`${base}/a`, 'client-2'), true);
    assert.deepEqual(topics.getSubscriptions(`${base}/a`), []);

    assert.equal(topics.removeSubscription(`${base}/a`, 'client-2'), false);
});

test('removeClient removes the client from every topic and prunes empty topics', () => {
    const topics = new ClientTopic();
    const base = namespace();

    topics.addSubscription(`${base}/a`, 'client-1');
    topics.addSubscription(`${base}/a`, 'client-2');
    topics.addSubscription(`${base}/b`, 'client-1');

    topics.removeClient('client-1');

    assert.deepEqual(topics.getSubscriptions(`${base}/a`), ['client-2']);
    assert.deepEqual(topics.getSubscriptions(`${base}/b`), []);
});
